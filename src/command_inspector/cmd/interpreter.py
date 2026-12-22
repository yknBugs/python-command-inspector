"""CMD interpreter: ``cmd /c`` command lines to effects, on the shared runtime.

How CMD runs a command line, and what the analysis does at each step:

* Phase 1, percent expansion, happens once per logical line *before* any of
  it runs (``set X=a & rd %X%`` reads the old X). The analysis expands each
  line with the state reached when the line starts. A variable with one
  known value is substituted as text, so it is parsed as CMD would parse
  it. Any other variable becomes a placeholder character standing for all
  its values; the command runs once per combination of values, narrowed to
  them, like bash and PowerShell commands.
* Command-line mode (``cmd /c``): an undefined ``%X%`` stays as written,
  and a variable can never be empty (``set X=`` deletes it). So a variable
  the command never set is either the text ``%X%`` or some non-empty value,
  unless the policy (``[variables.cmd] nonempty``) says it is set.
  ``if defined X`` and ``if "%X%"==...`` narrow these alternatives.
* Internal commands parse their own arguments: ``rd``/``rmdir``
  (``/s`` recursive, ``/q`` no confirmation), ``del``/``erase`` (``/f``
  read-only files too, ``/s`` subfolders), ``md``, ``cd``, ``set``,
  ``type``, ``dir``, ``copy``, ``move``, ``ren``, ``echo``, ``exit``,
  ``pushd``/``popd``, ``call``. Path operands split at every quote (see
  ``arguments.path_arguments``): ``rd /s /q \\"C:\\x\\"`` deletes ``\\``.
* ``cmd /c`` and ``powershell -Command`` run nested; other programs are
  not modeled on Windows.
* Delayed expansion (``!X!``) is off unless ``cmd /v:on``; it is not
  modeled, so ``!X!`` is plain text.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import replace

from ..core.numbers import parse_int
from ..core.effects import Action, Effect, Reach, Span
from ..core.evidence import FileKind, Stat
from ..core.paths import link_destination, FsPath, ResolvedPath
from ..core.state import FileFact, State, Status, unknown_var
from ..core.targets import SystemTarget, DeviceKind, DeviceTarget, ErrorOutputTarget, FileTarget, ProgramTarget, Stream, Target, UnknownReason, UnknownTarget, UsageTarget, \
    VariableTarget
from ..core.text import EMPTY, Arg, Glob, Opaque, Text, TextKind, bare_star
from ..core.values import EMPTY_VALUE, Value, join_values, widen
from ..policy import VariablePolicy
from ..shell.loops import fixpoint, join_states_all, loop_continue
from ..shell.combos import Bindings, NO_BINDINGS, merge, product
from ..shell.coverage import register
from ..shell.runtime import run_handed_code, run_in_place, literal_file_name, BufferSink, Context, Io, Jump, JumpKind, NullSink, OpenFile, Outcome, Stdin, apply_effect, join_outcomes, opaque_output
from . import ast
from .arguments import (DELIMITERS, PathArgument, cmd_invocation, internal_command, path_arguments, split_tail,
                        windows_argv)
from .expand import LONGEST_LINE, ExpansionError, LineTooLong, Mode, expand
from .parser import CmdParser
from ..shell.scripts import windows_language

Alt = tuple[Text, Bindings]
_PLACEHOLDER_BASE = 0xF0000            # supplementary private use area: never typed in a command
_FOR_REFERENCE = re.compile(r"%(~[a-zA-Z]*)?([A-Za-z0-9])")
_DELAYED_REFERENCE = re.compile(r"!([^!:\s][^!:]*)(:~[+-]?\d*(?:,[+-]?\d+)?|:\*?[^=!]+=[^!]*)?!")
_DELAYED = "\x00DELAYED"              # "on"/"off" once a run has chosen a reading
_EVERYTHING = re.compile(r"\*\.\*(?=$|[\\/])")


_LONG_PATH_PREFIXES = ("\\\\?\\", "\\??\\")    # \\?\ and \??\ before a path: no wildcards

class _Placeholder:
    def __init__(self, alternatives: list[Alt], source: str | None = None):
        self.alternatives = alternatives
        self.source = source


class CmdInterpreter:
    def __init__(self, ctx: Context, policy: VariablePolicy,
                 nested: Callable[..., Outcome] | None = None, *, delayed: bool | None = None,
                 batch: tuple[Value, ...] | None = None, registry=None):  # type: ignore[no-untyped-def]
        self.ctx = ctx
        self.registry = registry        # command models; cmd uses those of Windows programs (taskkill)
        self.batch = batch              # in a batch file: %0 (its path), %1...; None on a command line
        self.jumped = False             # a goto to a label ran: any later line may be skipped
        self.delayed = delayed          # delayed expansion: /v:on, /v:off, or None (the registry decides)
        self.locals: list[tuple[dict, Value, bool | None]] = []   # setlocal: saved variables, folder, delayed
        self.policy = policy
        self.nested = nested
        self.parser = CmdParser(ctx.limits)
        self.placeholders: dict[str, _Placeholder] = {}
        self._placeholder_chars: dict[tuple, str] = {}
        self.sources: dict[str, str] = {}             # placeholder -> the reference it stands for
        self.undefined: dict[str, Text] = {}          # key -> the text an undefined %X% stays as
        self.too_long = 0                              # lines past LONGEST_LINE since the last check
        self.for_vars: dict[str, str] = {}            # for variable letter -> placeholder character

    # Variables ----------------------------------------------------------------------------
    @staticmethod
    def key(name: str) -> str:
        return name.upper()

    def _placeholder(self, alternatives: list[Alt], source: str | None = None, *, reuse: bool = True) -> str:
        """A character standing for a variable reference (``source``) with
        these alternatives; the same reference with the same values reuses
        its character."""
        key = (tuple(alternatives), source)
        char = self._placeholder_chars.get(key) if reuse else None
        if char is None:
            char = chr(_PLACEHOLDER_BASE + len(self.placeholders))
            self.placeholders[char] = _Placeholder(alternatives)
            self.sources[char] = source or "%?%"
            if reuse:
                self._placeholder_chars[key] = char
        return char

    def readable(self, raw: str) -> str:
        """``raw`` with each placeholder shown as the reference it stands for."""
        return "".join(self.sources.get(c, c) for c in raw)

    def _lookup(self, state: State, name: str) -> str | _Placeholder | None:
        key = self.key(name)
        var = state.var(key)
        if var is None and any(c.isspace() for c in name):
            # "for %i in (a b) do echo %i" typed at a prompt: the text between
            # the two % is no variable anyone defines, so it stays as written.
            return None
        # Undefined, %X% stays as written at a prompt and is removed in a batch file.
        written = Text.literal(f"%{name}%") if self.batch is None else EMPTY
        self.undefined.setdefault(key, written)
        if var is None:
            var = unknown_var(key)
            values = [Text.opaque(TextKind.NONEMPTY, f"%{name}%", variable=name)]
        elif var.is_set is False:
            return None
        else:
            values = list(var.value)
        alternatives = [(t, ((key, t),)) for t in values]
        if var.is_set is None:
            alternatives.append((self.undefined[key], ((key, self.undefined[key]),)))
        if len(alternatives) == 1:
            text = alternatives[0][0]
            if text.known is not None:
                return text.known
            return _Placeholder([(text, NO_BINDINGS)])
        return _Placeholder(alternatives)

    def expand_line(self, state: State, line: str) -> str:
        def lookup(name: str):
            if name.upper() in ("CD", "ERRORLEVEL", "RANDOM", "DATE", "TIME", "CMDCMDLINE") and \
                    state.var(self.key(name)) is None:
                value = self._dynamic(state, name.upper())
            else:
                value = self._lookup(state, name)
            if isinstance(value, _Placeholder):
                value.source = f"%{name}%"
            return value

        def derive(value: _Placeholder, operation: str) -> _Placeholder:
            name = value.source[1:-1] if value.source else "?"
            # Undefined at a prompt, %X:~1% stays as written (in a batch file the alternative is already empty).
            return _Placeholder(self._derived(value.alternatives, name, operation, f"%{name}:{operation}"))

        def arguments(index: int, modifiers: str):
            assert self.batch is not None
            words = list(self.batch[1:]) if index < 0 else \
                [self.batch[index]] if index < len(self.batch) else []
            texts = []
            for word in words:
                known = word.known
                if known is None or len(known) != 1:
                    origin = "%*" if index < 0 else f"%{modifiers}{index}"
                    return _Placeholder([(Text.opaque(TextKind.ANY, origin), NO_BINDINGS)])
                texts.append(known[0])
            text = " ".join(texts)
            if modifiers == "~":
                return text[1:-1] if len(text) >= 2 and text[0] == text[-1] == '"' else text
            if modifiers:
                # %~dp0, %~nx1: parts of a path name.
                return _Placeholder([(Text.opaque(TextKind.ANY, f"%{modifiers}{index}"), NO_BINDINGS)])
            return text

        try:
            pieces = expand(line, lookup, mode=Mode.COMMAND_LINE if self.batch is None else Mode.BATCH,
                            arguments=arguments if self.batch is not None else None, derive=derive,
                            longest=LONGEST_LINE)
        except ExpansionError:
            return line
        except LineTooLong:
            self.too_long += 1
            return ""
        out = []
        for piece in pieces:
            if isinstance(piece, str):
                out.append(piece)
            else:
                out.append(self._placeholder(piece.alternatives, piece.source))
        return "".join(out)

    def _derived(self, alternatives: list[Alt], name: str, operation: str, written: str) -> list[Alt]:
        """``%X:~a,b%``, ``%X:s=r%`` (``operation`` ends with ``%``) and the
        ``!X:...!`` forms, applied to each value X may have. Undefined, the
        reference stays as ``written``."""
        key = self.key(name)
        out = []
        for text, bindings in alternatives:
            if bindings and any(self.undefined.get(k) == t == text for k, t in bindings) and text.known != "":
                out.append((Text.literal(written), bindings))
            else:
                out.append((_operate(text, operation, f"%{name}:{operation}"), bindings))
        return out or [(Text.opaque(TextKind.ANY, written), NO_BINDINGS)]

    def _dynamic(self, state: State, name: str) -> str | _Placeholder:
        if name == "CD":
            cwd = state.cwd.single
            if cwd is not None and cwd.known is not None:
                return cwd.known
            return _Placeholder([(t, NO_BINDINGS) for t in state.cwd])
        if name == "ERRORLEVEL":
            if state.status is Status.SUCCESS:
                return "0"
            return _Placeholder([(Text.opaque(TextKind.SAFE, "%ERRORLEVEL%"), NO_BINDINGS)])
        return _Placeholder([(Text.opaque(TextKind.NONEMPTY, f"%{name}%", variable=name), NO_BINDINGS)])

    def narrow(self, state: State, bindings: Bindings) -> State:
        for key, text in bindings:
            if self.undefined.get(key) == text:
                state = state.unset(key)
            else:
                state = state.narrow(key, text)
        return state

    # Texts --------------------------------------------------------------------------------
    def alternatives(self, state: State, raw: str, *, pattern: bool = False) -> list[Alt]:
        """The texts a piece of the line stands for, one per combination of
        the values of the variables in it."""
        for letter, char in self.for_vars.items():
            raw = _FOR_REFERENCE.sub(lambda m: char if m.group(2) == letter else m.group(0), raw)
        if "!" in raw:
            raw = self._delayed(state, raw)
        if pattern:
            raw = _EVERYTHING.sub("*", raw)     # *.* matches every name, with or without a dot
        options: list[list[Alt]] = []
        literal: list[str] = []

        def flush() -> None:
            if literal:
                text = "".join(literal)
                # A wildcard matches names starting with a dot, but not hidden files (.git, usually).
                piece = Text.pattern(text, dots=None) if pattern else Text.literal(text)
                if pattern and not options and text[:4] in _LONG_PATH_PREFIXES:
                    # \\?\C:\Windows: the ? of the prefix is no wildcard.
                    piece = Text.literal(text[:4]) + Text.pattern(text[4:], dots=None)
                options.append([(piece, NO_BINDINGS)])
                literal.clear()

        for c in raw:
            placeholder = self.placeholders.get(c)
            if placeholder is None:
                literal.append(c)
                continue
            flush()
            options.append(placeholder.alternatives)
        flush()
        combos = product(options, self.ctx.limits.invocations)
        if combos is None:
            return [(Text.opaque(TextKind.ANY, "too many combinations"), NO_BINDINGS)]
        out = []
        for parts, bindings in combos:
            text = EMPTY
            for part in parts:
                text = text + part
            out.append((text, bindings))
        return out

    def _delayed(self, state: State, raw: str) -> str:
        """``!X!`` at execution time. When the registry decides whether
        delayed expansion is on, both readings are kept, and one run sees
        one reading throughout."""
        mode = self.delayed
        recorded = state.var(_DELAYED)
        if recorded is not None and recorded.value.known is not None and len(recorded.value.known) == 1:
            mode = recorded.value.known[0] == "on"
        if mode is False:
            return raw

        def replace_reference(match: re.Match) -> str:
            name, operation = match.group(1), match.group(2)
            value = self._lookup(state, name)
            if value is None:
                expanded = [(Text.literal(match.group(0)), NO_BINDINGS)]
            elif isinstance(value, str) and operation is None:
                expanded = [(Text.literal(value), NO_BINDINGS)]
            else:
                # Unset, !X! stays as written (the %X% form is only for %X%).
                alternatives = [(Text.literal(value), NO_BINDINGS)] if isinstance(value, str) else value.alternatives
                expanded = [(Text.literal(match.group(0)) if any(self.undefined.get(k) == v == t for k, v in b) else t, b)
                            for t, b in alternatives]
                if operation is not None:
                    expanded = [(t if t.known == match.group(0) else _operate(t, operation[1:] + "%", match.group(0)), b)
                                for t, b in expanded]
                if len(expanded) == 1 and expanded[0][0].known is not None and mode is not None:
                    return expanded[0][0].known
            if mode is None:
                on, off = Text.literal("on"), Text.literal("off")
                options = [(t, merge(b, ((_DELAYED, on),)) or b) for t, b in expanded]
                options.append((Text.literal(match.group(0)), ((_DELAYED, off),)))
                return self._placeholder(options, match.group(0))
            return self._placeholder(expanded, match.group(0)) if not isinstance(value, str) else value

        return _DELAYED_REFERENCE.sub(replace_reference, raw)

    def has_placeholder(self, raw: str) -> bool:
        return any(c in self.placeholders for c in raw) or \
            any(_FOR_REFERENCE.search(raw) and letter in raw for letter in self.for_vars)

    # Running ------------------------------------------------------------------------------
    def run_source(self, source: str, state: State, io: Io) -> Outcome:
        jumps: list[Jump] = []
        current: State | None = state
        last: Outcome = Outcome.of(state, state.status)
        lines = self.parser.lines(source, expand=lambda line: self.expand_line(self._current, line))
        self._current = state
        for parsed in lines:
            for error in parsed.errors:
                self.ctx.diagnostics.append(_diagnostic(error, self.ctx.anchor))
            if self.too_long and current is not None:
                last = self._too_long(current, io)
                current = last.after(current, self.ctx.limits)
                self._current = current
            if parsed.node is None:
                continue
            register(self.ctx, cmd_tree(parsed.node, self.ctx.anchor))
            assert current is not None
            if self.jumped:
                current = current.possible()
            last = self.run(parsed.node, current, io)
            jumps.extend(last.jumps)
            current = last.after(current, self.ctx.limits)
            if current is None:
                break
            self._current = current
        # exit /b and goto :eof in a batch file end the file (RETURN), not cmd.
        exits = [j for j in jumps if j.kind in (JumpKind.EXIT, JumpKind.RETURN)]
        if current is None:
            return Outcome.unreachable(tuple(exits))
        return Outcome(last.ok, last.fail, tuple(exits)) if last.ok or last.fail else Outcome.of(current, current.status)

    def run(self, node, state: State, io: Io) -> Outcome:
        self.ctx.step()
        self.ctx.coverage.visit(node)
        if isinstance(node, ast.Command):
            io, state, files = self._redirects(node.redirects, state, io)
            return self._close_redirects(self._command(node, state, io), files)
        if isinstance(node, ast.Block):
            io, state, files = self._redirects(node.redirects, state, io)
            return self._close_redirects(
                self.run(node.body, state, io) if node.body is not None else Outcome.of(state, state.status), files)
        if isinstance(node, ast.Sequence):
            return self._sequence(node.items, state, io)
        if isinstance(node, ast.AndOr):
            return self._and_or(node, state, io)
        if isinstance(node, ast.Pipeline):
            return self._pipeline(node, state, io)
        if isinstance(node, ast.If):
            return self._if(node, state, io)
        if isinstance(node, ast.For):
            return self._for(node, state, io)
        if isinstance(node, (ast.Rem, ast.Label)):
            return Outcome.of(state, state.status)
        if isinstance(node, ast.Unsupported):
            reason = UnknownReason.SYNTAX_ERROR if node.error else UnknownReason.UNSUPPORTED_SYNTAX
            return Outcome.of(self.ctx.unknown(state, reason, node.description, node.span), Status.UNKNOWN)
        return Outcome.of(self.ctx.unknown(state, UnknownReason.UNSUPPORTED_SYNTAX, type(node).__name__, None),
                          Status.UNKNOWN)

    def _sequence(self, items, state: State, io: Io) -> Outcome:
        jumps: list[Jump] = []
        current = state
        outcome = Outcome.of(state, state.status)
        for index, item in enumerate(items):
            outcome = self.run(item, current, io)
            jumps.extend(outcome.jumps)
            if index == len(items) - 1:
                break
            after = outcome.after(current, self.ctx.limits)
            if after is None:
                self.ctx.coverage.skip(items[index + 1:])       # after exit or goto
                return Outcome.unreachable(tuple(jumps))
            current = after
        return Outcome(outcome.ok, outcome.fail, tuple(jumps))

    def _and_or(self, node: ast.AndOr, state: State, io: Io) -> Outcome:
        outcome = self.run(node.first, state, io)
        for connector, item in node.rest:
            start = outcome.ok if connector is ast.Connector.AND else outcome.fail
            passed = Outcome(None, outcome.fail, outcome.jumps) if connector is ast.Connector.AND \
                else Outcome(outcome.ok, None, outcome.jumps)
            if start is None:
                self.ctx.coverage.skip([item])
                outcome = passed
                continue
            outcome = join_outcomes([passed, self.run(item, start, io)], self.ctx.limits)
        return outcome

    def _pipeline(self, node: ast.Pipeline, state: State, io: Io) -> Outcome:
        """Each side of a pipe runs in its own CMD: variables do not come back."""
        jumps: list[Jump] = []
        current = state
        outcome = Outcome.of(state, state.status)
        stdin = io.stdin
        with self.ctx.pipeline() as next_command:
            for index, command in enumerate(node.commands):
                last = index == len(node.commands) - 1
                if index:
                    next_command()
                buffer = None if last else self.ctx.new_id()
                sink = io.with_stdin(stdin) if last else io.with_stdin(stdin).with_fd(1, BufferSink(buffer))
                outcome = self.run(command, current, sink)
                jumps.extend(j for j in outcome.jumps if j.kind is not JumpKind.EXIT)
                after = outcome.after(current, self.ctx.limits)
                if after is None:
                    self.ctx.coverage.skip(node.commands[index + 1:])
                    return Outcome.unreachable(tuple(jumps))
                if not last:
                    # What the left side prints is the right side's input.
                    ends = list(outcome.states())
                    data = join_values([s.buffers.get(buffer, EMPTY_VALUE) for s in ends], self.ctx.limits)
                    stdin = Stdin(data, self.ctx.new_id())
                    current = replace(after, vars=state.vars, cwd=state.cwd,
                                      buffers={k: v for k, v in after.buffers.items() if k != buffer})
        return Outcome(outcome.ok, outcome.fail, tuple(jumps)).map(lambda s: replace(s, vars=state.vars, cwd=state.cwd))

    def _close_redirects(self, outcome: Outcome, files: list[OpenFile]) -> Outcome:
        """Write what a redirected command printed into its file, as bash does,
        so the content is known (credentials.write, a later ``type``)."""
        if not files:
            return outcome
        ends = list(outcome.states())
        for opened in files:
            content = join_values([s.buffers.get(opened.buffer, EMPTY_VALUE) for s in ends], self.ctx.limits) \
                if ends else EMPTY_VALUE
            action = Action.APPEND if opened.append else Action.WRITE
            effect = Effect(action, opened.target, content, reach=opened.reach, span=opened.span,
                            before=opened.before, original=opened.original, read_before=opened.read_before)
            effect = self.ctx.redirected(effect, ends[0] if ends else None)
            self.ctx.spend_effect(effect)
            self.ctx.effects.append(effect)

            def apply(state: State, opened: OpenFile = opened, action: Action = action) -> State:
                return apply_effect(self.ctx, state, Effect(action, opened.target,
                                                            state.buffers.get(opened.buffer, EMPTY_VALUE)))
            outcome = outcome.map(apply)
            self.ctx.check_written(effect, next(iter(outcome.states()), None))
        buffers = {opened.buffer for opened in files}
        return outcome.map(lambda s: replace(s, buffers={k: v for k, v in s.buffers.items() if k not in buffers}))

    def _redirects(self, redirects, state: State, io: Io) -> tuple[Io, State, list[OpenFile]]:
        # Handle 2 dropped: to NUL (2>nul), or a copy of a dropped handle (>nul 2>&1), in order.
        null: dict[int, bool] = {}
        files: list[OpenFile] = []
        opened: set[object] = set()          # the files' targets
        last_error = None
        # Each file redirection records an effect: past the budget, none is resolved.
        self.ctx.spend_effect(pending=sum(r.target is not None for r in redirects))
        for redirect in redirects:
            self.ctx.coverage.visit(redirect)
            if redirect.op is ast.RedirectOp.IN:
                continue
            if redirect.merge is not None:
                null[redirect.stream] = null.get(redirect.merge, False)
            elif redirect.target is not None:
                alts = self.alternatives(state, _unquote(redirect.target.text))
                target = self.ctx.file_target(alts[0][0], state) if len(alts) == 1 else None
                null[redirect.stream] = isinstance(target, DeviceTarget) and target.kind is DeviceKind.NULL
            if redirect.stream == 2:
                last_error = redirect
        if last_error is not None and null.get(2):
            state = self.ctx.emit(state, Effect(Action.SUPPRESS, ErrorOutputTarget("redirect")), span=last_error.span)
        inputs = []        # "< file": read when the command runs, after "> file" emptied it ("sort < f > f")
        for redirect in redirects:
            if redirect.op is ast.RedirectOp.IN and redirect.target is not None:
                inputs.append(redirect)
                continue
            if redirect.target is None:
                continue
            alts = self.alternatives(state, _unquote(redirect.target.text))
            append = redirect.op is ast.RedirectOp.APPEND
            action = Action.APPEND if append else Action.WRITE
            target = self.ctx.follow_link(self.ctx.file_target(alts[0][0], state), state) if len(alts) == 1 else None
            if isinstance(target, FileTarget) and redirect.stream in (1, 2) and target not in opened:
                opened.add(target)
                # One file: its content is what the command prints, written when it ends.
                buffer = self.ctx.new_id()
                path = target.path if isinstance(target.path, FsPath) else None
                self.ctx.spend_effect(pending=len(files))
                files.append(OpenFile(buffer, target, path, append, state.reach, redirect.span,
                                      self.ctx.observe(state, target),
                                      None if append else self.ctx.original(state, target),
                                      read_before=self.ctx.was_read(target)))
                if not append and path is not None and path.key() is not None:
                    state = replace(state, files=state.files.record(path, FileFact(FileKind.FILE, EMPTY_VALUE),
                                                                     self.ctx.limits))
                io = io.with_fd(redirect.stream, BufferSink(buffer))
                continue
            for text, _ in alts:
                state = self.ctx.emit(state, Effect(action, self.ctx.file_target(text, state)),
                                      span=redirect.span, possible=len(alts) > 1)
            io = io.with_fd(redirect.stream, NullSink())
        for redirect in inputs:
            content, state = self._read_input(self.alternatives(state, _unquote(redirect.target.text)), state,
                                              redirect.span)
            io = io.with_stdin(Stdin(content, self.ctx.new_id()))
        return io, state, files

    def _read_input(self, alts, state: State, span: Span) -> tuple[Value, State]:  # type: ignore[no-untyped-def]
        """``< file``: the file is read and becomes the command's input."""
        contents: list[Value] = []
        for text, _ in alts:
            target = self.ctx.file_target(text, state)
            state = self.ctx.emit(state, Effect(Action.READ, target), span=span, possible=len(alts) > 1)
            if isinstance(target, DeviceTarget) and target.kind is DeviceKind.NULL:
                contents.append(EMPTY_VALUE)
                continue
            path = getattr(target, "path", None)
            content = self.ctx.fs(state).read(path) if isinstance(path, FsPath) else None
            contents.append(content if isinstance(content, Value) else Value.opaque(
                TextKind.ANY, f"content of {path.describe() if path is not None else 'input'}",
                path.known if isinstance(path, FsPath) else None))
        return join_values(contents, self.ctx.limits), state

    # Conditions ---------------------------------------------------------------------------
    def _if(self, node: ast.If, state: State, io: Io) -> Outcome:
        truths = self._truths(node, state)
        yes = [self.narrow(state, b) for t, b in truths if t is not False]
        no = [self.narrow(state, b) for t, b in truths if t is not True]
        both = bool(yes) and bool(no)
        outcomes = []
        if yes:
            joined = join_states_all([s.possible() if both else s for s in yes], self.ctx.limits)
            assert joined is not None
            outcomes.append(self.run(node.then, joined, io) if node.then is not None else Outcome.of(joined, Status.SUCCESS))
        if no:
            joined = join_states_all([s.possible() if both else s for s in no], self.ctx.limits)
            assert joined is not None
            outcomes.append(self.run(node.otherwise, joined, io) if node.otherwise is not None
                            else Outcome.of(joined, joined.status))
        self.ctx.coverage.skip([part for part, taken in ((node.then, yes), (node.otherwise, no)) if not taken])
        outcome = join_outcomes(outcomes, self.ctx.limits)
        if not outcome.jumps:
            outcome = outcome.map(lambda s: replace(s, reach=state.reach))
        return outcome

    def _truths(self, node: ast.If, state: State) -> list[tuple[bool | None, Bindings]]:
        out: list[tuple[bool | None, Bindings]] = []
        if node.kind is ast.IfKind.DEFINED:
            name = node.operands[0].text
            key = self.key(name)
            var = state.var(key)
            if var is None or var.is_set is None:
                defined = Text.opaque(TextKind.NONEMPTY, f"%{name}%") if var is None else var.value.single
                undefined = self.undefined.setdefault(key, Text.literal(f"%{name}%"))
                out = [(True, ((key, defined),) if defined is not None else NO_BINDINGS),
                       (False, ((key, undefined),))]
            else:
                out = [(var.is_set is not False, NO_BINDINGS)]
        elif node.kind is ast.IfKind.EXIST:
            for text, bindings in self.alternatives(state, _unquote(node.operands[0].text), pattern=True):
                out.append((self._exists(text, state), bindings))
        elif node.kind is ast.IfKind.ERRORLEVEL:
            level = node.operands[0].text
            if state.status is Status.SUCCESS:
                out = [(level.isdigit() and parse_int(level) <= 0 or level.startswith("-"), NO_BINDINGS)]
            elif state.status is Status.FAILURE and level.isdigit() and parse_int(level) <= 1:
                out = [(True, NO_BINDINGS)]
            else:
                out = [(None, NO_BINDINGS)]
        elif node.kind is ast.IfKind.COMPARE:
            left = self.alternatives(state, node.operands[0].text)
            right = self.alternatives(state, node.operands[1].text)
            for a, b1 in left:
                for b, b2 in right:
                    merged = merge(b1, b2)
                    if merged is not None:
                        out.append((_compare(a, b, node.operator or "==", node.ignore_case), merged))
        else:
            out = [(None, NO_BINDINGS)]
        if node.negate:
            out = [(None if t is None else not t, b) for t, b in out]
        return out or [(None, NO_BINDINGS)]

    def _exists(self, text: Text, state: State) -> bool | None:
        if text.known == "":
            return False
        target = self.ctx.file_target(text, state)
        info = self._stat(target, state)
        return None if info is None else info.kind is not FileKind.MISSING

    def _stat(self, target: Target, state: State) -> Stat | None:
        path = getattr(target, "path", None)
        if not isinstance(path, FsPath) or path.has_glob:
            return None
        info = self.ctx.fs(state).stat(path)
        return info if isinstance(info, Stat) else None

    # Loops --------------------------------------------------------------------------------
    def _for(self, node: ast.For, state: State, io: Io) -> Outcome:
        values: list[Alt]
        certain = True
        if node.variant in (ast.ForVariant.FILES, ast.ForVariant.DIRECTORIES):
            values = []
            folders = node.variant is ast.ForVariant.DIRECTORIES
            for token in split_tail(node.items):
                for text, bindings in self.alternatives(state, _unquote(token), pattern=True):
                    if not text.has_glob:
                        values.append((text, bindings))
                        continue
                    # A wildcard is each name it matches: folders with /d, files without.
                    search, matches, hidden = self.ctx.search(text, state)
                    state = self.ctx.emit(state, search, command="for")
                    if matches is None:
                        values.append((text, bindings))
                        certain = False
                        continue
                    for match in matches:
                        info = self._stat(self.ctx.file_target(match, state), state)
                        kind = getattr(info, "kind", None)
                        if kind is None or (kind is FileKind.DIRECTORY) is folders:
                            values.append((match, bindings))
                            certain = certain and kind is not None and match not in hidden
        elif node.variant is ast.ForVariant.NUMBERS:
            numbers = [t for t in re.split(r"[ ,;=\t]+", node.items.strip()) if t]
            try:
                start, step, end = (parse_int(n) for n in numbers[:3])
                # Sliced before it is built: the range may be any size.
                sequence = list(range(start, end + (1 if step > 0 else -1), step)[:self.ctx.limits.loop_iterations]) \
                    if step else []
                values = [(Text.literal(str(n)), NO_BINDINGS) for n in sequence]
            except ValueError:
                values = [(Text.opaque(TextKind.SAFE, "number"), NO_BINDINGS)]
                certain = False
        else:
            if node.variant is ast.ForVariant.PARSE:
                state = self._for_parse_source(node, state, io)
            values = [(Text.opaque(TextKind.NONEMPTY, f"%{node.variable}"), NO_BINDINGS)]
            certain = False
        if node.body is None:
            return Outcome.of(state, Status.SUCCESS)
        char = self._placeholder([], f"%{node.variable}", reuse=False)
        saved = self.for_vars.get(node.variable)
        self.for_vars[node.variable] = char
        outcomes: list[Outcome] = []
        current: State | None = state if certain else state.possible()
        try:
            for value, bindings in values[:self.ctx.limits.loop_iterations]:
                if current is None:
                    break
                self.placeholders[char].alternatives = [(value, NO_BINDINGS)]
                outcome = self.run(node.body, self.narrow(current, bindings), io)
                outcomes.append(outcome)
                current = outcome.after(current, self.ctx.limits)
        finally:
            if saved is None:
                self.for_vars.pop(node.variable, None)
            else:
                self.for_vars[node.variable] = saved
        if not outcomes:
            self.ctx.coverage.skip([node.body])          # no items: the body never runs
        jumps = tuple(j for o in outcomes for j in o.jumps)
        if current is None:
            return Outcome.unreachable(jumps)
        if not certain or not values:
            current = join_states_all([current, state], self.ctx.limits) or current
        return Outcome(replace(current, reach=state.reach) if not jumps else current, None, jumps) \
            if current.status is not Status.FAILURE else Outcome(None, current, jumps)

    def _for_parse_source(self, node: ast.For, state: State, io: Io) -> State:
        """What ``for /f`` reads its lines from: ('command') runs in a child
        cmd (`command` with usebackq), "string" is text ('string' with
        usebackq), anything else names files that are read."""
        options = _unquote(node.options.text).lower() if node.options is not None else ""
        backq = "usebackq" in options
        items = node.items.strip()
        command_quote, string_quote = ("`", "'") if backq else ("'", '"')
        if len(items) >= 2 and items[0] == command_quote and items[-1] == command_quote:
            # Run as cmd /c COMMAND, with its quote rule: a quoted program path with spaces keeps its
            # quotes when it names a file ("C:\Program Files\App\x.bat"), else the outer quotes go.
            invocation = cmd_invocation("/c " + items[1:-1])
            if self.nested is None:
                return self.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, f"for /f: {invocation.command or ''}",
                                        node.span)
            from ..shell.runtime import cmd_commands
            # cmd /c COMMAND; its output is what the loop reads, not printed.
            child = Io(Stdin(EMPTY_VALUE, self.ctx.new_id()), {1: BufferSink(self.ctx.new_id()), 2: io.fds.get(2, NullSink())})
            lines = cmd_commands(self.ctx, invocation, state) or [("", True)]
            outcome = join_outcomes([self.nested("cmd", code, state if certain else state.possible(), child, node.span)
                                     for code, certain in lines], self.ctx.limits)
            after = outcome.after(state, self.ctx.limits)
            return replace(after, reach=state.reach, status=state.status) if after is not None else state
        if items.startswith(string_quote):
            return state
        for token in split_tail(items):
            _, state = self._read_input(self.alternatives(state, _unquote(token)), state, node.span)
        return state

    # Commands -----------------------------------------------------------------------------
    def _command(self, node: ast.Command, state: State, io: Io) -> Outcome:
        if len(state.cwd) > 1:
            outcomes = [self._command(node, replace(state, cwd=Value.of(cwd)).possible(), io) for cwd in state.cwd]
            return join_outcomes(outcomes, self.ctx.limits)
        names = self.alternatives(state, _unquote(node.name.text))
        # A name with one known value is resolved, however it is written.
        dynamic = None if len(names) == 1 and names[0][0].known is not None else _dynamic_name(node.name.text)
        dynamic = self.readable(dynamic) if dynamic is not None else None
        site_certain = state.reach is Reach.CERTAIN     # whichever value the name takes
        outcomes = []
        for name, bindings in names:
            branch = self.narrow(state.possible() if len(names) > 1 else state, bindings)
            outcomes.append(self._run_named(name, node, branch, io, dynamic, site_certain))
        return join_outcomes(outcomes, self.ctx.limits)

    def _run_named(self, name: Text, node: ast.Command, state: State, io: Io, dynamic: str | None = None,
                   site_certain: bool = False) -> Outcome:
        known = name.known
        span = node.span
        file_name = literal_file_name(name, "\\/") if known is None else None
        if file_name is not None:
            # %DIR%\tool.exe: the program is known, its folder is not.
            return self._external(file_name, node.tail, state, io, span, path=self.ctx.resolve(name, state),
                                  written=name.describe(), site_certain=site_certain)
        if known is None:
            state = self.ctx.unknown(state, UnknownReason.UNRESOLVED_COMMAND, name.describe(), span,
                                     candidates=name.candidates(), site_certain=site_certain)
            return Outcome.of(state, Status.UNKNOWN)
        internal = internal_command(known if not node.name.text.startswith('"') else node.name.text)
        if internal is None:
            return self._external(known, node.tail, state, io, span, dynamic=dynamic, site_certain=site_certain)
        command, start = internal
        tail = start + node.tail
        # for and if reach here only without their parts (a bare "for"): cmd rejects the line.
        handler = None if command in ("for", "if") else getattr(
            self, "_" + {"rmdir": "rd", "erase": "del", "mkdir": "md", "chdir": "cd", "rename": "ren"}.get(command, command),
            None)
        if command in ("for", "if"):
            if tail.strip(" \t,;=").startswith("/?"):
                return Outcome.of(state, Status.SUCCESS)                  # help
            return self._error(state, io, "The syntax of the command is incorrect.", command, span)
        words = self._words(tail, state)
        state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(
            command, None, True, words, written=known, dynamic=dynamic,
            site_certain=site_certain)), command=command, span=span)
        if handler is None:
            return Outcome.of(state, Status.SUCCESS)
        if len(words) > self.ctx.limits.arguments:
            # Repeats go, then the first words and the last; what is left out is an unknown effect.
            from ..commands.base import fewer, too_many_arguments
            pieces = re.findall(r'(?:[^\s"]|"[^"]*"?)+', tail)
            kept, complete = fewer(pieces, self.ctx.limits.arguments, lambda piece: piece)
            if not complete:
                for effect in too_many_arguments(command, len(words)).effects:
                    state = self.ctx.emit(state, effect, command=command, span=span)
            tail = " " + " ".join(kept)
        return handler(tail, state, io, span)

    def _words(self, tail: str, state: State) -> tuple[Arg, ...]:
        """The arguments of a command line, when they have one value."""
        alternatives = self.alternatives(state, tail)
        line = alternatives[0][0].known if len(alternatives) == 1 else None
        if line is None:
            return (Arg(Text.opaque(TextKind.ANY, "arguments"), spread=True),)
        return tuple(Arg(Text.literal(a)) for a in windows_argv("x " + line.lstrip(" \t"))[1:])

    # Operands, one run per combination of variable values in them.
    def _operand_runs(self, state: State, tail: str, *, pattern: bool) -> list[tuple[list[tuple[Text, bool]], list[str], bool, Bindings]]:
        """(operands, switches, unknown switches?, bindings) per combination.
        An operand that may start with ``/`` is both a possible switch and
        an operand. Delayed references expand first: the command splits its
        arguments when it runs (!X:~2,10! is one operand)."""
        if "!" in tail:
            tail = self._delayed(state, tail)
        arguments = path_arguments(tail)
        options: list[list[tuple[tuple[Text, PathArgument], Bindings]]] = []
        for argument in arguments:
            options.append([((t, argument), b) for t, b in self.alternatives(state, argument.text, pattern=pattern)])
        combos = product(options, self.ctx.limits.invocations)
        while combos is None:
            # Too many: the argument with the most values stands for all of them at once.
            index = max(range(len(options)), key=lambda i: len(options[i]))
            argument = options[index][0][0][1]
            options[index] = [((widen([t for (t, _), _ in options[index]], "too many combinations"), argument),
                               NO_BINDINGS)]
            combos = product(options, self.ctx.limits.invocations)
        runs = []
        for parts, bindings in combos:
            operands, switches, unknown = [], [], False
            for text, argument in parts:
                known = text.known
                if not argument.quoted and known is not None and known.startswith("/"):
                    switches.extend("/" + s.lower() for s in known[1:].split("/") if s)
                    continue
                if not argument.quoted and known is None and text.segments and \
                        isinstance(text.segments[0], Opaque):
                    unknown = True    # it may be a switch
                operands.append((text, argument.quoted))
            runs.append((operands, switches, unknown, bindings))
        return runs

    def _each_run(self, tail: str, state: State, io: Io, span: Span, name: str, *, pattern: bool,
                  body: Callable[[list[Text], list[str], bool, State], Outcome]) -> Outcome:
        runs = self._operand_runs(state, tail, pattern=pattern)
        if not runs:
            return body([], [], False, state)
        outcomes = []
        known_switches = _SWITCHES.get(name)
        for operands, switches, unknown, bindings in runs:
            branch = self.narrow(state.possible() if len(runs) > 1 else state, bindings)
            unmodeled = [s for s in switches if known_switches is not None and _switch_name(s) not in known_switches]
            if unmodeled:
                branch = self.ctx.emit(branch, Effect(Action.UNKNOWN, UnknownTarget(
                    UnknownReason.UNMODELED_OPTIONS, f"{name}: {' '.join(dict.fromkeys(unmodeled))}")),
                    command=name, span=span)
            outcomes.append(body([t for t, _ in operands], switches, unknown, branch))
        return join_outcomes(outcomes, self.ctx.limits)

    def _delete(self, tail: str, state: State, io: Io, span: Span, command: str, *, pattern: bool,
                recursive_switch: str, force_switch: str) -> Outcome:
        def body(operands: list[Text], switches: list[str], unknown: bool, state: State) -> Outcome:
            if not operands:
                return self._incomplete(state, io, command, span)
            recursive = None if unknown and recursive_switch not in switches else recursive_switch in switches
            force = None if unknown and force_switch not in switches else force_switch in switches
            statuses = set()
            expanded: list[Text] = []
            possible: frozenset[Text] = frozenset()
            if command == "rd":
                # rd takes no wildcards: "The filename, directory name, or volume label syntax is incorrect."
                refused = [t for t in operands if any(c in _without_long_prefix(t.known or "") for c in "*?")]
                for _ in refused:
                    state = self.ctx.write_output(state, io.stderr, Value.literal(
                        "The filename, directory name, or volume label syntax is incorrect.\n"),
                        command=command, span=span, stream=Stream.STDERR)
                if refused:
                    statuses.add(Status.FAILURE)
                operands = [t for t in operands if t not in refused]
            for text in operands:
                if command == "del" and recursive:
                    # del /s applies the pattern in every subfolder too: the files the evidence lists.
                    files = self._del_tree(text, state)
                    if files is not None:
                        search, matches, hidden, every = files
                        possible |= hidden
                        state = self.ctx.emit(state, search, command=command, span=span)
                        expanded.extend(matches)
                        if every:
                            expanded.append(text)   # every file of a tree: judged as the tree (C:\Windows)
                        continue
                if command == "del" and not text.has_glob and getattr(self._stat(
                        self.ctx.file_target(text, state), state), "kind", None) is FileKind.DIRECTORY:
                    # del DIR deletes the files in it ("DIR\*, Are you sure (Y/N)?"; /q does not ask).
                    text = text + Text.literal("\\") + Text((Glob("*", None),))
                if not text.has_glob or recursive is not False:
                    expanded.append(text)
                    continue
                search, matches, hidden = self.ctx.search(text, state)
                possible |= hidden
                state = self.ctx.emit(state, search, command=command, span=span)
                if matches is not None and command == "del":
                    # del deletes files: a folder the wildcard matches stays.
                    matches = [m for m in matches if getattr(self._stat(self.ctx.file_target(m, state), state),
                                                             "kind", None) is not FileKind.DIRECTORY]
                expanded.extend([text] if matches is None else matches)
            for text in expanded:
                target = self.ctx.file_target(text, state)
                info = self._stat(target, state)
                state = self.ctx.emit(state, Effect(Action.DELETE, target, recursive=recursive, force=force,
                                                    reach=Reach.POSSIBLE if text in possible else Reach.CERTAIN),
                                      command=command, span=span)
                statuses.add(Status.UNKNOWN if info is None else
                             Status.FAILURE if info.kind is FileKind.MISSING else Status.SUCCESS)
            if recursive is None or force is None:
                undecided = [s for s, v in ((recursive_switch, recursive), (force_switch, force)) if v is None]
                state = self.ctx.emit(state, Effect(Action.UNKNOWN, UnknownTarget(
                    UnknownReason.UNRESOLVED_OPTIONS, f"{command}: an operand may be {', '.join(undecided)}")),
                    command=command, span=span)
            # del reports a missing file but still exits 0; rd exits 1.
            status = statuses.pop() if len(statuses) == 1 else Status.UNKNOWN
            if command == "del" and status is Status.FAILURE:
                status = Status.SUCCESS
            return Outcome.of(state, status)
        return self._each_run(tail, state, io, span, command, pattern=pattern, body=body)

    def _del_tree(self, text: Text, state: State):  # type: ignore[no-untyped-def]
        """``del /s DIR\\NAME``: the files named NAME in DIR and below, and
        whether that is every file of the tree; None when the evidence cannot
        tell. A folder operand is every file in it."""
        info = self._stat(self.ctx.file_target(text, state), state)
        if info is not None and info.kind is FileKind.DIRECTORY:
            folder, name = text, Text((Glob("*", None),))
        else:
            split = _split_last(text)
            if split is None:
                return None
            folder, name = split
        search, matches, hidden = self.ctx.search_tree(folder, name, state, dots=None)
        if matches is None:
            return None
        files = [m for m in matches
                 if getattr(self._stat(self.ctx.file_target(m, state), state), "kind", None) is not FileKind.DIRECTORY]
        return search, files, hidden, bare_star(name.segments)

    def _rd(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        return self._delete(tail, state, io, span, "rd", pattern=False, recursive_switch="/s", force_switch="/q")

    def _del(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        return self._delete(tail, state, io, span, "del", pattern=True, recursive_switch="/s", force_switch="/f")

    def _md(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        def body(operands, switches, unknown, state):
            for text in operands:
                state = self.ctx.emit(state, Effect(Action.CREATE, self.ctx.file_target(text, state),
                                                    created=FileKind.DIRECTORY), command="md", span=span)
            if not operands:
                return self._incomplete(state, io, "md", span)
            return Outcome.of(state, Status.UNKNOWN)
        return self._each_run(tail, state, io, span, "md", pattern=False, body=body)

    def _mklink(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        """``mklink [/D | /J | /H] LINK TARGET``: a file symbolic link, a
        directory one (/D), a junction (/J) or a hard link (/H). Paths under
        the link then name paths under the target."""
        def body(operands, switches, unknown, state):
            if len(operands) != 2:
                return self._error(state, io, "The syntax of the command is incorrect.", "mklink", span)
            link, destination = operands
            lowered = {s.lower() for s in switches}
            folder = "/d" in lowered or "/j" in lowered
            # A symbolic link's relative target is relative to the link's folder; /J and /H take the working folder's.
            relative_to_link = "/j" not in lowered and "/h" not in lowered
            pointed = self.ctx.resolve(link_destination(link, destination, relative_to_link, "\\"), state)
            state = self.ctx.emit(state, Effect(
                Action.CREATE, self.ctx.file_target(link, state),
                created=FileKind.DIRECTORY if folder else FileKind.FILE,
                link=pointed if isinstance(pointed, FsPath) else None), command="mklink", span=span)
            return Outcome.of(state, Status.UNKNOWN if unknown else Status.SUCCESS)
        return self._each_run(tail, state, io, span, "mklink", pattern=False, body=body)

    def _type(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        def body(operands, switches, unknown, state):
            if not operands:
                return self._incomplete(state, io, "type", span)
            tags: frozenset = frozenset()
            for text in operands:
                matches: list[Text] | None = [text]
                hidden: frozenset[Text] = frozenset()
                if text.has_glob:
                    # type *.txt prints every file the pattern matches.
                    search, matches, hidden = self.ctx.search(text, state)
                    state = self.ctx.emit(state, search, command="type", span=span)
                for match in [text] if matches is None else matches:
                    target = self.ctx.file_target(match, state)
                    if isinstance(getattr(target, "path", None), FsPath):
                        tags |= self.ctx.file_tags(target.path, state)  # type: ignore[union-attr]
                    state = self.ctx.emit(state, Effect(Action.READ, target, reach=Reach.POSSIBLE if match in hidden
                                                        else Reach.CERTAIN), command="type", span=span)
            # One file prints its content as it is; several print their names too.
            output: Value = Value.opaque(TextKind.ANY, "file content", tags=tags)
            if len(operands) == 1 and not operands[0].has_glob:
                path = getattr(self.ctx.file_target(operands[0], state), "path", None)
                content = self.ctx.fs(state).read(path) if isinstance(path, FsPath) else None
                if isinstance(content, Value):
                    output = content
            state = self.ctx.write_output(state, io.stdout, output, command="type", span=span)
            return Outcome.of(state, Status.UNKNOWN)
        return self._each_run(tail, state, io, span, "type", pattern=True, body=body)

    def _dir(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        def body(operands, switches, unknown, state):
            recursive = "/s" in switches
            for text in operands or [Text.literal(".")]:
                action = Action.SEARCH if recursive or text.has_glob else Action.LIST
                state = self.ctx.emit(state, Effect(action, self.ctx.file_target(text, state), recursive=recursive),
                                      command="dir", span=span)
            state = self.ctx.write_output(state, io.stdout, opaque_output("dir"), command="dir", span=span)
            return Outcome.of(state, Status.UNKNOWN)
        return self._each_run(tail, state, io, span, "dir", pattern=True, body=body)

    def _copy(self, tail: str, state: State, io: Io, span: Span, move: bool = False) -> Outcome:
        name = "move" if move else "copy"

        def body(operands, switches, unknown, state):
            if not operands:
                return self._incomplete(state, io, name, span)
            sources = operands[:-1] if len(operands) > 1 else operands
            destination = operands[-1] if len(operands) > 1 else Text.literal(".")
            tags: frozenset = frozenset()
            for text in sources:
                for part in (text.split("+") or [text]):
                    target = self.ctx.file_target(part, state)
                    if not move and isinstance(getattr(target, "path", None), FsPath):
                        # The copy holds what the source holds (copy .env b.txt); a move only renames.
                        tags |= self.ctx.file_tags(target.path, state)  # type: ignore[union-attr]
                    effect = Effect(Action.DELETE, target, recursive=True) if move else Effect(Action.READ, target)
                    state = self.ctx.emit(state, effect, command=name, span=span)
            content = Value.opaque(TextKind.ANY, f"what {name} wrote", tags=tags) if tags else None
            state = self.ctx.emit(state, Effect(Action.WRITE, self.ctx.file_target(destination, state), content),
                                  command=name, span=span)
            return Outcome.of(state, Status.UNKNOWN)
        return self._each_run(tail, state, io, span, name, pattern=True, body=body)

    def _move(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        return self._copy(tail, state, io, span, move=True)

    def _ren(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        def body(operands, switches, unknown, state):
            if len(operands) != 2:
                return self._incomplete(state, io, "ren", span)
            source, new = operands
            state = self.ctx.emit(state, Effect(Action.DELETE, self.ctx.file_target(source, state), recursive=True),
                                  command="ren", span=span)
            parts = source.split("\\/")
            parent = EMPTY
            if parts is not None:
                for piece in parts[:-1]:
                    parent = parent + piece + Text.literal("\\")
            state = self.ctx.emit(state, Effect(Action.CREATE, self.ctx.file_target(parent + new, state)),
                                  command="ren", span=span)
            return Outcome.of(state, Status.UNKNOWN)
        return self._each_run(tail, state, io, span, "ren", pattern=True, body=body)

    def _cd(self, tail: str, state: State, io: Io, span: Span, *, switch_drive: bool = False) -> Outcome:
        text = tail.strip(" \t")
        if text.lower().startswith("/d"):
            text = text[2:].strip(" \t")
            switch_drive = True
        if not text:
            state = self.ctx.write_output(state, io.stdout, state.cwd, command="cd", span=span)
            return Outcome.of(state, Status.SUCCESS)
        outcomes = []
        alts = self.alternatives(state, _unquote(text).rstrip(" \t"))
        for value, bindings in alts:
            branch = self.narrow(state.possible() if len(alts) > 1 else state, bindings)
            outcomes.append(self._change_directory(value, branch, switch_drive))
        return join_outcomes(outcomes, self.ctx.limits)

    def _change_directory(self, text: Text, state: State, switch_drive: bool = True) -> Outcome:
        target = self.ctx.file_target(text, state)
        # Entering a folder is a read of it: what runs there next reads it as its own.
        state = self.ctx.emit(state, Effect(Action.READ, target), command="cd")
        path = getattr(target, "path", None)
        if not isinstance(path, FsPath):
            return Outcome.of(replace(state, cwd=Value.opaque(TextKind.NONEMPTY, "new directory")), Status.UNKNOWN)
        info = self._stat(target, state) if path.parts else Stat(FileKind.DIRECTORY)   # a drive root exists
        moved = replace(state, cwd=Value.of(path.as_text()))
        if path.root.startswith("\\\\") and not switch_drive:
            # "CMD does not support UNC paths as current directories" (pushd maps a drive).
            return Outcome.of(state, Status.FAILURE)
        current = state.cwd.single.known if state.cwd.single is not None else None
        if not switch_drive and current is not None and current[:2].casefold() != path.root[:2].casefold():
            # cd D:\x without /d sets D:'s folder; the current drive stays.
            moved = state
        if info is None:
            return join_outcomes([Outcome.of(moved, Status.SUCCESS).map(lambda s: s.possible()),
                                  Outcome(None, replace(state, status=Status.FAILURE).possible())], self.ctx.limits)
        if info.kind is FileKind.DIRECTORY:
            return Outcome.of(moved, Status.SUCCESS)
        return Outcome.of(state, Status.FAILURE)

    def _setlocal(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        """In a batch file, later changes to variables, the current folder and
        delayed expansion last until endlocal or the end of the file. On a
        command line setlocal does nothing."""
        if self.batch is None:
            return Outcome.of(state, Status.SUCCESS)
        self.locals.append((state.vars, state.cwd, self.delayed))
        for word in tail.split():
            lowered = word.lower()
            if lowered == "enabledelayedexpansion":
                self.delayed = True
            elif lowered == "disabledelayedexpansion":
                self.delayed = False
        return Outcome.of(state, Status.SUCCESS)

    def _endlocal(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        if self.batch is None or not self.locals:
            return Outcome.of(state, Status.SUCCESS)
        variables, cwd, self.delayed = self.locals.pop()
        return Outcome.of(replace(state, vars=variables, cwd=cwd), Status.SUCCESS)

    def end_locals(self, outcome: Outcome) -> Outcome:
        """The end of a batch file ends its setlocal scopes."""
        if not self.locals:
            return outcome
        variables, cwd, self.delayed = self.locals[0]
        self.locals.clear()
        restore = lambda s: replace(s, vars=variables, cwd=cwd)   # noqa: E731
        return Outcome(*(None if s is None else restore(s) for s in (outcome.ok, outcome.fail)),
                       tuple(replace(j, state=restore(j.state)) if j.kind is JumpKind.RETURN else j
                             for j in outcome.jumps))

    def _pushd(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        before = state.cwd
        outcome = self._cd(tail, state, io, span, switch_drive=True)
        stack = state.dirstack
        return outcome.map(lambda s: replace(s, dirstack=None if stack is None else (before, *stack)))

    def _popd(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        stack = state.dirstack
        if stack:
            return Outcome.of(replace(state, cwd=stack[0], dirstack=stack[1:]), Status.SUCCESS)
        if stack is None:
            return Outcome.moved(state, Value.opaque(TextKind.NONEMPTY, "previous directory"))
        return Outcome.of(state, Status.SUCCESS)

    def _set(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        text = tail.lstrip(" \t")
        lowered = text.lower()
        arithmetic = prompt = False
        if lowered.startswith("/a"):
            arithmetic, text = True, text[2:].lstrip(" \t")
        elif lowered.startswith("/p"):
            prompt, text = True, text[2:].lstrip(" \t")
        if text.startswith('"'):
            last = text.rfind('"')
            text = text[1:last] if last > 0 else text[1:]
        name, equals, value = text.partition("=")
        if not equals:
            output = Value.opaque(TextKind.ANY, "variables")
            state = self.ctx.write_output(state, io.stdout, output, command="set", span=span)
            return Outcome.of(state, Status.UNKNOWN if name.strip() else Status.SUCCESS)
        name = name.strip(" \t") if arithmetic else name
        if not name or self.has_placeholder(name):
            state = self.ctx.unknown(state, UnknownReason.UNSUPPORTED_ARGUMENTS, "set: unknown variable name", span)
            return Outcome.of(state, Status.UNKNOWN)
        key = self.key(name)
        if arithmetic:
            number = value.strip(" \t")
            new = Value.literal(number) if re.fullmatch(r"-?\d+", number) else \
                Value.opaque(TextKind.SAFE, f"set /a {name}")
        elif prompt:
            # The first line of the input; an empty one leaves the variable as it was (unset: in a
            # batch file %X% is then empty).
            old = state.var(key)
            content = io.stdin.content if io.stdin.source != 0 else None
            lines = [o.known.replace("\r\n", "\n").split("\n", 1)[0] for o in content] \
                if content is not None and all(o.known is not None for o in content) else None
            given = [Text.literal(line) for line in lines if line] if lines is not None else \
                [Text.opaque(TextKind.NONEMPTY, f"input for {name}")]
            keeps = lines is None or "" in lines
            if not keeps:
                new = Value(given, self.ctx.limits, f"%{name}%")
            elif old is not None and old.is_set is True:
                new = Value(given, self.ctx.limits, f"%{name}%").join(old.value, self.ctx.limits) if given \
                    else old.value
            elif not given:
                return Outcome.of(state, Status.FAILURE)
            else:
                state = state.assign(key, Value(given, self.ctx.limits, f"%{name}%"), exported=True)
                var = state.vars[key]
                if old is not None and old.is_set is None:
                    var = replace(var, value=var.value.join(old.value, self.ctx.limits))
                return Outcome.of(state._with_var(key, replace(var, is_set=None)), Status.SUCCESS)
        elif value == "":
            if _inherited(state, key, self.ctx.environment):
                state = self.ctx.emit(state, Effect(Action.UNSET, VariableTarget(name, True)), command="set",
                                      span=span)
            return Outcome.of(state.unset(key), Status.SUCCESS)
        else:
            alts = self.alternatives(state, value)
            new = Value([t for t, _ in alts], self.ctx.limits, f"%{name}%")
        # Every cmd variable is in the environment of the programs it starts,
        # but only a change of one the command inherited (PATH, TEMP) is
        # environment.variable-changed: a new one is like a bash variable.
        if _inherited(state, key, self.ctx.environment):
            state = self.ctx.emit(state, Effect(Action.SET, VariableTarget(name, True), new), command="set",
                                  span=span)
        return Outcome.of(state.assign(key, new, exported=True), Status.SUCCESS)

    # Internal commands that change the system or the session ----------------------------
    def _assoc(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        """``assoc .ext=type`` changes what opens a file type; without ``=`` it shows."""
        return self._association(tail, state, io, span, "assoc", "file associations")

    def _ftype(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        """``ftype type=command`` changes the command that opens a file type."""
        return self._association(tail, state, io, span, "ftype", "file type commands")

    def _association(self, tail: str, state: State, io: Io, span: Span, command: str, subject: str) -> Outcome:
        text = tail.strip(" \t")
        if "=" not in text:
            state = self.ctx.write_output(state, io.stdout, Value.opaque(TextKind.ANY, subject), command=command,
                                          span=span)
            return Outcome.of(state, Status.UNKNOWN)
        alts = self.alternatives(state, text)
        detail = alts[0][0] if len(alts) == 1 else Text.opaque(TextKind.ANY, f"{command} setting")
        state = self.ctx.emit(state, Effect(Action.CONFIGURE, SystemTarget(subject, detail)), command=command,
                              span=span)
        return Outcome.of(state, Status.UNKNOWN)

    def _date(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        """``date /t`` shows the date; ``date VALUE`` sets it, and ``date``
        alone asks for one on the input."""
        return self._clock(tail, state, io, span, "date")

    def _time(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        return self._clock(tail, state, io, span, "time")

    def _clock(self, tail: str, state: State, io: Io, span: Span, command: str) -> Outcome:
        text = tail.strip(" \t")
        state = self.ctx.write_output(state, io.stdout, Value.opaque(TextKind.ANY, f"the {command}"), command=command,
                                      span=span)
        if text.lower().startswith("/t"):
            return Outcome.of(state, Status.SUCCESS)
        alts = self.alternatives(state, text) if text else []
        detail = alts[0][0] if len(alts) == 1 else Text.opaque(TextKind.ANY, f"{command} read from the input")
        # Alone, it sets what is typed; an empty line keeps the clock as it is.
        state = self.ctx.emit(state, Effect(Action.CONFIGURE, SystemTarget("clock", detail),
                                            reach=Reach.CERTAIN if text else Reach.POSSIBLE), command=command, span=span)
        return Outcome.of(state, Status.UNKNOWN)

    def _path(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        """``path DIRS`` (or ``path=DIRS``) sets PATH; ``path ;`` empties it; alone it shows it."""
        return self._session_variable(tail, state, io, span, "path", "PATH")

    def _prompt(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        """``prompt TEXT`` sets PROMPT; alone it restores the default."""
        text = tail.lstrip(" \t=")
        return self._set(f"PROMPT={text if text else '$P$G'}", state, io, span)

    def _dpath(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        """``dpath``: an undocumented search path for data files: not modeled."""
        if not tail.strip(" \t"):
            return Outcome.of(state, Status.SUCCESS)
        state = self.ctx.unknown(state, UnknownReason.UNMODELED_COMMAND, "dpath", span)
        return Outcome.of(state, Status.UNKNOWN)

    def _session_variable(self, tail: str, state: State, io: Io, span: Span, command: str, name: str) -> Outcome:
        text = tail.lstrip(" \t=")
        if not text.strip(" \t"):
            state = self.ctx.write_output(state, io.stdout, Value.opaque(TextKind.ANY, f"the {name}"),
                                          command=command, span=span)
            return Outcome.of(state, Status.SUCCESS)
        value = "" if text.strip(" \t") == ";" else text
        return self._set(f"{name}={value}", state, io, span)

    def _echo(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        text = tail[1:] if tail[:1] in DELIMITERS or tail[:1] in ".:(/\\+[]" else tail
        if text.strip(" \t").lower() in ("on", "off", ""):
            return Outcome.of(state, Status.SUCCESS)
        alts = self.alternatives(state, text)
        value = Value([t + Text.literal("\n") for t, _ in alts], self.ctx.limits, "echo")
        state = self.ctx.write_output(state, io.stdout, value, command="echo", span=span)
        return Outcome.of(state, Status.SUCCESS)

    def _exit(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        words = split_tail(tail)
        ends_file = False
        if words and words[0].lower() == "/b":
            words = words[1:]
            ends_file = self.batch is not None
        code = words[0] if words else ("0" if not ends_file else None)
        status = state.status if code is None else Status.SUCCESS if code == "0" else \
            Status.FAILURE if re.fullmatch(r"-?\d+", code) else Status.UNKNOWN
        kind = JumpKind.RETURN if ends_file else JumpKind.EXIT
        return Outcome.unreachable((Jump(kind, replace(state, status=status), status),))

    def _goto(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        # goto :eof ends a batch file, or the line at a prompt.
        if tail.strip(" \t").lower() in (":eof", "eof"):
            kind = JumpKind.RETURN if self.batch is not None else JumpKind.EXIT
            return Outcome.unreachable((Jump(kind, state, state.status),))
        if self.batch is not None:
            # A jump to a label: which lines run after it is not analyzed.
            state = self.ctx.unknown(state, UnknownReason.UNSUPPORTED_SYNTAX, f"goto {tail.strip()}", span,
                                     command="goto")
            self.jumped = True          # the lines after it may be skipped
            return Outcome.of(state, Status.UNKNOWN)
        return self._error(state, io, "goto: no batch labels on a command line", "goto", span)

    def _call(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        """``call`` runs its arguments as a command line, after a second
        percent expansion."""
        text = tail.lstrip(" \t")
        if not text or self.nested is None:
            return Outcome.of(state, Status.SUCCESS)
        if self.has_placeholder(text):
            alts = self.alternatives(state, text)
            known = [t.known for t, _ in alts]
            if len(alts) != 1 or known[0] is None:
                state = self.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, "call", span)
                return Outcome.of(state, Status.UNKNOWN)
            text = known[0]
        if text.startswith(":"):
            if self.batch is None:
                return self._error(state, io, "Invalid attempt to call batch label outside of batch script.",
                                   "call", span)
            # A subroutine: the lines after its label run, which is not analyzed.
            state = self.ctx.unknown(state, UnknownReason.UNSUPPORTED_SYNTAX, f"call {text.split()[0]}", span,
                                     command="call")
            return Outcome.of(state, Status.UNKNOWN)
        # In this cmd (a batch file's variables and folder stay), after a
        # second percent expansion.
        return self.run_line(text, "", state, io, span, expand=lambda line: self.expand_line(state, line))

    def _start(self, tail: str, state: State, io: Io, span: Span) -> Outcome:
        """``start ["title"] [/switches] program [arguments]`` runs the program
        and does not wait for it (unless /wait); without one it opens a new
        console, which runs nothing by itself."""
        rest = tail.lstrip("".join(DELIMITERS))
        if rest.startswith('"'):
            end = rest.find('"', 1)
            rest = rest[end + 1:].lstrip("".join(DELIMITERS)) if end > 0 else ""
        directory: str | None = None
        wait = False
        while rest.startswith("/"):
            word = split_tail(rest)[0]
            rest = rest[len(word):].lstrip("".join(DELIMITERS))
            wait = wait or word.lower() == "/wait"
            if word.lower() in ("/d", "/node", "/affinity"):
                value = split_tail(rest)[0] if split_tail(rest) else ""
                rest = rest[len(value):].lstrip("".join(DELIMITERS))
                if word.lower() == "/d":
                    directory = value
            elif word.lower().startswith("/d"):
                directory = word[2:]                       # /DC:\x: the folder glued on
        if not rest.strip():
            return Outcome.of(state, Status.SUCCESS)
        words = split_tail(rest)
        name, after = words[0], rest[len(words[0]):]
        start = state
        if directory is not None:
            # /D: the program starts in that folder.
            target = self.ctx.file_target(Text.literal(_unquote(directory)), state)
            path = getattr(target, "path", None)
            start = replace(state, cwd=Value.of(path.as_text()) if isinstance(path, FsPath) else
                            Value.opaque(TextKind.NONEMPTY, "start /D folder"))
        outcome = self.run_line(name, after, start, io, span)
        # A new process (a batch file runs in a new cmd window): its variables, folder and exit stay
        # there. This cmd goes on at once (with /wait, after it ends, with its status).
        ends = [s for s in (outcome.ok, outcome.fail) if s is not None] + [
            j.state for j in outcome.jumps if j.kind in (JumpKind.EXIT, JumpKind.RETURN)]
        joined = join_states_all(ends, self.ctx.limits) if ends else None
        if joined is None:
            return Outcome.of(state, Status.SUCCESS if not wait else Status.UNKNOWN)
        back = replace(joined, vars=state.vars, cwd=state.cwd, dirstack=state.dirstack, reach=state.reach)
        if not wait:
            return Outcome.of(back, Status.SUCCESS)
        statuses = {s.status for s in ends}
        return Outcome.of(back, statuses.pop() if len(statuses) == 1 else Status.UNKNOWN)

    def run_line(self, name: str, tail: str, state: State, io: Io, span: Span,
                 expand: Callable[[str], str] | None = None) -> Outcome:
        """Run ``name tail`` as one command (``start``'s program, ``call``'s line)."""
        parsed = self.parser.lines(name + tail, expand=expand or (lambda line: line))
        outcomes = []
        saved = self.ctx.anchor
        self.ctx.anchor = saved if saved is not None else span     # offsets in the text below are not the line's
        try:
            for line in parsed:
                for error in line.errors:
                    self.ctx.diagnostics.append(_diagnostic(error, self.ctx.anchor))
                if self.too_long:
                    outcomes.append(self._too_long(state, io))
                if line.node is not None:
                    register(self.ctx, cmd_tree(line.node, self.ctx.anchor))
                    outcomes.append(self.run(line.node, state, io))
        finally:
            self.ctx.anchor = saved
        return outcomes[0] if len(outcomes) == 1 else Outcome.of(state, Status.UNKNOWN)

    def batch_file(self, name: str, path: ResolvedPath, args: tuple[Arg, ...], state: State, io: Io,
                   span: Span) -> Outcome:
        """Run a batch file in this cmd: its variables stay (no setlocal is
        modeled); exit /b and goto :eof end the file only. Its code is read
        from the file, so it is analyzed one effort lower."""
        code, missing = self.ctx.read_code(path, state)
        if missing:
            return self._error(state, io, f"'{name}' is not recognized as an internal or external command, "
                                          "operable program or batch file.", name, span)
        if code is None:
            state = self.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, path.describe(), span, command=name)
            return Outcome.of(state, Status.UNKNOWN)
        if self.ctx.depth >= self.ctx.limits.depth:
            state = self.ctx.unknown(state, UnknownReason.BUDGET_EXCEEDED, f"batch file {path.describe()}", span,
                                     command=name)
            return Outcome.of(state, Status.UNKNOWN)
        arguments = (Value.of(Text.literal(path.describe())),
                     *(Value.opaque(TextKind.ANY, "arguments") if a.spread else Value.of(a.text) for a in args))
        self.ctx.depth += 1
        try:
            with self.ctx.lowered(span):
                inner = CmdInterpreter(self.ctx, self.policy, self.nested, delayed=self.delayed, batch=arguments,
                                        registry=self.registry)
                outcome = inner.end_locals(inner.run_source(code, state, io))
        finally:
            self.ctx.depth -= 1
        ends = [Outcome.of(j.state, j.status) for j in outcome.jumps if j.kind is JumpKind.RETURN]
        kept = tuple(j for j in outcome.jumps if j.kind is not JumpKind.RETURN)
        joined = join_outcomes([Outcome(outcome.ok, outcome.fail, kept), *ends], self.ctx.limits)
        return joined

    def script_file(self, name: str, language: str, path_text: Text, args: tuple[Value, ...], state: State,
                    io: Io, span: Span) -> Outcome:
        """``powershell -File x.ps1``: a child process running a script file."""
        target = self.ctx.file_target(path_text, state)
        state = self.ctx.emit(state, Effect(Action.READ, target), command=name, span=span)
        state = self.ctx.emit(state, Effect(Action.EXECUTE, target), command=name, span=span)
        code, missing = self.ctx.read_code(getattr(target, "path", None), state)
        if missing:
            return self._error(state, io, f"{name}: The argument '{path_text.describe()}' to the -File parameter "
                                          "does not exist.", name, span)
        if code is None or self.nested is None:
            state = self.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, target.describe(), span, command=name)
            return Outcome.of(state, Status.UNKNOWN)
        return self.nested(language, code, state, io, span, lowered=True)

    def _incomplete(self, state: State, io: Io, command: str, span: Span) -> Outcome:
        """A command line cmd rejects as incomplete (``rd`` without a folder)."""
        state = self.ctx.emit(state, Effect(Action.REJECT, UsageTarget(command, "The syntax of the command is incorrect.")),
                              command=command, span=span)
        return self._error(state, io, f"{command}: The syntax of the command is incorrect.", command, span)

    def _too_long(self, state: State, io: Io) -> Outcome:
        """A line longer than cmd accepts after expansion did not run."""
        self.too_long = 0
        state = self.ctx.write_output(state, io.stderr, Value.literal("The input line is too long.\n"), command=None,
                                      span=None, stream=Stream.STDERR)
        return Outcome.of(state, Status.FAILURE)

    def _error(self, state: State, io: Io, message: str, command: str, span: Span) -> Outcome:
        state = self.ctx.write_output(state, io.stderr, Value.literal(message + "\n"), command=command, span=span,
                                      stream=Stream.STDERR)
        return Outcome.of(state, Status.FAILURE)

    # External programs --------------------------------------------------------------------
    def _with_extension(self, name: str, state: State) -> str:
        """A name without an extension (``y``, ``C:\\w\\y``) is looked up with
        those of PATHEXT, in order; by its path, or in the current folder
        first. The first that exists runs: ``y.bat`` is a batch file. Unless
        the evidence tells about each one tried, the name stays as written."""
        base = name.replace("/", "\\").rsplit("\\", 1)[-1]
        if not base or "." in base:
            return name
        for extension in (".com", ".exe", ".bat", ".cmd"):
            kind = self.ctx.observe(state, self.ctx.file_target(Text.literal(name + extension), state))
            if kind is FileKind.FILE:
                return name + extension if extension in (".bat", ".cmd") else name
            if kind is None:
                return name
        return name

    def _external(self, name: str, tail: str, state: State, io: Io, span: Span, *,
                  path: ResolvedPath | None = None, written: str | None = None, dynamic: str | None = None,
                  site_certain: bool = False) -> Outcome:
        """Run a program: ``name`` as written, or (with ``path``) the file
        name of a program whose path has unknown parts."""
        if path is None:
            name = self._with_extension(name, state)
        base = name.replace("/", "\\").rsplit("\\", 1)[-1]
        lowered = base.casefold().removesuffix(".exe")
        alts = self.alternatives(state, tail)
        outcomes = []
        for text, bindings in alts:
            branch = self.narrow(state.possible() if len(alts) > 1 else state, bindings)
            outcomes.append(self._program(written or name, base, lowered, text, branch, io, span, path=path,
                                          dynamic=dynamic, site_certain=site_certain))
        return join_outcomes(outcomes, self.ctx.limits)

    def _program(self, written: str, base: str, lowered: str, tail: Text, state: State, io: Io,
                 span: Span, *, path: ResolvedPath | None = None, dynamic: str | None = None,
                 site_certain: bool = False) -> Outcome:
        from ..shell.scripts import WRAPPER_SCRIPTS, wrapper_name
        lowered = wrapper_name(base) or lowered       # gradlew.bat: the gradlew model, not its batch code
        line = tail.known
        args = tuple(Arg(Text.literal(a)) for a in windows_argv("x " + line.lstrip(" \t"))[1:]) if line is not None \
            else (Arg(tail, spread=True),)
        if line is not None and self.nested is not None:
            if lowered == "cmd":
                invocation = cmd_invocation(line)
                if invocation.command is not None:
                    from ..shell.runtime import cmd_commands
                    state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget("cmd", None, True, args)),
                                          command="cmd", span=span)
                    return join_outcomes([self.nested("cmd", code, state if certain else state.possible(), io, span,
                                                      delayed=invocation.delayed_expansion)
                                          for code, certain in cmd_commands(self.ctx, invocation, state)],
                                         self.ctx.limits)
                code = io.stdin.content.single
                if io.stdin.source != 0 and not invocation.unknown and code is not None and code.known is not None:
                    # type x.cmd | cmd: cmd reads its input as lines typed at a prompt.
                    state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget("cmd", None, True, args)),
                                          command="cmd", span=span)
                    return self.nested("cmd", code.known, state, io.with_stdin(Stdin(EMPTY_VALUE, self.ctx.new_id())),
                                       span, delayed=invocation.delayed_expansion)
            if lowered in ("powershell", "pwsh"):
                from ..pwsh.interpreter import _powershell_command, powershell_file
                script = powershell_file(list(args))
                if script is not None:
                    state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(lowered, None, True, args)),
                                          command=lowered, span=span)
                    return self.script_file(lowered, "pwsh", script, (), state, io, span)
                source = _powershell_command(list(args))
                if source is not None:
                    state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(lowered, None, True, args)),
                                          command=lowered, span=span)
                    return self.nested("pwsh", source, state, io, span)
        if path is None and any(c in written for c in "\\/"):
            path = self.ctx.resolve(Text.literal(written), state)
        if windows_language(base) == "cmd" and self.nested is not None and \
                not (lowered in WRAPPER_SCRIPTS and self.registry is not None and self.registry.get(lowered, "windows")):
            # A batch file: by its path, or from the current folder, which cmd searches first.
            batch_path = path if path is not None else self.ctx.resolve(Text.literal(base), state)
            if path is not None or self.ctx.observe(state, ProgramTarget(base, batch_path)) is FileKind.FILE:
                state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(
                    base, batch_path, False, args, written=written, dynamic=dynamic, site_certain=site_certain)),
                    command=base, span=span)
                # %1, %2...: split at cmd's delimiters with their quotes kept (%~1 removes them), not argv.
                params = tuple(Arg(Text.literal(t)) for t in split_tail(line)) if line is not None else args
                return self.batch_file(base, batch_path, params, state, io, span)
        shell = lowered in ("cmd", "powershell", "pwsh")
        model = self.registry.get(lowered, "windows") if self.registry is not None else None
        if model is not None and state.cwd.single is not None:
            return self._model(model, base, lowered, path, args, written, state, io, span, dynamic, site_certain)
        # A shell, or a batch file from PATH, whose code cannot be read is
        # known; what it runs is not.
        script = shell or windows_language(base) == "cmd"
        state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(base, path, script, args, written=written,
                                                                         dynamic=dynamic, site_certain=site_certain)),
                              command=base, span=span)
        stdin = io.stdin.content if io.stdin.source != 0 else None
        # A shell reading its input runs it as code: curl URL | cmd.
        state = self.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE if script else UnknownReason.UNMODELED_COMMAND,
                                 base, span, command=base, code=stdin if shell else None)
        tags = self.ctx.inherited(state, stdin, args)
        state = self.ctx.write_output(state, io.stdout, opaque_output(base).tagged(tags), command=base, span=span)
        return Outcome.of(state, Status.UNKNOWN)


    def _model(self, model, base: str, lowered: str, path, args: tuple[Arg, ...], written: str,  # type: ignore[no-untyped-def]
               state: State, io: Io, span: Span, dynamic: str | None, site_certain: bool) -> Outcome:
        """A Windows program with a command model (taskkill)."""
        from ..bash.interpreter import _PathTools
        from ..commands.base import Invocation, run_model
        state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(base, path, True, args, written=written,
                                                                         dynamic=dynamic, site_certain=site_certain)),
                              command=base, span=span)
        cwd = state.cwd.single
        assert cwd is not None
        call = Invocation(lowered, args, io.stdin.content, cwd, state.environment(), self.ctx.fs(state),
                          _PathTools(self.ctx, state), self.ctx.limits, piped=io.stdin.source != 0)
        result = self.ctx.taint_result(call, run_model(model, call), state)
        for effect in result.effects:
            state = self.ctx.emit(state, effect, command=lowered, span=span)
        state = run_handed_code(self.ctx, self.nested, result.runs, state, lowered, span)
        if result.then is not None:
            state = self.ctx.write_output(state, io.stderr, result.stderr, command=lowered, span=span,
                                          stream=Stream.STDERR)
            return run_in_place(self.ctx, self.nested, result.then, state, io, lowered, span)
        state = self.ctx.write_output(state, io.stdout, result.stdout, command=lowered, span=span)
        state = self.ctx.write_output(state, io.stderr, result.stderr, command=lowered, span=span,
                                      stream=Stream.STDERR)
        return Outcome.of(state, result.status)


# The switches of the modeled internal commands (Microsoft's documentation);
# any other is reported by execution.unknown-option. "/?" asks for help.
_SWITCHES: dict[str, frozenset[str]] = {name: frozenset(switches.split()) | {"/?"} for name, switches in {
    "rd": "/s /q", "del": "/p /f /s /q /a", "md": "", "type": "",
    "dir": "/a /b /c /d /l /n /o /p /q /r /s /t /w /x /4", "copy": "/a /b /d /v /n /y /-y /z /l",
    "move": "/y /-y", "ren": "", "mklink": "/d /h /j",
}.items()}


def _dynamic_name(raw: str) -> str | None:
    """The command token when the file name it names comes from a variable
    (``%X%``, ``!X!``, ``%%i``); not ``%DIR%\\tool.exe``."""
    name = re.split(r"[\\/]", _unquote(raw))[-1]
    # A placeholder stands for a variable reference already taken apart.
    if "%" in name or "!" in name or any(ord(c) >= _PLACEHOLDER_BASE for c in name):
        return raw
    return None


def _switch_name(switch: str) -> str:
    """``/a:h`` and ``/ah`` are ``/a``; ``/-c`` turns ``/c`` off in dir."""
    name = switch.split(":", 1)[0]
    if name.startswith("/-") and len(name) > 2 and name not in ("/-y",):
        return "/" + name[2]
    return name[:2] if len(name) > 2 and name[1] in "ao" else name


def _unquote(text: str) -> str:
    return text.replace('"', "")


def _compare(a: Text, b: Text, operator: str, ignore_case: bool) -> bool | None:
    x, y = a.known, b.known
    if x is None or y is None:
        # A non-empty unknown value never equals the empty string, and the
        # text of an undefined %X% is never a value's text unless they agree.
        if operator in ("==", "EQU") and ((x == '""' and not b.may_be_empty) or (y == '""' and not a.may_be_empty)):
            return False
        if operator == "NEQ" and ((x == '""' and not b.may_be_empty) or (y == '""' and not a.may_be_empty)):
            return True
        return None
    if ignore_case:
        x, y = x.casefold(), y.casefold()
    if operator == "==":
        return x == y
    numbers = all(re.fullmatch(r"-?\d+", v) for v in (x, y))
    left, right = (parse_int(x), parse_int(y)) if numbers else (x, y)
    return {"EQU": left == right, "NEQ": left != right, "LSS": left < right, "LEQ": left <= right,
            "GTR": left > right, "GEQ": left >= right}.get(operator)


def _diagnostic(error: ast.Unsupported, anchor: Span | None = None):
    from ..shell.runtime import Diagnostic
    return Diagnostic(UnknownReason.SYNTAX_ERROR if error.error else UnknownReason.UNSUPPORTED_SYNTAX,
                      error.description, anchor if anchor is not None else error.span)


def _inherited(state: State, key: str, environment: dict) -> bool:
    """The variable still holds the value the caller's environment gave it:
    unknown (an opaque value named after the variable), or the value ``env``
    gave (names compared as cmd does, ignoring case)."""
    var = state.var(key)
    if var is None or var.is_set is False:
        return False
    given = [value for name, value in environment.items() if name.upper() == key]
    if given and var.value.known is not None and set(var.value.known) <= set(given):
        return True
    return any(isinstance(segment, Opaque) and segment.variable is not None
               for text in var.value for segment in text.segments)


def cmd_tree(node, anchor):  # type: ignore[no-untyped-def]
    """A parsed cmd line, for the check of what was not processed (shell/coverage.py).
    Words and the raw tail are read by the command that receives them."""
    from ..shell.coverage import Tree
    relevant = (ast.Command, ast.Block, ast.Pipeline, ast.AndOr, ast.Sequence, ast.If, ast.For, ast.Rem,
                ast.Label, ast.Unsupported, ast.Redirect)
    return Tree("cmd", node, anchor, relevant, {})


def _operate(text: Text, operation: str, origin: str) -> Text:
    """``~a,b%`` (a substring) or ``s=r%`` (a replacement) on one value; on
    an unknown one, any text (keeping its tags), but a substring of length
    0 is always empty."""
    from .expand import _REPLACE, _SUBSTRING, replace as replaced, substring
    known = text.known
    match = _SUBSTRING.fullmatch(operation)
    if match:
        if known is not None:
            return Text.literal(substring(known, match[1], match[2]))
        if match[2] is not None and parse_int(match[2]) == 0:
            return EMPTY
        return Text.opaque(TextKind.ANY, origin, tags=text.tags)
    match = _REPLACE.fullmatch(operation)
    if match and known is not None:
        return Text.literal(replaced(known, bool(match[1]), match[2], match[3]))
    return Text.opaque(TextKind.ANY, origin, tags=text.tags)


def _without_long_prefix(path: str) -> str:
    """``\\\\?\\C:\\x``: the ? of the long path prefix is no wildcard."""
    return path[4:] if path[:4].replace("/", "\\") in ("\\\\?\\", "\\\\.\\") else path


def _split_last(text: Text) -> tuple[Text, Text] | None:
    """``DIR\\NAME`` as DIR and NAME (``NAME`` alone: the current folder)."""
    segments = list(text.segments)
    for index in range(len(segments) - 1, -1, -1):
        segment = segments[index]
        if isinstance(segment, str):
            cut = max(segment.rfind("\\"), segment.rfind("/"))
            if cut >= 0:
                head = Text([*segments[:index], segment[:cut + 1]])
                tail = Text([segment[cut + 1:], *segments[index + 1:]])
                return (head, tail) if tail.segments else None
        elif not isinstance(segment, Glob):
            return None
    return Text.literal("."), text
