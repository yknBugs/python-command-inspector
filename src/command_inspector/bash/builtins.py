"""Bash builtins: commands that read or change the shell's own state.

Each builtin is ``(interpreter, name, args, state, io, span) -> Outcome`` and
is registered in :data:`BUILTINS`. Builtins that only print or do nothing
observable are grouped in :data:`_QUIET`. Programs that also exist as
executables (``kill``, ``printf`` in some systems) are dispatched here only
when Bash itself implements them.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import replace
from typing import TYPE_CHECKING

from ..core.numbers import parse_int
from ..commands.base import Arg
from ..core.effects import Action, Effect, Span
from ..core.evidence import FileKind, Stat
from ..core.paths import FsPath
from ..core.state import EXPORTED_FUNCTIONS, UNKNOWN_REFERENCE, ShellOption, State, Status
from ..core.targets import FileTarget, Stream, UnknownReason, UsageTarget, VariableTarget
from .ifs import ifs_of, read_fields
from ..core.text import EMPTY, Opaque, Text, TextKind, tags_of
from ..core.values import EMPTY_VALUE, Value, join_values, widen
from ..shell import ast
from ..shell.patterns import matches
from ..shell.runtime import Io, Jump, JumpKind, Outcome, join_outcomes, opaque_output
from .expand import Mode

if TYPE_CHECKING:
    from .interpreter import BashInterpreter

Builtin = Callable[["BashInterpreter", str, tuple[Arg, ...], State, Io, Span], Outcome]
BUILTINS: dict[str, Builtin] = {}


def builtin(*names: str) -> Callable[[Builtin], Builtin]:
    def register(function: Builtin) -> Builtin:
        for name in names:
            BUILTINS[name] = function
        return function
    return register


def _texts(args: tuple[Arg, ...]) -> list[str | None]:
    return [arg.known for arg in args]


def _output(interp: BashInterpreter, state: State, io: Io, data: Value | Text, name: str, span: Span) -> State:
    value = data if isinstance(data, Value) else Value.of(data)
    return interp.ctx.write_output(state, io.stdout, value, command=name, span=span)


def _status_of(text: str | None, default: Status) -> Status:
    if text is None:
        return Status.UNKNOWN
    if text == "":
        return default
    try:
        return Status.SUCCESS if parse_int(text) % 256 == 0 else Status.FAILURE
    except ValueError:
        return Status.FAILURE


# Trivial ----------------------------------------------------------------------------

@builtin(":", "true")
def _true(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    return Outcome.of(state, Status.SUCCESS)


@builtin("false")
def _false(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    return Outcome.of(state, Status.FAILURE)


_QUIET = ("wait", "umask", "jobs", "disown", "ulimit", "times", "bind", "complete", "compopt", "help", "history",
          "caller", "suspend", "logout", "type")


@builtin("hash")
def _hash(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    """``hash -p PATH NAME``: NAME runs PATH from now on (State.hashed);
    ``-r`` forgets all, ``-d NAME`` one. Others only remember or print."""
    hashed = dict(state.hashed)
    words = list(args)
    path: Arg | None = None
    status = Status.SUCCESS
    printed = not words
    while words:
        word = words.pop(0)
        text = word.known
        if text == "-r":
            hashed = {}
        elif text == "-p":
            path = words.pop(0) if words else None
            if path is None:
                status = Status.FAILURE
        elif text in ("-d", "-t", "-l"):
            if text == "-d":
                for target in words:
                    if target.known is not None:
                        hashed.pop(target.known, None)
                    else:
                        hashed = {k: (v, False) for k, v in hashed.items()}
                words = []
            printed = True
        elif text is None:
            interp.ctx.diagnostics.append(_diagnostic("hash of an unknown name", span))
            if path is not None:
                # PATH for a name not known here: any command may now run it.
                state = interp.ctx.unknown(state, UnknownReason.UNSUPPORTED_ARGUMENTS, "hash -p for an unknown name",
                                           span, command="hash")
            status = Status.UNKNOWN
        elif path is not None:
            hashed[text] = (Value.of(path.text) if not path.spread else Value.opaque(TextKind.ANY, "a path"), True)
    if printed:
        state = _output(interp, state, io, opaque_output(name), name, span)
    return Outcome.of(replace(state, hashed=hashed), status)


@builtin("enable")
def _enable(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    """``enable -f FILE NAME`` loads NAME from a shared object, code that
    cannot be read: running NAME afterwards is unknown too."""
    texts = [a.known for a in args]
    if "-f" not in texts:
        if not args or any(t in ("-a", "-p", "-s") for t in texts):
            state = _output(interp, state, io, opaque_output(name), name, span)
        return Outcome.of(state, Status.SUCCESS)
    index = texts.index("-f")
    library = args[index + 1] if index + 1 < len(args) else None
    state = interp.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE,
                               f"enable -f: the shared object {library.text.describe() if library else '?'}", span,
                               command=name)
    hashed = dict(state.hashed)
    for arg in args[index + 2:]:
        if arg.known is not None and not arg.known.startswith("-"):
            hashed[arg.known] = (Value.opaque(TextKind.ANY, f"builtin {arg.known} from a shared object"), True)
    return Outcome.of(replace(state, hashed=hashed), Status.UNKNOWN)


@builtin("compgen")
def _compgen(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    """``compgen -C CODE`` runs CODE and ``-F FUNC`` calls FUNC; it prints the completions."""
    words = list(args)
    status = Status.SUCCESS
    while words:
        word = words.pop(0)
        if word.known in ("-C", "-F") and words:
            target = words.pop(0)
            if target.known is None:
                state = interp.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, f"compgen {word.known}: "
                                           + target.text.describe(), span, command=name)
                status = Status.UNKNOWN
                continue
            code = target.known if word.known == "-C" else target.known
            outcome = interp.run_source(code, state, io, span)
            state = outcome.after(state, interp.ctx.limits) or state
            status = Status.UNKNOWN
    state = _output(interp, state, io, opaque_output(name), name, span)
    return Outcome.of(state, status)


@builtin("fc")
def _fc(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    """``fc -l`` lists the history; otherwise it runs commands from it (or
    from an editor), which cannot be read."""
    if any(a.known is not None and a.known.startswith("-") and "l" in a.known[1:] for a in args):
        return Outcome.of(_output(interp, state, io, opaque_output(name), name, span), Status.SUCCESS)
    state = interp.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, "fc: commands from the history", span,
                               command=name)
    return Outcome.of(state, Status.UNKNOWN)


@builtin(*_QUIET)
def _quiet(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    """Builtins that change nothing this analysis models; some print."""
    printed = name in {"type", "alias", "hash", "jobs", "help", "history", "times", "complete", "compgen", "caller"} \
        or (name in {"umask", "ulimit", "shopt"} and not args)
    if printed:
        state = _output(interp, state, io, opaque_output(name), name, span)
    return Outcome.of(state, Status.UNKNOWN if name in {"type", "hash", "wait"} else Status.SUCCESS)


# Output -----------------------------------------------------------------------------

_ECHO_ESCAPES = {"n": "\n", "t": "\t", "\\": "\\", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f",
                 "r": "\r", "v": "\v"}


def _escapes(text: str) -> tuple[str, bool]:
    """Backslash escapes of ``echo -e`` and ``%b``; returns (text, stop) where
    ``\\c`` stops all further output."""
    out: list[str] = []
    index = 0
    while index < len(text):
        character = text[index]
        if character != "\\" or index + 1 >= len(text):
            out.append(character)
            index += 1
            continue
        following = text[index + 1]
        if following == "c":
            return "".join(out), True
        if following in _ECHO_ESCAPES:
            out.append(_ECHO_ESCAPES[following])
            index += 2
        elif following == "0" or following in "01234567" and following != "8":
            match = re.match(r"0?[0-7]{0,3}", text[index + 1:])
            digits = match.group() if match else ""
            out.append(chr(int(digits or "0", 8) & 0xFF))
            index += 1 + max(len(digits), 1)
        elif following == "x":
            match = re.match(r"[0-9A-Fa-f]{1,2}", text[index + 2:])
            if match:
                out.append(chr(int(match.group(), 16)))
                index += 2 + match.end()
            else:
                out.append("\\x")
                index += 2
        else:
            out.append("\\" + following)
            index += 2
    return "".join(out), False


def _map_literal(text: Text, function: Callable[[str], str]) -> Text:
    return Text(function(s) if isinstance(s, str) else s for s in text.segments)


class _Pieces:
    """Output text built from pieces, joined once (adding Texts one by one is
    quadratic). Past ``value_bytes`` of known text the rest is not built:
    the output widens, keeping the tags of what was left out."""

    def __init__(self, limit: int, origin: str):
        self.segments: list = []
        self.length, self.limit, self.origin = 0, limit, origin
        self.full = False
        self.left_out: list[Text] = []

    def add(self, text: Text) -> None:
        if self.full:
            self.left_out.append(text)
            return
        self.segments.extend(text.segments)
        self.length += sum(len(s) for s in text.segments if isinstance(s, str))
        self.full = self.length > self.limit

    def text(self) -> Text:
        built = Text(self.segments)
        if not self.full:
            return built
        tags = tags_of(self.left_out)
        rest = Text.opaque(TextKind.ANY, self.origin, tags=tags) if tags else EMPTY
        return widen((built,), self.origin, keep=min(256, self.limit)) + rest


@builtin("echo")
def _echo(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    newline, escapes = True, False
    words = list(args)
    while words and words[0].known is not None and re.fullmatch(r"-[neE]+", words[0].known or ""):
        for flag in (words[0].known or "")[1:]:
            newline = newline and flag != "n"
            escapes = True if flag == "e" else False if flag == "E" else escapes
        words.pop(0)
    out = _Pieces(interp.ctx.limits.value_bytes, "echo output")
    stopped = False
    for index, arg in enumerate(words):
        piece = arg.text
        if escapes:
            known = piece.known
            if known is not None:
                converted, stopped = _escapes(known)
                piece = Text.literal(converted)
            else:
                piece = _map_literal(piece, lambda s: _escapes(s)[0])
        if index:
            out.add(Text.literal(" "))
        out.add(piece)
        if stopped:
            break
    if newline and not stopped:
        out.add(Text.literal("\n"))
    return Outcome.of(_output(interp, state, io, out.text(), name, span), Status.SUCCESS)


_PRINTF_SPEC = re.compile(r"%([-+ #0]*)(\*|\d+)?(?:\.(\*|\d+))?([diouxXeEfFgGcsbq%])")


@builtin("printf")
def _printf(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    words = list(args)
    target = None
    if len(words) >= 2 and words[0].known == "-v":
        target = words[1].known
        words = words[2:]
    if words and words[0].known == "--":
        words = words[1:]
    if not words:
        return Outcome.of(state, Status.FAILURE)
    output = _format(words[0], words[1:], interp.ctx.limits.value_bytes)
    if target is not None:
        state = interp.assign(state, target, Value.of(output), None, span)
    elif target is None and len(args) >= 2 and args[0].known == "-v":
        state = interp.ctx.unknown(state, UnknownReason.UNSUPPORTED_ARGUMENTS, "printf -v with unknown name", span)
    else:
        state = _output(interp, state, io, output, name, span)
    return Outcome.of(state, Status.SUCCESS)


def _format(format_arg: Arg, args: list[Arg], widest: int) -> Text:
    fmt = format_arg.known
    if fmt is None or any(a.spread for a in args):
        return Text.opaque(TextKind.ANY, "printf output")
    out = _Pieces(widest, "printf output")
    remaining = list(args)
    while True:
        consumed = False
        position = 0
        for match in _PRINTF_SPEC.finditer(fmt):
            literal, _ = _escapes(fmt[position:match.start()])
            out.add(Text.literal(literal))
            position = match.end()
            flags, width, precision, conversion = match.groups()
            if conversion == "%":
                out.add(Text.literal("%"))
                continue
            if width == "*" or precision == "*":
                return Text.opaque(TextKind.ANY, "printf output")
            arg = remaining.pop(0).text if remaining else Text.literal("")
            consumed = True
            out.add(_convert(arg, flags, width, precision, conversion, widest))
        tail, stop = _escapes(fmt[position:])
        out.add(Text.literal(tail))
        if stop or not consumed or not remaining:
            return out.text()


def _convert(arg: Text, flags: str, width: str | None, precision: str | None, conversion: str, widest: int) -> Text:
    known = arg.known
    # A field or precision wider than value_bytes is not made (printf '%999999999s'): its text is unknown.
    if any(len(n) > len(str(widest)) or int(n) > widest for n in (width, precision) if n and n.isdigit()):
        return Text.opaque(TextKind.ANY if conversion in "sbq" else TextKind.SAFE, "printf field too wide to follow")
    spec = "%" + flags + (width or "") + ("." + precision if precision is not None else "")
    if conversion in "sb":
        if known is None:
            if width or precision:
                return Text.opaque(TextKind.ANY, "formatted " + arg.describe())
            return _map_literal(arg, lambda s: _escapes(s)[0]) if conversion == "b" else arg
        value = _escapes(known)[0] if conversion == "b" else known
        return Text.literal((spec + "s") % value)
    if conversion == "q":
        return arg if arg.kind is TextKind.SAFE else Text.opaque(TextKind.ANY, "quoted " + arg.describe())
    if conversion == "c":
        return Text.literal(known[:1]) if known is not None else Text.opaque(TextKind.ANY, "character")
    if known is None:
        return Text.opaque(TextKind.SAFE, "number")
    try:
        number: int | float
        if conversion in "diouxXc":
            stripped = known.strip()
            number = ord(stripped[1]) if stripped[:1] in "'\"" and len(stripped) > 1 else parse_int(stripped or "0", 0)
            if conversion == "u":
                return Text.literal((spec + "d") % (number % (1 << 64)))
            return Text.literal((spec + ("d" if conversion == "i" else conversion)) % number)
        number = float(known.strip() or "0")
        return Text.literal((spec + conversion) % number)
    except (ValueError, TypeError, OverflowError):
        return Text.opaque(TextKind.SAFE, "number")


@builtin("pwd")
def _pwd(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    words, state = _builtin_options(interp, name, args, "LP", state, io, span)
    if words is None:
        return Outcome.of(state, Status.FAILURE)
    letters = "".join(a.known[1:] for a in args[:len(args) - len(words)] if a.known not in (None, "--"))
    physical = "P" in letters and letters.rindex("P") > letters.rfind("L")      # the last of -L / -P wins
    cwd = state.cwd.single or Text.opaque(TextKind.ANY, "working directory")
    if physical:
        # -P resolves symbolic links, which the analysis does not follow.
        cwd = Text.opaque(TextKind.ANY, "physical working directory")
    return Outcome.of(_output(interp, state, io, cwd + Text.literal("\n"), name, span), Status.SUCCESS)


# Working directory ---------------------------------------------------------------

def change_directory(interp: BashInterpreter, target: Text, state: State, io: Io, span: Span,
                     *, print_new: bool = False) -> Outcome:
    """``cd target``: success needs an existing directory. Entering a folder
    is a read of it: what runs there next (git ls-files, a program no model
    reads for) reads it as its own."""
    state = interp.ctx.emit(state, Effect(Action.READ, interp.ctx.file_target(target, state)), command="cd", span=span)
    path = interp.ctx.resolve(target, state)
    old = state.cwd
    if isinstance(path, FsPath):
        new_cwd = path.as_text()
        info = interp.ctx.fs(state).stat(path)
        status = (Status.SUCCESS if info.kind is FileKind.DIRECTORY else
                  Status.UNKNOWN if info.kind is FileKind.OTHER else Status.FAILURE) if isinstance(info, Stat) \
            else Status.UNKNOWN
    else:
        new_cwd = Text.opaque(TextKind.ANY, f"directory {target.describe()}")
        status = Status.UNKNOWN
    outcome = Outcome.of(state, status)
    ok = outcome.ok
    if ok is not None:
        ok = replace(ok, cwd=Value.of(new_cwd))
        ok = ok.assign("PWD", Value.of(new_cwd)).assign("OLDPWD", old)
        if print_new:
            ok = _output(interp, ok, io, new_cwd + Text.literal("\n"), "cd", span)
    fail = outcome.fail
    if fail is not None:
        fail = interp.ctx.write_output(fail, io.stderr, Value.opaque(TextKind.ANY, "cd error"), command="cd", span=span)
    return Outcome(ok, fail)


def _builtin_options(interp, name: str, args, letters: str, state, io, span):  # type: ignore[no-untyped-def]
    """Leading options of a builtin (``cd -P``, ``pwd -L``): (words after
    them, state); words None when bash rejects an option (status 2)."""
    words = list(args)
    while words and words[0].known is not None and words[0].known.startswith("-") and words[0].known != "-":
        text = words.pop(0).known
        if text == "--":
            break
        bad = next((c for c in text[1:] if c not in letters), None)
        if bad is not None:
            state = _reject(interp, name, f"-{bad}: invalid option", state, io, span)
            return None, state
    return words, state


def _reject(interp, name: str, problem: str, state, io, span):  # type: ignore[no-untyped-def]
    state = interp.ctx.emit(state, Effect(Action.REJECT, UsageTarget(name, problem)), command=name, span=span)
    return interp.ctx.write_output(state, io.stderr, Value.literal(f"bash: {name}: {problem}\n"), command=name,
                                   span=span, stream=Stream.STDERR)


@builtin("cd")
def _cd(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    words, state = _builtin_options(interp, name, args, "LPe@", state, io, span)
    if words is None:
        return Outcome.of(state, Status.FAILURE)
    if len(words) > 1 and not any(w.spread for w in words):
        return Outcome.of(_reject(interp, name, "too many arguments", state, io, span), Status.FAILURE)
    if words and words[0].spread:
        state = interp.ctx.unknown(state, UnknownReason.UNSUPPORTED_ARGUMENTS, "cd with unknown operands", span)
        return Outcome.moved(state, Value.opaque(TextKind.ANY, "directory after cd"))
    if not words:
        home = state.var("HOME")
        targets = home.value if home is not None else Value.opaque(TextKind.ANY, "$HOME")
        return join_outcomes([change_directory(interp, t, state.possible() if len(targets) > 1 else state, io, span)
                              for t in targets], interp.ctx.limits)
    if words[0].known == "-":
        oldpwd = state.var("OLDPWD")
        targets = oldpwd.value if oldpwd is not None else Value.opaque(TextKind.ANY, "$OLDPWD")
        return join_outcomes([change_directory(interp, t, state.possible() if len(targets) > 1 else state, io, span,
                                               print_new=True) for t in targets], interp.ctx.limits)
    return search_directory(interp, words[0].text, state, io, span)


def search_directory(interp: BashInterpreter, target: Text, state: State, io: Io, span: Span) -> Outcome:
    """``cd NAME`` with ``CDPATH`` set by the command: a relative NAME (not
    ``./``, ``../``, ``.`` or ``..``) is looked for in each folder it lists,
    in order (an empty entry: the working directory). The first that has it
    is entered, and the new directory printed unless the entry was empty;
    with none, NAME under the working directory. A candidate the evidence
    does not decide may be the one: the search goes on past it too."""
    known = target.known
    cdpath = state.vars.get("CDPATH")
    if known is None or known == "" or known.startswith(("/", "./", "../")) or known in (".", "..") \
            or cdpath is None or cdpath.is_set is False:
        return change_directory(interp, target, state, io, span)
    entries = cdpath.value.single.known.split(":") if cdpath.value.single is not None and \
        cdpath.value.single.known is not None else None
    if entries is None:
        # Folders not known: NAME may be under any of them.
        moved = Outcome.moved(state.possible(), Value.opaque(TextKind.ANY, f"directory {known} on CDPATH"))
        return join_outcomes([Outcome(moved.ok, None), change_directory(interp, target, state.possible(), io, span)],
                             interp.ctx.limits)
    outcomes: list[Outcome] = []
    for entry in entries:
        candidate = Text.literal(known if entry == "" else entry.rstrip("/") + "/" + known)
        path = interp.ctx.resolve(candidate, state)
        info = interp.ctx.fs(state).stat(path) if isinstance(path, FsPath) else None
        if isinstance(info, Stat) and info.kind is not FileKind.DIRECTORY:
            continue
        found = change_directory(interp, candidate, state.possible() if info is None or outcomes else state, io, span,
                                 print_new=entry != "")
        if isinstance(info, Stat):           # the first one that exists: the search ends here
            outcomes.append(found)
            return join_outcomes(outcomes, interp.ctx.limits) if len(outcomes) > 1 else found
        outcomes.append(Outcome(found.ok, None))
    outcomes.append(change_directory(interp, target, state.possible() if outcomes else state, io, span))
    return join_outcomes(outcomes, interp.ctx.limits) if len(outcomes) > 1 else outcomes[0]


@builtin("pushd")
def _pushd(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    words = [a for a in args if a.known != "-n"]
    stack = state.dirstack
    if not words:
        # Swap the top two directories.
        if stack == ():
            return Outcome.of(_reject(interp, name, "no other directory", state, io, span), Status.FAILURE)
        if stack is None:
            return Outcome.moved(state, Value.opaque(TextKind.ANY, "directory after pushd"), dirstack=None)
        return Outcome.of(replace(state, cwd=stack[0], dirstack=(state.cwd, *stack[1:])), Status.SUCCESS) \
            .map(lambda s: _output(interp, s, io, opaque_output("pushd"), name, span))
    if words[0].known is not None and words[0].known.startswith(("+", "-")):
        state = interp.ctx.unknown(state, UnknownReason.UNSUPPORTED_ARGUMENTS, "pushd with a stack position", span)
        return Outcome.moved(state, Value.opaque(TextKind.ANY, "directory after pushd"), dirstack=None)
    previous = state.cwd
    outcome = search_directory(interp, words[0].text, state, io, span)
    return outcome.map(lambda s: replace(_output(interp, s, io, opaque_output("pushd"), name, span),
                                         dirstack=None if stack is None else (previous, *stack))
                       if s.status is Status.SUCCESS else s)


@builtin("popd")
def _popd(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    stack = state.dirstack
    if stack is None:
        return Outcome.moved(state, Value.opaque(TextKind.ANY, "directory after popd"))
    if not stack:
        return Outcome.of(_reject(interp, name, "directory stack empty", state, io, span), Status.FAILURE)
    state = replace(state, dirstack=stack[1:])
    outcomes = [change_directory(interp, t, state.possible() if len(stack[0]) > 1 else state, io, span) for t in stack[0]]
    return join_outcomes(outcomes, interp.ctx.limits).map(lambda s: _output(interp, s, io, opaque_output("popd"), name, span))


@builtin("dirs")
def _dirs(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    return Outcome.of(_output(interp, state, io, opaque_output("dirs"), name, span), Status.SUCCESS)


# Control transfer --------------------------------------------------------------

def _jump(kind: JumpKind, default: Status) -> Builtin:
    def run(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
        first = args[0].known if args else ""
        if kind in {JumpKind.BREAK, JumpKind.CONTINUE}:
            levels = parse_int(first) if first and first.isdigit() and parse_int(first) > 0 else 1
            return Outcome.unreachable((Jump(kind, state, Status.SUCCESS, levels),))
        status = _status_of(first, state.status if default is Status.UNKNOWN else default)
        return Outcome.unreachable((Jump(kind, replace(state, status=status if status is not Status.UNKNOWN else state.status),
                                         status),))
    return run


BUILTINS["exit"] = _jump(JumpKind.EXIT, Status.UNKNOWN)
BUILTINS["return"] = _jump(JumpKind.RETURN, Status.UNKNOWN)
BUILTINS["break"] = _jump(JumpKind.BREAK, Status.SUCCESS)
BUILTINS["continue"] = _jump(JumpKind.CONTINUE, Status.SUCCESS)


# Shell state ----------------------------------------------------------------------

_SET_LETTERS = {"e": ShellOption.ERREXIT, "u": ShellOption.NOUNSET, "f": ShellOption.NOGLOB,
                "C": ShellOption.NOCLOBBER}
_SET_NAMES = {"errexit": ShellOption.ERREXIT, "nounset": ShellOption.NOUNSET, "noglob": ShellOption.NOGLOB,
              "pipefail": ShellOption.PIPEFAIL, "noclobber": ShellOption.NOCLOBBER}
#: set options that change nothing this analysis reports (posix: aliases, handled in _set).
_SET_HARMLESS = frozenset({"vi", "emacs", "history", "histexpand", "monitor", "notify", "ignoreeof",
                           "interactive-comments", "hashall", "xtrace", "verbose", "errtrace", "functrace",
                           "privileged", "noexec", "physical", "posix", "braceexpand"})
_SET_HARMLESS_LETTERS = frozenset("xvhmbHEPTnpB")


@builtin("set")
def _set(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    if not args:
        return Outcome.of(_output(interp, state, io, opaque_output("set"), name, span), Status.SUCCESS)
    options = set(state.options)
    words = list(args)
    while words:
        word = words.pop(0)
        text = word.known
        if text is None:
            # Options or positional parameters? The shell's own state is what is unknown.
            state = interp.ctx.unknown(state, UnknownReason.AMBIGUOUS_ARGUMENTS, f"set {word.describe()}", span,
                                       command="set")
            return Outcome.of(state, Status.UNKNOWN)
        if text in {"--", "-"}:
            positional = tuple(Value.of(w.text) if not w.spread else Value.opaque(TextKind.ANY, "argument") for w in words)
            return Outcome.of(replace(state, options=frozenset(options), positional=positional), Status.SUCCESS)
        if not text or text[0] not in "-+":
            positional = tuple(Value.of(w.text) for w in [word, *words])
            return Outcome.of(replace(state, options=frozenset(options), positional=positional), Status.SUCCESS)
        enable = text[0] == "-"
        for letter in text[1:]:
            if letter == "o":
                option_name = words.pop(0).known if words else None
                if option_name is None:
                    return Outcome.of(_output(interp, state, io, opaque_output("set -o"), name, span), Status.SUCCESS)
                option = _SET_NAMES.get(option_name)
            else:
                option = _SET_LETTERS.get(letter)
            if option is not None:
                (options.add if enable else options.discard)(option)
            elif letter == "o" and option_name == "posix" and enable:
                state = _expand_aliases(state, True)     # POSIX mode expands aliases
            elif (letter == "o" and option_name not in _SET_HARMLESS) or (letter != "o" and letter not in
                                                                             _SET_HARMLESS_LETTERS):
                # set -a (export all), -k, -t, +B ...: not modeled.
                shown = f"-o {option_name}" if letter == "o" else text[0] + letter
                state = interp.ctx.unknown(state, UnknownReason.UNMODELED_OPTIONS, f"set: {shown}", span,
                                           command="set")
    return Outcome.of(replace(state, options=frozenset(options)), Status.SUCCESS)


@builtin("shift")
def _shift(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    count_text = args[0].known if args else "1"
    if count_text is None or not count_text.isdigit():
        return Outcome.of(replace(state, positional=()), Status.UNKNOWN)
    count = parse_int(count_text)
    if count > len(state.positional):
        return Outcome.of(state, Status.FAILURE)
    return Outcome.of(replace(state, positional=state.positional[count:]), Status.SUCCESS)


@builtin("unset")
def _unset(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    functions = reference = False
    for arg in args:
        text = arg.known
        if text == "-v":
            continue
        if text == "-n":
            reference = True                # unset -n r: the reference itself, not what it stands for
            continue
        if text == "-f":
            functions = True
            continue
        if text is None:
            interp.ctx.diagnostics.append(_diagnostic("unset of an unknown name", span))
            continue
        if functions:
            state = replace(state, functions={k: v for k, v in state.functions.items() if k != text})
            continue
        var = state.var(text)
        if var is not None and var.readonly:
            return Outcome.of(state, Status.FAILURE)
        if var is None or var.exported:
            state = interp.ctx.emit(state, Effect(Action.UNSET, VariableTarget(text, True)), span=span)
        state = state.unset(text, reference=reference)
    return Outcome.of(state, Status.SUCCESS)


def _diagnostic(description: str, span: Span):  # type: ignore[no-untyped-def]
    from ..shell.runtime import Diagnostic
    return Diagnostic(UnknownReason.UNSUPPORTED_ARGUMENTS, description, span)


def declare(interp: BashInterpreter, node: ast.Declaration, state: State, io: Io) -> Outcome:
    """``export``, ``readonly``, ``local``, ``declare`` and ``typeset``."""
    flags_on: set[str] = set()
    flags_off: set[str] = set()
    for option in node.options:
        interp.ctx.coverage.visit(option)            # read as written (the parser keeps only literal options)
        text = option.literal or ""
        (flags_on if text.startswith("-") else flags_off).update(text[1:])
    operands = list(node.operands)
    if "f" in flags_on and operands and not flags_on & {"p", "F"} and \
            (node.keyword == "export" or flags_on & {"x"} or flags_off & {"x"}):
        return _export_functions(interp, node, operands, export=not ("n" in flags_on or "x" in flags_off),
                                 state=state, io=io)
    if "n" in flags_on and node.keyword != "export":
        return _name_references(interp, node, operands, readonly=True if "r" in flags_on else None,
                                state=state, io=io)
    if "n" in flags_off:
        # declare +n r: r is an ordinary variable again, holding the name it referenced.
        for operand in operands:
            name = operand.name if isinstance(operand, ast.Assignment) else operand.literal
            var = state.vars.get(name) if name else None
            if var is not None and var.ref is not None:
                state = replace(state, vars={**state.vars, name: replace(var, ref=None)})
        flags_off.discard("n")
    if not operands or flags_on & {"p", "f", "F"}:
        return Outcome.of(_output(interp, state, io, opaque_output(node.keyword), node.keyword, node.span), Status.SUCCESS)
    exported = True if node.keyword == "export" and "n" not in flags_on or "x" in flags_on else (False if "x" in flags_off else None)
    if node.keyword == "export" and "n" in flags_on:
        exported = False
    readonly = True if node.keyword == "readonly" or "r" in flags_on else None
    failed = False
    for operand in operands:
        if isinstance(operand, ast.Assignment):
            value, elements, state, _ = interp.assignment_value(operand, state, io)
            state, rejected = interp.guarded_assign(state, operand.name, value, elements, node.span, io,
                                                    exported=exported, readonly=readonly)
            failed = failed or rejected
            continue
        values, state, _ = interp.expander.single(operand, state, io)
        for text in values:
            known = text.known
            if known is None:
                interp.ctx.diagnostics.append(_diagnostic(f"{node.keyword} of an unknown name", node.span))
                continue
            variable, equals, rest = known.partition("=")
            if equals:
                state = interp.assign(state, variable, Value.literal(rest), None, node.span, exported=exported, readonly=readonly)
            else:
                state = state.set_attributes(variable, exported=exported, readonly=readonly)
                var = state.var(variable)
                if exported and var is not None:
                    state = interp.ctx.emit(state, Effect(Action.SET, VariableTarget(variable, True), var.value), span=node.span)
    return Outcome.of(state, Status.FAILURE if failed else Status.SUCCESS)


_REFERENCE_TARGET = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _name_references(interp: BashInterpreter, node: ast.Declaration, operands: list, *, readonly: bool | None,
                     state: State, io: Io) -> Outcome:
    """``declare -n r=t`` (``local -n``, ``typeset -n``): r stands for the
    variable t. Bash refuses a target that is not a variable name
    (``local -n r=/etc``: r is not made, so "$r" is empty) and r itself."""
    failed = False
    for operand in operands:
        if isinstance(operand, ast.Assignment):
            name = operand.name
            value, _, state, _ = interp.assignment_value(operand, state, io)
        else:
            values, state, _ = interp.expander.single(operand, state, io)
            text = values.single.known if values.single is not None else None
            if text is None:
                interp.ctx.diagnostics.append(_diagnostic(f"{node.keyword} -n of an unknown name", node.span))
                continue
            name, equals, rest = text.partition("=")
            if not equals:
                # declare -n r: a reference to the variable whose name r holds, or to none yet.
                old = state.vars.get(name)
                held = old.value.single.known if old is not None and old.value.single is not None else None
                state = state.reference(name, held if held and _REFERENCE_TARGET.fullmatch(held) and held != name
                                        else "", readonly=readonly)
                continue
            value = Value.literal(rest)
        targets = {t.known for t in value}
        if len(targets) != 1 or None in targets:
            state = state.reference(name, UNKNOWN_REFERENCE, readonly=readonly)
            continue
        target = targets.pop()
        assert target is not None
        if target == name:
            problem = f"{name}: nameref variable self references not allowed"
        elif not _REFERENCE_TARGET.fullmatch(target):
            # arr[1] is a valid target too: what it stands for is not followed.
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\[.+\]", target):
                state = state.reference(name, UNKNOWN_REFERENCE, readonly=readonly)
                continue
            problem = f"`{target}': invalid variable name for name reference"
        else:
            state = state.reference(name, target, readonly=readonly)
            continue
        failed = True
        state = interp.ctx.write_output(state, io.stderr, Value.literal(f"bash: {node.keyword}: {problem}\n"),
                                        command=node.keyword, span=node.span, stream=Stream.STDERR)
    return Outcome.of(state, Status.FAILURE if failed else Status.SUCCESS)


def _export_functions(interp: BashInterpreter, node: ast.Declaration, operands: list, *, export: bool,
                      state: State, io: Io) -> Outcome:
    """``export -f NAME`` (``declare -fx``): child bash processes get the
    function, as it is defined when they start. ``-n`` / ``+x`` takes the
    export back. A name that is not a function fails."""
    exported = set(state.functions.get(EXPORTED_FUNCTIONS, frozenset()))
    failed = False
    for operand in operands:
        values, state, _ = interp.expander.single(operand, state, io)
        for text in values:
            name = text.known
            if name is None:
                interp.ctx.diagnostics.append(_diagnostic(f"{node.keyword} -f of an unknown name", node.span))
            elif name not in state.functions:
                failed = True
            elif export:
                exported.add(name)
            else:
                exported.discard(name)
    state = replace(state, functions={**state.functions, EXPORTED_FUNCTIONS: frozenset(exported)})
    return Outcome.of(state, Status.FAILURE if failed else Status.SUCCESS)


@builtin("export", "readonly", "local", "declare", "typeset")
def _declare_words(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    """The word form (``builtin export x=1``): assignments arrive as text."""
    options = tuple(ast.Word((ast.Lit(a.known, True),), span) for a in args
                    if a.known is not None and a.known[:1] in "-+" and len(a.known) > 1)
    operands = tuple(ast.Word((ast.Lit(a.known, True),), span) if a.known is not None else ast.Word((ast.Unknown("operand"),), span)
                     for a in args if not (a.known is not None and a.known[:1] in "-+" and len(a.known) > 1))
    return declare(interp, ast.Declaration(name, options, operands, span), state, io)


@builtin("let")
def _let(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    value = Text.literal("0")
    for arg in args:
        if arg.known is None:
            return Outcome.of(state, Status.UNKNOWN)
        value, state, failed = interp.expander.arithmetic(arg.known, state, io)
        if failed:
            return Outcome.of(state, Status.FAILURE)
    known = value.known
    return Outcome.of(state, Status.UNKNOWN if known is None else Status.FAILURE if known == "0" else Status.SUCCESS)


# Input --------------------------------------------------------------------------

@builtin("read")
def _read(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    names: list[str] = []
    words = list(args)
    raw = False
    exact = True
    array = None
    while words:
        text = words[0].known
        if text is None:
            return _unknown_read(interp, state, names or ["REPLY"], span)
        if not text.startswith("-") or text == "-":
            break
        words.pop(0)
        if text == "--":
            break
        for index, letter in enumerate(text[1:]):
            if letter in "pdtnNuie a":
                value = text[index + 2:] or (words.pop(0).known if words else "")
                if letter == "p":
                    state = interp.ctx.write_output(state, io.stderr, Value.literal(value or ""), command="read", span=span)
                elif letter == "a":
                    array = value
                elif letter in "dnNu":
                    exact = False
                break
            if letter == "r":
                raw = True
    reply = not words           # no names: REPLY takes the whole line, nothing stripped
    names = [w.known or "REPLY" for w in words] or ["REPLY"]
    if array is not None:
        names = [array]
        exact = False
    consumed = state.consumed.get(io.stdin.source, 0)
    if not exact or consumed is None:
        return _unknown_read(interp, state, names, span, io)
    outcomes = []
    for text in io.stdin.content:
        lines = text.split("\n")
        branch = state.possible() if len(io.stdin.content) > 1 else state
        if lines is None:
            outcomes.append(_unknown_read(interp, branch, names, span, io))
            continue
        if consumed >= len(lines) or (consumed == len(lines) - 1 and lines[-1].segments == ()):
            # End of input: variables become empty and read fails.
            for variable in names:
                branch = branch.assign(variable, EMPTY_VALUE)
            outcomes.append(Outcome.of(_consume(branch, io, consumed), Status.FAILURE))
            continue
        line = lines[consumed]
        if not raw:
            line = _map_literal(line, lambda s: re.sub(r"\\(.)", r"\1", s))
        terminated = consumed < len(lines) - 1
        fields = _split_read(line, len(names), None if reply else ifs_of(branch))
        for variable, value in zip(names, fields):
            branch = branch.assign(variable, Value.of(value))
        outcomes.append(Outcome.of(_consume(branch, io, consumed + 1), Status.SUCCESS if terminated else Status.FAILURE))
    return join_outcomes(outcomes, interp.ctx.limits)


def _consume(state: State, io: Io, lines: int | None) -> State:
    return replace(state, consumed={**state.consumed, io.stdin.source: lines})


def _unknown_read(interp, state, names, span, io=None):  # type: ignore[no-untyped-def]
    for variable in names:
        state = state.assign(variable, Value.opaque(TextKind.ANY, "input line"))
    if io is not None:
        state = _consume(state, io, None)
    return Outcome.of(state, Status.UNKNOWN)


def _split_read(line: Text, count: int, ifs: str | None) -> list[Text]:
    """Split a line into ``count`` fields by IFS (bash/ifs.py); the last
    field keeps the rest of the line. ``ifs`` None: not split (REPLY)."""
    known = line.known
    if known is None:
        if count == 1:
            return [line]
        return [Text.opaque(TextKind.ANY, "input field")] * count
    if ifs is None:
        return [Text.literal(known)]
    return [Text.literal(p) for p in read_fields(known, count, ifs)]


@builtin("mapfile", "readarray")
def _mapfile(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    names = [a.known for a in args if a.known is not None and not a.known.startswith("-")]
    target = names[-1] if names else "MAPFILE"
    state = state.assign(target, Value.opaque(TextKind.ANY, "input lines"))
    return Outcome.of(_consume(state, io, None), Status.SUCCESS)


@builtin("getopts")
def _getopts(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    if len(args) >= 2 and args[1].known is not None:
        state = state.assign(args[1].known, Value.opaque(TextKind.SAFE, "option letter"))
    state = state.assign("OPTARG", Value.opaque(TextKind.ANY, "$OPTARG"))
    return Outcome.of(state, Status.UNKNOWN)


# Running other code -----------------------------------------------------------------

def _joined(args: tuple[Arg, ...]) -> Text | None:
    if any(a.spread for a in args):
        return None
    text = EMPTY
    for index, arg in enumerate(args):
        text = text + (Text.literal(" ") if index else EMPTY) + arg.text
    return text


@builtin("eval")
def _eval(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    code = _joined(args)
    source = code.known if code is not None else None
    if source is None:
        state = interp.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, "eval of " + (code.describe() if code else "unknown words"), span,
                                   command="eval", code=Value.of(code) if code is not None else None)
        return Outcome.of(state, Status.UNKNOWN)
    return interp.run_source(source, state, io, span)


@builtin("source", ".")
def _source(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    if not args or args[0].spread:
        return Outcome.of(interp.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, "source of an unknown file", span),
                          Status.UNKNOWN)
    target = interp.ctx.file_target(args[0].text, state)
    state = interp.ctx.emit(state, Effect(Action.READ, target), command=name, span=span)
    state = interp.ctx.emit(state, Effect(Action.EXECUTE, target), command=name, span=span)
    content, missing = interp.read_file(target, state)
    if missing is True:
        return Outcome.of(state, Status.FAILURE)
    source = content.known
    if source is None or len(source) != 1:
        state = interp.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, target.describe(), span, command=name,
                                   code=content)
        return Outcome.of(state, Status.UNKNOWN)
    saved = state.positional
    if len(args) > 1:
        state = replace(state, positional=tuple(Value.of(a.text) for a in args[1:]))
    with interp.ctx.lowered(span):  # code read from a file: one effort lower
        outcome = interp.run_source(source[0], state, io, span)
    # "return" inside a sourced file ends the file, not the caller.
    ok, fail, jumps = outcome.ok, outcome.fail, []
    for jump in outcome.jumps:
        if jump.kind is JumpKind.RETURN:
            outcome_part = Outcome.of(jump.state, jump.status)
            ok = interp_join(interp, ok, outcome_part.ok)
            fail = interp_join(interp, fail, outcome_part.fail)
        else:
            jumps.append(jump)
    result = Outcome(ok, fail, tuple(jumps))
    return result.map(lambda s: replace(s, positional=saved)) if len(args) > 1 else result


#: Runs the BASH_ENV file a non-interactive bash starts with (BashInterpreter.startup
#: puts it before the code): no shell has a command by this name.
STARTUP = "__command_inspector_bash_env"
#: What sh, bash --posix and bash -i start with: aliases are expanded.
ALIASES_ON = "__command_inspector_expand_aliases"


@builtin(ALIASES_ON)
def _aliases_on(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    return Outcome.of(_expand_aliases(state, True), Status.SUCCESS)


def _expand_aliases(state: State, enabled: bool | None) -> State:
    if state.aliases.enabled == enabled:
        return state
    return replace(state, aliases=replace(state.aliases, enabled=enabled))


# Aliases (bash/aliases.py) ---------------------------------------------------------------

#: shopt options modeled here (expand_aliases: State.aliases; the rest: ShellOption).
_SHOPT_OPTIONS = {"dotglob": ShellOption.DOTGLOB, "nullglob": ShellOption.NULLGLOB, "failglob": ShellOption.FAILGLOB,
                  "nocaseglob": ShellOption.NOCASEGLOB, "globstar": ShellOption.GLOBSTAR}
#: shopt options that change nothing this analysis reports: interactive use, history,
#: completion, messages, and extglob (its patterns are unsupported syntax already).
_SHOPT_HARMLESS = frozenset({
    "autocd", "cdable_vars", "cdspell", "checkhash", "checkjobs", "checkwinsize", "cmdhist", "complete_fullquote",
    "direxpand", "dirspell", "extglob", "extquote", "force_fignore", "globasciiranges", "globskipdots",
    "gnu_errfmt", "histappend", "histreedit", "histverify", "hostcomplete", "huponexit", "interactive_comments",
    "lithist", "login_shell", "mailwarn", "no_empty_cmd_completion", "progcomp", "progcomp_alias", "promptvars",
    "restricted_shell", "shift_verbose", "noexpand_translation", "inherit_errexit", "execfail"})


@builtin("shopt")
def _shopt(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    """``-s`` sets and ``-u`` unsets options. Modeled: expand_aliases and the
    glob options; an option that changes nothing reported is left alone; any
    other (or one not known here) is execution.unknown-option."""
    texts = [a.known if not a.spread else None for a in args]
    flags = "".join(t[1:] for t in texts if t is not None and t.startswith("-"))
    names = [t for t in texts if t is None or not t.startswith("-")]
    if ("s" in flags) != ("u" in flags) and "p" not in flags and "q" not in flags:
        enabled = "s" in flags
        options = set(state.options)
        unmodeled: list[str] = []
        for option in names:
            if option == "expand_aliases":
                state = _expand_aliases(state, enabled)
            elif option is not None and "o" not in flags and option in _SHOPT_OPTIONS:
                (options.add if enabled else options.discard)(_SHOPT_OPTIONS[option])
            elif option is not None and "o" in flags and option in _SET_NAMES:
                (options.add if enabled else options.discard)(_SET_NAMES[option])
            elif option is None:
                if state.aliases.enabled is not enabled:
                    state = _expand_aliases(state, None)     # a name not known here: it may be expand_aliases
                unmodeled.append("<unknown option>")
            elif option not in _SHOPT_HARMLESS and option not in _SET_HARMLESS:
                unmodeled.append(option)
        state = replace(state, options=frozenset(options))
        if unmodeled:
            state = interp.ctx.unknown(state, UnknownReason.UNMODELED_OPTIONS, f"shopt: {' '.join(unmodeled)}", span,
                                       command="shopt")
        return Outcome.of(state, Status.SUCCESS)
    if not names or "p" in flags:
        state = _output(interp, state, io, opaque_output(name), name, span)
    return Outcome.of(state, Status.UNKNOWN if names and "q" in flags else Status.SUCCESS)


@builtin("alias")
def _alias(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    """``alias name=value`` defines; ``alias name`` and ``alias`` print."""
    defined = dict(state.aliases.defined)
    status = Status.SUCCESS
    printed = False
    for arg in args:
        if arg.known == "-p":
            printed = True
            continue
        segments = arg.text.segments if not arg.spread else ()
        head = segments[0] if segments and isinstance(segments[0], str) else ""
        if "=" in head:
            alias, _, start = head.partition("=")
            value = Text((start, *segments[1:])) if start else Text(tuple(segments[1:]))
            defined[alias] = (Value.of(value), True)
            continue
        known = arg.known
        if known is None:
            # Defines, or prints, an alias of a name not known here.
            interp.ctx.diagnostics.append(_diagnostic("alias of an unknown name", span))
            defined = {k: (v, False) for k, v in defined.items()}
            status = Status.UNKNOWN
            continue
        printed = True
        entry = defined.get(known)
        if entry is None:
            status = status.join(Status.FAILURE) if status is not Status.SUCCESS else Status.FAILURE
        elif not entry[1]:
            status = Status.UNKNOWN
    if printed or not args:
        state = _output(interp, state, io, opaque_output(name), name, span)
    return Outcome.of(replace(state, aliases=replace(state.aliases, defined=defined)), status)


@builtin("unalias")
def _unalias(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    defined = dict(state.aliases.defined)
    status = Status.SUCCESS
    for arg in args:
        known = arg.known
        if known == "-a":
            defined = {}
        elif known is None:
            defined = {k: (v, False) for k, v in defined.items()}
            status = Status.UNKNOWN
        elif known in defined:
            del defined[known]
        else:
            status = Status.FAILURE
    return Outcome.of(replace(state, aliases=replace(state.aliases, defined=defined)), status)


@builtin(STARTUP)
def _startup(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    """``source`` of the expanded BASH_ENV, but an empty name or a missing
    file is skipped without a message, as bash does. ``-l``: the code it
    starts is read from a file already (one effort lower): the BASH_ENV
    file, read by the same bash, is not lowered again."""
    lowered = bool(args) and args[0].known == "-l"
    args = args[1:] if lowered else args
    if len(args) != 1 or args[0].spread or args[0].text.known is None:
        return Outcome.of(interp.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, "the file BASH_ENV names", span,
                                             command="bash"), Status.UNKNOWN)
    if args[0].text.known == "":
        return Outcome.of(state, Status.SUCCESS)
    target = interp.ctx.file_target(args[0].text, state)
    if interp.ctx.observe(state, target) is FileKind.MISSING:
        return Outcome.of(state, Status.SUCCESS)
    if lowered:
        with interp.ctx.raised(span):
            return _source(interp, "bash", args[:1], state, io, span)
    return _source(interp, "bash", args[:1], state, io, span)


def interp_join(interp, a, b):  # type: ignore[no-untyped-def]
    from ..core.state import join_states
    return join_states(a, b, interp.ctx.limits)


@builtin("exec")
def _exec(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    if not args:
        return Outcome.of(state, Status.SUCCESS)   # redirections only
    words = list(args)
    while words and words[0].known in {"-c", "-l"}:
        words.pop(0)
    if len(words) >= 2 and words[0].known == "-a":
        words = words[2:]
    if not words:
        return Outcome.of(state, Status.SUCCESS)
    outcome = interp.command(tuple(words), [], state, io, span, functions=False)
    jumps = list(outcome.jumps)
    if outcome.ok is not None:
        jumps.append(Jump(JumpKind.EXIT, outcome.ok, Status.SUCCESS))
    if outcome.fail is not None:
        jumps.append(Jump(JumpKind.EXIT, outcome.fail, Status.FAILURE))
    return Outcome.unreachable(tuple(jumps))


@builtin("command")
def _command(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    words = list(args)
    describe = False
    while words and words[0].known is not None and words[0].known.startswith("-") and words[0].known != "-":
        flag = words.pop(0).known
        if flag == "--":
            break
        describe = describe or "v" in flag or "V" in flag  # type: ignore[operator]
    if not words:
        return Outcome.of(state, Status.SUCCESS)
    if describe:
        return Outcome.of(_output(interp, state, io, opaque_output("command -v"), name, span), Status.UNKNOWN)
    return interp.command(tuple(words), interp.prefix, state, io, span, functions=False)


@builtin("builtin")
def _builtin(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    if not args or args[0].known not in BUILTINS:
        return Outcome.of(state, Status.FAILURE if args and args[0].known is not None else Status.UNKNOWN)
    target = args[0].known
    assert target is not None
    return BUILTINS[target](interp, target, args[1:], state, io, span)


@builtin("time")
def _time(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    words = [a for a in args]
    while words and words[0].known == "-p":
        words.pop(0)
    if not words:
        return Outcome.of(state, Status.SUCCESS)
    outcome = interp.command(tuple(words), interp.prefix, state, io, span)
    return outcome.map(lambda s: interp.ctx.write_output(s, io.stderr, Value.opaque(TextKind.ANY, "timing"),
                                                         command="time", span=span))


@builtin("trap")
def _trap(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    texts = _texts(args)
    if not args or texts[0] in {"-l", "-p"}:
        return Outcome.of(_output(interp, state, io, opaque_output("trap"), name, span), Status.SUCCESS)
    code = texts[0]
    if code is None:
        state = interp.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, "trap handler", span)
        return Outcome.of(state, Status.SUCCESS)
    if code in {"", "-"} or len(args) == 1:
        return Outcome.of(state, Status.SUCCESS)
    # The handler runs later, if its signal arrives: its effects are possible.
    handler = interp.run_source(code, state.possible(), io, span)
    after = handler.after(state.possible(), interp.ctx.limits)
    if after is not None:
        state = replace(state, files=after.files, buffers=after.buffers)
    return Outcome.of(state, Status.SUCCESS)


# Tests -----------------------------------------------------------------------------

_UNARY_FILE = set("bcdefghknprsStuwxGLNOS") | {"a"}
_BINARY = {"=", "==", "!=", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef", "=~"}


@builtin("test", "[")
def _test_builtin(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    words = list(args)
    if name == "[":
        if not words or words[-1].known != "]":
            return Outcome.of(state, Status.FAILURE)
        words = words[:-1]
    if any(w.spread for w in words):
        return Outcome.of(state, Status.UNKNOWN)
    status = _TestParser(interp, state, [w.text for w in words], pattern_right=False).evaluate()
    return Outcome.of(state, status)


def evaluate_test_expr(interp: BashInterpreter, expression: ast.TestExpr, state: State, io: Io) -> Outcome:
    status, state = _evaluate_expr(interp, expression, state, io)
    return Outcome.of(state, status)


def _evaluate_expr(interp: BashInterpreter, expression: ast.TestExpr, state: State, io: Io) -> tuple[Status, State]:
    if expression.op is ast.TestOp.NOT:
        status, state = _evaluate_expr(interp, expression.operands[0], state, io)
        return status.negate(), state
    if expression.op in {ast.TestOp.AND, ast.TestOp.OR}:
        left, state = _evaluate_expr(interp, expression.operands[0], state, io)
        short = Status.FAILURE if expression.op is ast.TestOp.AND else Status.SUCCESS
        if left is short:
            interp.ctx.coverage.skip([expression.operands[1]])      # [[ false && x ]]: x is not evaluated
            return left, state
        right, state = _evaluate_expr(interp, expression.operands[1], state, io)
        if left is Status.UNKNOWN:
            return (Status.UNKNOWN if right is not short else short), state
        return right, state
    texts: list[Text] = []
    words = expression.words
    several = False
    for index, word in enumerate(words):
        literal = word.literal
        is_operator = len(words) == 3 and index == 1 or len(words) == 2 and index == 0
        if is_operator and literal is not None:
            interp.ctx.coverage.visit(word)          # an operator, read as written
            texts.append(Text.literal(literal))
            continue
        pattern = len(words) == 3 and index == 2 and words[1].literal in {"==", "=", "!="}
        values, state, _ = interp.expander.single(word, state, io, Mode.PATTERN if pattern else Mode.SINGLE)
        if len(values) != 1:
            several = True                           # the rest is still expanded: $(...) in it runs
            continue
        texts.append(values.options[0])
    if several:
        return Status.UNKNOWN, state
    return _TestParser(interp, state, texts, pattern_right=True).evaluate(), state


class _TestParser:
    """``test`` expression grammar with three-valued results."""

    def __init__(self, interp: BashInterpreter, state: State, words: list[Text], *, pattern_right: bool):
        self.interp, self.state, self.words = interp, state, words
        self.position = 0
        self.pattern_right = pattern_right

    def evaluate(self) -> Status:
        if not self.words:
            return Status.FAILURE
        try:
            result = self._or()
        except IndexError:
            return Status.FAILURE
        if self.position == len(self.words):
            return result
        # Words left over: with all of them known, no operator could take them, and test fails with a usage
        # error ([ a b c ]: "too many arguments", status 2).
        return Status.FAILURE if all(word.known is not None for word in self.words) else Status.UNKNOWN

    def _peek(self, offset: int = 0) -> str | None:
        index = self.position + offset
        return self.words[index].known if index < len(self.words) else None

    def _or(self) -> Status:
        result = self._and()
        while self._peek() == "-o":
            self.position += 1
            right = self._and()
            result = Status.SUCCESS if Status.SUCCESS in (result, right) else (
                Status.FAILURE if result is right is Status.FAILURE else Status.UNKNOWN)
        return result

    def _and(self) -> Status:
        result = self._not()
        while self._peek() == "-a" and self.position + 1 < len(self.words):
            self.position += 1
            right = self._not()
            result = Status.FAILURE if Status.FAILURE in (result, right) else (
                Status.SUCCESS if result is right is Status.SUCCESS else Status.UNKNOWN)
        return result

    def _not(self) -> Status:
        if self._peek() == "!" and len(self.words) - self.position > 1:
            self.position += 1
            return self._not().negate()
        return self._primary()

    def _primary(self) -> Status:
        remaining = len(self.words) - self.position
        if self._peek() == "(" and remaining >= 3:
            self.position += 1
            result = self._or()
            if self._peek() == ")":
                self.position += 1
            return result
        if remaining >= 3 and self._peek(1) in _BINARY:
            left, operator, right = self.words[self.position], self._peek(1), self.words[self.position + 2]
            self.position += 3
            return self._binary(left, operator or "", right)
        first = self._peek()
        if remaining >= 2 and first is not None and len(first) == 2 and first[0] == "-" and first[1] in _UNARY_FILE | {"z", "n", "v", "o"}:
            operand = self.words[self.position + 1]
            self.position += 2
            return self._unary(first[1], operand)
        word = self.words[self.position]
        self.position += 1
        return _non_empty(word)

    def _unary(self, letter: str, operand: Text) -> Status:
        if letter == "z":
            return _non_empty(operand).negate()
        if letter == "n":
            return _non_empty(operand)
        if letter == "v":
            name = operand.known
            var = self.state.var(name) if name is not None else None
            if var is None:
                return Status.UNKNOWN
            return {True: Status.SUCCESS, False: Status.FAILURE}.get(var.is_set, Status.UNKNOWN)  # type: ignore[arg-type]
        if letter in {"o", "t"}:
            return Status.UNKNOWN
        if operand.known == "":
            return Status.FAILURE       # no file has an empty name
        path = self.interp.ctx.resolve(operand, self.state)
        if not isinstance(path, FsPath):
            return Status.UNKNOWN
        info = self.interp.ctx.fs(self.state).stat(path)
        if not isinstance(info, Stat):
            return Status.UNKNOWN
        exists = info.kind is not FileKind.MISSING
        if not exists:
            return Status.FAILURE
        if letter in {"e", "a"}:
            return Status.SUCCESS
        if letter == "f":
            return Status.SUCCESS if info.kind is FileKind.FILE else Status.FAILURE
        if letter == "d":
            return Status.SUCCESS if info.kind is FileKind.DIRECTORY else Status.FAILURE
        if letter == "s" and info.kind is FileKind.FILE and info.size is not None:
            return Status.SUCCESS if info.size > 0 else Status.FAILURE
        if letter == "x" and info.kind is FileKind.FILE and info.executable is not None:
            return Status.SUCCESS if info.executable else Status.FAILURE
        if letter in {"b", "c", "p", "S"} and info.kind in {FileKind.FILE, FileKind.DIRECTORY}:
            return Status.FAILURE
        return Status.UNKNOWN

    def _binary(self, left: Text, operator: str, right: Text) -> Status:
        if operator in {"=", "==", "!="}:
            if self.pattern_right:
                verdict = matches(left, right)
            else:
                verdict = None if left.known is None or right.known is None else left.known == right.known
                if verdict is None and _disjoint(left, right):
                    verdict = False
            status = Status.UNKNOWN if verdict is None else Status.SUCCESS if verdict else Status.FAILURE
            return status.negate() if operator == "!=" else status
        if operator in {"<", ">"}:
            if left.known is None or right.known is None:
                return Status.UNKNOWN
            return Status.SUCCESS if (left.known < right.known if operator == "<" else left.known > right.known) else Status.FAILURE
        if operator.startswith("-") and operator[1:] in {"eq", "ne", "lt", "le", "gt", "ge"}:
            try:
                a, b = parse_int((left.known or "x").strip()), parse_int((right.known or "x").strip())
            except ValueError:
                return Status.UNKNOWN
            result = {"eq": a == b, "ne": a != b, "lt": a < b, "le": a <= b, "gt": a > b, "ge": a >= b}[operator[1:]]
            return Status.SUCCESS if result else Status.FAILURE
        if operator == "=~" and left.known is not None and right.known is not None:
            try:
                return Status.SUCCESS if re.search(right.known, left.known) else Status.FAILURE
            except re.error:
                return Status.UNKNOWN
        return Status.UNKNOWN


def _non_empty(text: Text) -> Status:
    if text.known is not None:
        return Status.SUCCESS if text.known else Status.FAILURE
    return Status.UNKNOWN if text.may_be_empty else Status.SUCCESS


def _disjoint(left: Text, right: Text) -> bool:
    """A safe value can never equal text containing characters it cannot hold."""
    for a, b in ((left, right), (right, left)):
        if a.kind is TextKind.SAFE and b.known is not None and (b.known == "" or not all(
                c.isalnum() or c in "._+-" for c in b.known)):
            return True
    return False


__all__ = ["BUILTINS", "declare", "evaluate_test_expr", "change_directory", "Opaque", "FileTarget", "join_values",
           "EMPTY_VALUE"]
