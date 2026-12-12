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

from ..commands.base import Arg
from ..core.effects import Action, Effect, Span
from ..core.evidence import FileKind, Stat
from ..core.paths import FsPath
from ..core.state import EXPORTED_FUNCTIONS, ShellOption, State, Status
from ..core.targets import FileTarget, Stream, UnknownReason, UsageTarget, VariableTarget
from ..core.text import EMPTY, Opaque, Text, TextKind
from ..core.values import EMPTY_VALUE, Value, join_values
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
        return Status.SUCCESS if int(text) % 256 == 0 else Status.FAILURE
    except ValueError:
        return Status.FAILURE


# Trivial ----------------------------------------------------------------------------

@builtin(":", "true")
def _true(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    return Outcome.of(state, Status.SUCCESS)


@builtin("false")
def _false(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    return Outcome.of(state, Status.FAILURE)


_QUIET = ("wait", "umask", "shopt", "alias", "unalias", "hash", "jobs", "disown", "ulimit", "times", "enable",
          "bind", "complete", "compgen", "compopt", "help", "history", "caller", "suspend", "logout", "fc", "type")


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


@builtin("echo")
def _echo(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    newline, escapes = True, False
    words = list(args)
    while words and words[0].known is not None and re.fullmatch(r"-[neE]+", words[0].known or ""):
        for flag in (words[0].known or "")[1:]:
            newline = newline and flag != "n"
            escapes = True if flag == "e" else False if flag == "E" else escapes
        words.pop(0)
    text = EMPTY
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
        text = text + (Text.literal(" ") if index else EMPTY) + piece
        if stopped:
            break
    if newline and not stopped:
        text = text + Text.literal("\n")
    return Outcome.of(_output(interp, state, io, text, name, span), Status.SUCCESS)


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
    output = _format(words[0], words[1:])
    if target is not None:
        state = interp.assign(state, target, Value.of(output), None, span)
    elif target is None and len(args) >= 2 and args[0].known == "-v":
        state = interp.ctx.unknown(state, UnknownReason.UNSUPPORTED_ARGUMENTS, "printf -v with unknown name", span)
    else:
        state = _output(interp, state, io, output, name, span)
    return Outcome.of(state, Status.SUCCESS)


def _format(format_arg: Arg, args: list[Arg]) -> Text:
    fmt = format_arg.known
    if fmt is None or any(a.spread for a in args):
        return Text.opaque(TextKind.ANY, "printf output")
    out = EMPTY
    remaining = list(args)
    while True:
        consumed = False
        position = 0
        for match in _PRINTF_SPEC.finditer(fmt):
            literal, _ = _escapes(fmt[position:match.start()])
            out = out + Text.literal(literal)
            position = match.end()
            flags, width, precision, conversion = match.groups()
            if conversion == "%":
                out = out + Text.literal("%")
                continue
            if width == "*" or precision == "*":
                return Text.opaque(TextKind.ANY, "printf output")
            arg = remaining.pop(0).text if remaining else Text.literal("")
            consumed = True
            out = out + _convert(arg, flags, width, precision, conversion)
        tail, stop = _escapes(fmt[position:])
        out = out + Text.literal(tail)
        if stop or not consumed or not remaining:
            return out


def _convert(arg: Text, flags: str, width: str | None, precision: str | None, conversion: str) -> Text:
    known = arg.known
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
            number = ord(stripped[1]) if stripped[:1] in "'\"" and len(stripped) > 1 else int(stripped or "0", 0)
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
    return change_directory(interp, words[0].text, state, io, span)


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
    outcome = change_directory(interp, words[0].text, state, io, span)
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
            levels = int(first) if first and first.isdigit() and int(first) > 0 else 1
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
    return Outcome.of(replace(state, options=frozenset(options)), Status.SUCCESS)


@builtin("shift")
def _shift(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    count_text = args[0].known if args else "1"
    if count_text is None or not count_text.isdigit():
        return Outcome.of(replace(state, positional=()), Status.UNKNOWN)
    count = int(count_text)
    if count > len(state.positional):
        return Outcome.of(state, Status.FAILURE)
    return Outcome.of(replace(state, positional=state.positional[count:]), Status.SUCCESS)


@builtin("unset")
def _unset(interp, name, args, state, io, span):  # type: ignore[no-untyped-def]
    functions = False
    for arg in args:
        text = arg.known
        if text in {"-v", "-n"}:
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
        state = state.unset(text)
    return Outcome.of(state, Status.SUCCESS)


def _diagnostic(description: str, span: Span):  # type: ignore[no-untyped-def]
    from ..shell.runtime import Diagnostic
    return Diagnostic(UnknownReason.UNSUPPORTED_ARGUMENTS, description, span)


def declare(interp: BashInterpreter, node: ast.Declaration, state: State, io: Io) -> Outcome:
    """``export``, ``readonly``, ``local``, ``declare`` and ``typeset``."""
    flags_on: set[str] = set()
    flags_off: set[str] = set()
    for option in node.options:
        text = option.literal or ""
        (flags_on if text.startswith("-") else flags_off).update(text[1:])
    operands = list(node.operands)
    if "f" in flags_on and operands and not flags_on & {"p", "F"} and \
            (node.keyword == "export" or flags_on & {"x"} or flags_off & {"x"}):
        return _export_functions(interp, node, operands, export=not ("n" in flags_on or "x" in flags_off),
                                 state=state, io=io)
    if "n" in flags_on:
        state = interp.ctx.unknown(state, UnknownReason.UNSUPPORTED_SYNTAX, "name reference", node.span)
        return Outcome.of(state, Status.UNKNOWN)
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
        fields = _split_read(line, len(names))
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


def _split_read(line: Text, count: int) -> list[Text]:
    """Split a line into ``count`` fields with the default IFS; the last field
    keeps the rest of the line."""
    known = line.known
    if known is None:
        if count == 1:
            return [line]
        return [Text.opaque(TextKind.ANY, "input field")] * count
    stripped = known.strip(" \t")
    if count == 1:
        return [Text.literal(stripped)]
    pieces = stripped.split(None, count - 1)
    pieces += [""] * (count - len(pieces))
    return [Text.literal(p) for p in pieces]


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
            return left, state
        right, state = _evaluate_expr(interp, expression.operands[1], state, io)
        if left is Status.UNKNOWN:
            return (Status.UNKNOWN if right is not short else short), state
        return right, state
    texts: list[Text] = []
    words = expression.words
    for index, word in enumerate(words):
        literal = word.literal
        is_operator = len(words) == 3 and index == 1 or len(words) == 2 and index == 0
        if is_operator and literal is not None:
            texts.append(Text.literal(literal))
            continue
        pattern = len(words) == 3 and index == 2 and words[1].literal in {"==", "=", "!="}
        values, state, _ = interp.expander.single(word, state, io, Mode.PATTERN if pattern else Mode.SINGLE)
        if len(values) != 1:
            return Status.UNKNOWN, state
        texts.append(values.options[0])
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
        return result if self.position == len(self.words) else Status.UNKNOWN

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
                a, b = int((left.known or "x").strip()), int((right.known or "x").strip())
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
