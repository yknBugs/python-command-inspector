"""``timeout`` and ``xargs``: programs that run another command. The
command is analyzed as if run directly (``CommandResult.then``):
``timeout 5 rm -rf /etc`` deletes /etc, and so does
``echo /etc | xargs rm -rf``.
"""
from __future__ import annotations

import shlex

from ..core.state import Status
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CodeRun, CommandResult, Invocation, argv_run, broken, information, unmodeled_options
from .cat import read_target
from .options import OptionSpec, parse

_TIMEOUT = OptionSpec.of("v", "sk", posix=True, long_flags=("--preserve-status", "--foreground", "--verbose"),
                         long_valued=("--signal", "--kill-after"))


class Timeout:
    """coreutils ``timeout [OPTIONS] DURATION COMMAND [ARGS]``: run COMMAND,
    and stop it after DURATION."""
    names = frozenset({"timeout"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _TIMEOUT)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version"):
            return information(call)
        if len(parsed.operands) < 2:
            return broken(call, "missing operand")
        return CommandResult(status=Status.UNKNOWN, then=argv_run(tuple(parsed.operands[1:])))


_XARGS = OptionSpec.of(
    "0prtxo", "adEILnPs", posix=True,
    long_flags=("--null", "--interactive", "--no-run-if-empty", "--verbose", "--exit", "--open-tty",
                "--show-limits"),
    long_valued=("--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars", "--process-slot-var"),
    long_optional=("--max-lines", "--replace", "--eof"), short_optional="eil")
_ESCAPES = {"\\n": "\n", "\\t": "\t", "\\0": "\0", "\\\\": "\\"}


def _items(text: Text, *, delimiter: str | None, lines: bool, eof: str | None) -> list[str] | None:
    """The input items xargs reads from known ``text``; None when the text
    or its quoting cannot be read."""
    known = text.known
    if known is None:
        return None
    if delimiter is not None:
        items = known.split(delimiter)
        if items and items[-1] in ("", "\n") and delimiter != "\n":
            items[-1] = items[-1].rstrip("\n")
        return [i for i in items if i] if delimiter == "\0" else [i for i in items if i != ""]
    if lines:
        items = [line.lstrip(" \t") for line in known.splitlines() if line.strip()]
    else:
        try:
            items = shlex.split(known, comments=False, posix=True)
        except ValueError:
            return None
    if eof is not None and eof in items:
        items = items[:items.index(eof)]
    return items


def _replaced(arg: Arg, replace: str, item: Text) -> Arg:
    """``-I {}``: every ``{}`` in a word becomes the item."""
    segments: list = []
    for segment in arg.text.segments:
        if isinstance(segment, str) and replace in segment:
            pieces = segment.split(replace)
            for index, piece in enumerate(pieces):
                if index:
                    segments.extend(item.segments)
                if piece:
                    segments.append(piece)
        else:
            segments.append(segment)
    return Arg(Text(tuple(segments)))


class Xargs:
    """GNU ``xargs [OPTIONS] [COMMAND [INITIAL-ARGS]]``: run COMMAND (``echo``
    by default) with the items read from the input (or ``-a FILE``) added
    to its arguments; with ``-I REPL``, once per input line, REPL replaced
    by it. Items are separated by blanks, with quotes and backslashes, or
    by ``-0``/``-d``. Without ``-r`` an empty input still runs COMMAND once."""
    names = frozenset({"xargs"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _XARGS)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version", "--show-limits"):
            return information(call)
        result = CommandResult(status=Status.UNKNOWN)
        source = parsed.value("-a", "--arg-file")
        content = read_target(call, source.text, result)[0] if source is not None else call.stdin
        replace = parsed.value("-I", "--replace")
        if replace is None and (parsed.has("-i") or parsed.has("--replace")):
            replace = Arg(Text.literal("{}"))
        delimiter_arg = parsed.value("-d", "--delimiter")
        delimiter = "\0" if parsed.has("-0", "--null") else None
        if delimiter_arg is not None:
            written = delimiter_arg.known
            delimiter = _ESCAPES.get(written, written) if written is not None else None
            if delimiter is None or len(delimiter) != 1:
                return unmodeled_options(call, [f"-d {delimiter_arg.describe()}"])
        if replace is not None and replace.known is None:
            return unmodeled_options(call, [f"-I {replace.describe()}"])
        eof = parsed.value("-E", "-e", "--eof")
        command = list(parsed.operands) or [Arg(Text.literal("echo"))]
        lines = replace is not None or parsed.has("-L", "-l", "--max-lines")
        texts = list(content)
        found = [_items(t, delimiter=delimiter, lines=lines, eof=eof.known if eof is not None else None)
                 for t in texts]
        if len(found) != 1 or found[0] is None:
            # Items not known: each run gets words nobody can predict.
            unknown = Text.opaque(TextKind.ANY, f"input items of {call.name}")
            if replace is not None:
                argv = [_replaced(a, replace.known or "", unknown) for a in command]
            else:
                argv = [*command, Arg(unknown, spread=True)]
            result.then = argv_run(tuple(argv), stdin=Value.literal(""))
            return result
        items = found[0]
        if not items and (parsed.has("-r", "--no-run-if-empty") or replace is not None):
            return CommandResult(status=Status.SUCCESS)
        if replace is not None:
            runs = [[_replaced(a, replace.known or "", Text.literal(item)) for a in command] for item in items]
        else:
            runs = [[*command, *(Arg(Text.literal(i)) for i in items)]]
        if len(runs) == 1:
            result.then = argv_run(tuple(runs[0]), stdin=Value.literal(""))
            return result
        words = [[a.known for a in run] for run in runs]
        if any(w is None for run in words for w in run):
            # Several runs with unknown words: analyze the first, the others alike.
            result.then = argv_run(tuple(runs[0]), stdin=Value.literal(""))
            return result
        code = "\n".join(shlex.join(run) for run in words)   # type: ignore[arg-type]
        result.then = CodeRun(code, Value.literal(""), language="bash")
        return result



_ENV = OptionSpec.of("i0v", "uCS", posix=True, long_flags=("--ignore-environment", "--null", "--debug"),
                     long_valued=("--unset", "--chdir", "--split-string", "--block-signal", "--default-signal",
                                  "--ignore-signal"), long_optional=("--list-signal-handling",))


class Env:
    """coreutils ``env [-i] [-u NAME] [-C DIR] [-S STRING] [NAME=VALUE]...
    [COMMAND [ARGS]]``: run COMMAND with those variables set (from DIR
    with ``-C``); without a command it prints the environment."""
    names = frozenset({"env"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _ENV)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version"):
            return information(call)
        operands = list(parsed.operands)
        split = parsed.value("-S", "--split-string")
        if split is not None:
            if split.known is None:
                return unmodeled_options(call, ["-S with an unknown string"])
            try:
                operands = [Arg(Text.literal(w)) for w in shlex.split(split.known)] + operands
            except ValueError:
                return broken(call, "invalid -S string")
        assignments: list[tuple[str, Value]] = []
        while operands and operands[0].known is not None and "=" in operands[0].known \
                and operands[0].known.split("=", 1)[0].replace("_", "a").isalnum() \
                and not operands[0].known[0].isdigit():
            name, value = operands.pop(0).known.split("=", 1)        # type: ignore[union-attr]
            assignments.append((name, Value.literal(value)))
        if not operands:
            return CommandResult(stdout=Value.opaque(TextKind.ANY, "the environment"))
        directory = parsed.value("-C", "--chdir")
        return CommandResult(status=Status.UNKNOWN, then=argv_run(tuple(operands), env=tuple(assignments),
                                                                  directory=directory.text if directory else None))
