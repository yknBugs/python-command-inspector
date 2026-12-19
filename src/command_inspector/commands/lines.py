"""``head``, ``tail`` and ``nl``: read files (or the input) and write part
of them, or all of them numbered.

The output is known when the input is and the selection is in whole lines
or bytes of known text (``head -n 1 script | sh`` runs the script's first
line); otherwise it is unresolved. Only the files named are read.
"""
from __future__ import annotations

from ..core.numbers import parse_int
from ..core.state import Status
from ..core.text import Arg, Text, TextKind
from ..core.values import EMPTY_VALUE, Value
from .base import CommandResult, Invocation, information, unmodeled_options
from .cat import read_target
from .options import OptionSpec, parse

_HEAD = OptionSpec.of("qvz", "nc", long_flags=("--quiet", "--silent", "--verbose", "--zero-terminated"),
                      long_valued=("--lines", "--bytes"))
_TAIL = OptionSpec.of("fFqvzr", "ncs", long_flags=("--quiet", "--silent", "--verbose", "--zero-terminated", "--retry",
                                                   "--follow"),
                      long_valued=("--lines", "--bytes", "--sleep-interval", "--pid", "--max-unchanged-stats"),
                      long_optional=("--follow",))
_NL = OptionSpec.of("p", "bdfhilnsvw", long_flags=("--no-renumber",), long_valued=(
    "--body-numbering", "--section-delimiter", "--footer-numbering", "--header-numbering", "--line-increment",
    "--join-blank-lines", "--number-format", "--number-separator", "--starting-line-number", "--number-width"))


def _obsolete(args: tuple[Arg, ...], name: str) -> tuple[Arg, ...]:
    """``head -5``, ``tail -5``, ``tail +5``: the old count forms."""
    if not args or args[0].known is None:
        return args
    first = args[0].known
    if first[:1] == "-" and first[1:].isdigit():
        return (Arg(Text.literal("-n")), Arg(Text.literal(first[1:])), *args[1:])
    if name == "tail" and first[:1] == "+" and first[1:].isdigit():
        return (Arg(Text.literal("-n")), Arg(Text.literal(first)), *args[1:])
    return args


def _select(text: Text, name: str, count: str, by_bytes: bool) -> Text | None:
    """The part of known ``text`` that ``head``/``tail`` writes; None when
    it cannot be known."""
    known = text.known
    if known is None or not count:
        return None
    from_start = count.startswith("+")
    negative = count.startswith("-")
    digits = count.lstrip("+-")
    if not digits.isdigit():
        return None
    n = parse_int(digits)
    if by_bytes:
        data = known.encode()
        if name == "head":
            part = data[:len(data) - n] if negative else data[:n]
        else:
            part = data[max(n - 1, 0):] if from_start else data[len(data) - n:] if n else b""
        try:
            return Text.literal(part.decode())
        except UnicodeDecodeError:
            return None
    lines = known.splitlines(keepends=True)
    if name == "head":
        chosen = lines[:len(lines) - n] if negative else lines[:n]
    else:
        chosen = lines[max(n - 1, 0):] if from_start else lines[len(lines) - n:] if n else []
    return Text.literal("".join(chosen))


class HeadTail:
    """``head``/``tail [-n N | -c N] [FILE...]``: the first (last) N lines
    or bytes of each FILE, or of the input. ``tail -f`` keeps reading."""
    names = frozenset({"head", "tail"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(_obsolete(call.args, call.name), _HEAD if call.name == "head" else _TAIL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version"):
            return information(call)
        result = CommandResult()
        by_bytes = parsed.has("-c", "--bytes")
        count_arg = parsed.value("-c", "--bytes") if by_bytes else parsed.value("-n", "--lines")
        count = "10" if count_arg is None else count_arg.known or ""
        inputs: list[Value] = []
        statuses = set()
        for operand in parsed.operands or [Arg(Text.literal("-"))]:
            if operand.known == "-":
                inputs.append(call.stdin)
                statuses.add(Status.SUCCESS)
                continue
            content, status = read_target(call, operand.text, result)
            inputs.append(content)
            statuses.add(status)
        headers = len(inputs) > 1 and not parsed.has("-q", "--quiet", "--silent") or parsed.has("-v", "--verbose")
        output = EMPTY_VALUE
        for content in inputs:
            parts = [_select(text, call.name, count, by_bytes) for text in content]
            if headers or parsed.has("-z", "--zero-terminated") or any(p is None for p in parts):
                piece = Value.opaque(TextKind.ANY, f"part of the input of {call.name}")
            else:
                piece = Value([p for p in parts if p is not None], call.limits)
            output = output.concat(piece, call.limits)
        result.stdout = output
        result.status = Status.SUCCESS if statuses <= {Status.SUCCESS} else Status.UNKNOWN
        if parsed.has("-f", "-F", "--follow") and call.name == "tail":
            result.status = Status.UNKNOWN          # it runs until stopped
        return result


class Nl:
    """``nl [OPTIONS] [FILE...]``: the files with numbered lines."""
    names = frozenset({"nl"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _NL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version"):
            return information(call)
        result = CommandResult(stdout=Value.opaque(TextKind.ANY, "numbered lines"))
        statuses = set()
        for operand in parsed.operands:
            if operand.known == "-":
                continue
            _, status = read_target(call, operand.text, result)
            statuses.add(status)
        result.status = Status.SUCCESS if statuses <= {Status.SUCCESS} else Status.UNKNOWN
        return result
