"""Pure text programs: ``cut``, ``basename``, ``dirname``. No filesystem effects
beyond reading named input files."""
from __future__ import annotations

import posixpath
from collections.abc import Callable
from dataclasses import dataclass

from ..core.numbers import parse_int
from ..core.state import Status
from ..core.text import EMPTY, Text, TextKind
from ..core.values import EMPTY_VALUE, Value
from .base import Arg, CommandResult, Invocation, broken, unmodeled_options, unsupported, information
from .cat import read_target
from .options import OptionSpec, parse, informational

CUT = OptionSpec.of("sz", "bcdf", long_flags=("--only-delimited", "--zero-terminated", "--complement"),
                    long_valued=("--bytes", "--characters", "--delimiter", "--fields", "--output-delimiter"))


def _ranges(spec: str) -> list[tuple[int, int | None]] | None:
    ranges = []
    for piece in spec.split(","):
        start, dash, end = piece.partition("-")
        try:
            low = parse_int(start) if start else 1
            high = (parse_int(end) if end else None) if dash else low
        except ValueError:
            return None
        if low < 1:
            return None
        ranges.append((low, high))
    return ranges


def _selected(index: int, ranges: list[tuple[int, int | None]]) -> bool:
    return any(low <= index and (high is None or index <= high) for low, high in ranges)


class Cut:
    """``cut -f LIST [-d D] [-s]``, ``-c LIST``, ``-b LIST``; ``--complement``
    keeps what LIST does not select, ``-z`` splits records at NUL. -b counts
    UTF-8 bytes, -c characters."""
    names = frozenset({"cut"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, CUT)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        lists = [(mode, parsed.value(*names)) for mode, names in
                 (("fields", ("-f", "--fields")), ("characters", ("-c", "--characters")), ("bytes", ("-b", "--bytes")))]
        given = [(mode, value) for mode, value in lists if value is not None]
        if not given:
            return broken(call, "you must specify a list of bytes, characters, or fields")
        if len(given) > 1:
            return broken(call, "only one type of list may be specified")
        mode, selection = given[0]
        if selection.known is None:
            return unsupported(call, "unresolved cut list")
        ranges = _ranges(selection.known)
        delimiter_arg = parsed.value("-d", "--delimiter")
        delimiter = "\t" if delimiter_arg is None else delimiter_arg.known
        output_delimiter = parsed.value("--output-delimiter")
        joiner = (delimiter if mode == "fields" else "") if output_delimiter is None else output_delimiter.known
        if delimiter is None or len(delimiter) != 1 or ranges is None or joiner is None:
            return unsupported(call, "unresolved cut list")
        result = CommandResult()
        if parsed.operands:
            inputs = []
            for operand in parsed.operands:
                content, _ = read_target(call, operand.text, result) if operand.known != "-" else (call.stdin, Status.SUCCESS)
                inputs.append(content)
            data = Value.of(EMPTY)
            for value in inputs:
                data = data.concat(value, call.limits)
        else:
            data = call.stdin
        complement = parsed.has("--complement")

        def keep(index: int) -> bool:
            return _selected(index, ranges) != complement

        options = _CutOptions(mode, delimiter, keep, joiner, parsed.has("-s", "--only-delimited"),
                              "\0" if parsed.has("-z", "--zero-terminated") else "\n")
        result.stdout = Value([_cut(text, options) for text in data], call.limits)
        return result


@dataclass(frozen=True)
class _CutOptions:
    mode: str                       # fields, characters or bytes
    delimiter: str
    keep: Callable[[int], bool]     # whether the 1-based position is output
    joiner: str
    only_delimited: bool
    terminator: str


def _cut(text: Text, options: _CutOptions) -> Text:
    unknown = Text.opaque(TextKind.ANY, f"{options.mode} of " + text.describe())
    lines = text.split(options.terminator)
    if lines is None:
        return unknown
    terminated = bool(lines) and lines[-1].segments == ()
    if terminated:
        lines = lines[:-1]
    end = Text.literal(options.terminator)
    out = EMPTY
    for line in lines:
        if options.mode != "fields":
            known = line.known
            if known is None:
                return unknown
            if options.mode == "characters":
                kept = options.joiner.join(c for i, c in enumerate(known, 1) if options.keep(i))
            else:
                data = known.encode("utf-8", errors="surrogatepass")
                kept = bytes(b for i, b in enumerate(data, 1) if options.keep(i)).decode("utf-8", errors="replace")
            out = out + Text.literal(kept) + end
            continue
        pieces = line.split(options.delimiter)
        if pieces is None:
            return unknown
        if len(pieces) == 1:
            if not options.only_delimited:
                out = out + line + end
            continue
        chosen = [piece for index, piece in enumerate(pieces, 1) if options.keep(index)]
        row = EMPTY
        for index, piece in enumerate(chosen):
            row = row + (Text.literal(options.joiner) if index else EMPTY) + piece
        out = out + row + end
    return out


class Basename:
    names = frozenset({"basename"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, OptionSpec.of("az", "s", long_flags=("--multiple", "--zero"), long_valued=("--suffix",)))
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if parsed.has("-z", "--zero"):
            return unmodeled_options(call, ["-z"])
        if not parsed.operands:
            return broken(call, "missing operand")
        suffix = parsed.value("-s", "--suffix")
        operands = parsed.operands
        if not parsed.has("-a", "--multiple") and suffix is None and len(operands) == 2:
            suffix, operands = operands[1], operands[:1]
        lines = [self._one(arg, suffix) for arg in operands]
        if not lines or any(line is None for line in lines):
            return unsupported(call, "unknown operand")
        out = EMPTY
        for line in lines:
            out = out + line + Text.literal("\n")  # type: ignore[operator]
        return CommandResult(stdout=Value.of(out))

    @staticmethod
    def _one(arg: Arg, suffix: Arg | None) -> Text | None:
        parts = arg.text.split("/") if not arg.spread else None
        if parts is None:
            return Text.opaque(TextKind.ANY, "basename of " + arg.text.describe())
        while len(parts) > 1 and parts[-1].segments == ():
            parts.pop()
        name = parts[-1] if parts else EMPTY
        if name.segments == () and arg.text.known is not None and arg.text.known.startswith("/"):
            return Text.literal("/")
        known, suffix_text = name.known, suffix.known if suffix is not None else None
        if known is not None and suffix_text and known.endswith(suffix_text) and known != suffix_text:
            return Text.literal(known[: -len(suffix_text)])
        if known is None and suffix is not None:
            return Text.opaque(TextKind.ANY, "basename of " + arg.text.describe())
        return name


class Dirname:
    names = frozenset({"dirname"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, OptionSpec.of("z", long_flags=("--zero",)))
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if parsed.has("-z", "--zero"):
            return unmodeled_options(call, ["-z"])
        if not parsed.operands:
            return broken(call, "missing operand")
        out = EMPTY
        for arg in parsed.operands:
            known = arg.known
            if known is not None:
                # dirname "" is ".", as dirname "a": both name the current folder.
                folder = posixpath.dirname(known.rstrip("/") or "/") or "." if known else "."
                out = out + Text.literal(folder) + Text.literal("\n")
                continue
            parts = arg.text.split("/") if not arg.spread else None
            if parts is None or len(parts) < 2 or parts[-1].segments == ():
                out = out + Text.opaque(TextKind.ANY, "dirname of " + arg.text.describe()) + Text.literal("\n")
                continue
            head = EMPTY
            for index, part in enumerate(parts[:-1]):
                head = head + (Text.literal("/") if index else EMPTY) + part
            out = out + (head if head.segments else Text.literal("/")) + Text.literal("\n")
        return CommandResult(stdout=Value.of(out))


__all__ = ["Cut", "Basename", "Dirname", "EMPTY_VALUE"]
