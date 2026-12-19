"""``cat``: read files (or standard input) and write them to standard output."""
from __future__ import annotations

from ..core.effects import Action, Effect
from ..core.evidence import FileKind, Stat
from ..core.paths import FsPath
from ..core.state import Status
from ..core.targets import DeviceKind, DeviceTarget
from ..core.text import EMPTY, Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, unmodeled_options, unsupported, information
from .options import OptionSpec, parse, informational

SPEC = OptionSpec.of("AbeEnstTuv", long_flags=("--show-all", "--number-nonblank", "--show-ends", "--number",
                                               "--squeeze-blank", "--show-tabs", "--show-nonprinting"))
# Options that change the bytes written; plain content is then no longer known.
_TRANSFORMING = {"-A", "-b", "-e", "-E", "-n", "-s", "-t", "-T", "-v", "--show-all", "--number-nonblank",
                 "--show-ends", "--number", "--squeeze-blank", "--show-tabs", "--show-nonprinting"}


class Cat:
    names = frozenset({"cat"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        result = CommandResult()
        pieces: list[Value] = []
        statuses: set[Status] = set()
        for operand in parsed.operands or []:
            if operand.spread:
                result.effects.append(Effect(Action.READ, call.paths.target(operand.text)))
                pieces.append(Value.opaque(TextKind.ANY, "content of " + operand.text.describe()))
                statuses.add(Status.UNKNOWN)
                continue
            if operand.known == "-":
                pieces.append(call.stdin)
                continue
            content, status = read_target(call, operand.text, result)
            pieces.append(content)
            statuses.add(status)
        if not parsed.operands:
            pieces.append(call.stdin)
        output = Value.of(EMPTY)
        for piece in pieces:
            output = output.concat(piece, call.limits)
        if parsed.has(*_TRANSFORMING):
            output = Value.opaque(TextKind.ANY, "formatted content")
        result.stdout = output
        result.status = Status.SUCCESS if statuses <= {Status.SUCCESS} else (
            Status.FAILURE if statuses == {Status.FAILURE} else Status.UNKNOWN)
        if Status.SUCCESS not in statuses and statuses:
            result.stderr = Value.opaque(TextKind.ANY, "cat error")
        return result


def read_target(call: Invocation, text: Text, result: CommandResult) -> tuple[Value, Status]:
    """Read one file operand: record the READ effect and return its content."""
    target = call.paths.target(text)
    result.effects.append(Effect(Action.READ, target))
    if isinstance(target, DeviceTarget) and target.kind is DeviceKind.NULL:
        return Value.literal(""), Status.SUCCESS
    path = getattr(target, "path", None)
    if not isinstance(path, FsPath):
        return Value.opaque(TextKind.ANY, "content of " + text.describe()), Status.UNKNOWN
    info = call.fs.stat(path)
    if isinstance(info, Stat):
        if info.kind is FileKind.MISSING:
            return Value.literal(""), Status.FAILURE
        if info.kind is FileKind.DIRECTORY:
            return Value.literal(""), Status.FAILURE
    content = call.fs.read(path)
    if isinstance(content, Value):
        return content, Status.SUCCESS
    status = Status.SUCCESS if isinstance(info, Stat) and info.kind is FileKind.FILE else Status.UNKNOWN
    return Value.opaque(TextKind.ANY, "content of " + path.describe(), path.known), status


def listed_names(call: Invocation, source: Arg, result: CommandResult, limit: int) -> list[Text]:
    """``--files0-from FILE`` (``-``: standard input): the NUL-separated file
    names it lists. The list is read; when its content is not known, one
    name stands for every name in it (a path that is not resolved)."""
    content = call.stdin if source.known == "-" else read_target(call, source.text, result)[0]
    texts = content.known
    if texts is None or len(texts) != 1:
        return [Text.opaque(TextKind.ANY, f"the files named in {source.describe()}")]
    names = [name for name in texts[0].split("\0") if name]
    if len(names) > limit:
        return [Text.opaque(TextKind.ANY, f"the files named in {source.describe()}")]
    return [Text.literal(name) for name in names]
