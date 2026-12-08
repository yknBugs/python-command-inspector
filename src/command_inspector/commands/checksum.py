"""``sha256sum`` and friends: read files, print a safe digest per file."""
from __future__ import annotations

import re

from ..core.effects import Action, Effect

from ..core.state import Status
from ..core.text import Text, TextKind
from ..core.values import EMPTY_VALUE, Value
from .base import CommandResult, Invocation, unmodeled_options, information
from .cat import read_target
from .options import OptionSpec, parse, informational

_ALGORITHMS = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "b2")
SPEC = OptionSpec.of("btzc", long_flags=("--binary", "--text", "--zero", "--tag", "--check", "--quiet", "--status",
                                         "--strict", "--warn", "--ignore-missing"))


_LINE = re.compile(r"^\\?[0-9A-Fa-f]+ [ *](.+)$|^[A-Z0-9-]+ \((.+)\) = [0-9A-Fa-f]+$")


def _check(call: Invocation, parsed) -> CommandResult:  # type: ignore[no-untyped-def]
    """``-c [MANIFEST...]``: read each manifest (or the input), then every
    file it lists, by the names written in it."""
    result = CommandResult(stdout=Value.opaque(TextKind.ANY, "check results"), status=Status.UNKNOWN)
    manifests = []
    for operand in parsed.operands or []:
        if operand.known == "-":
            manifests.append(call.stdin)
            continue
        content, _ = read_target(call, operand.text, result)
        manifests.append(content)
    if not parsed.operands:
        manifests.append(call.stdin)
    for content in manifests:
        known = content.single.known if content.single is not None else None
        if known is None:
            result.effects.append(Effect(Action.READ, call.paths.target(
                Text.opaque(TextKind.NONEMPTY, "files a checksum list names"))))
            continue
        for line in known.splitlines():
            match = _LINE.match(line.strip("\r"))
            if match:
                result.effects.append(Effect(Action.READ, call.paths.target(Text.literal(match.group(1) or
                                                                                         match.group(2)))))
    return result


class Checksum:
    names = frozenset({f"{name}sum" for name in _ALGORITHMS})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if parsed.has("-c", "--check"):
            return _check(call, parsed)
        result = CommandResult()
        output = EMPTY_VALUE
        statuses: set[Status] = set()
        operands = parsed.operands or []
        for operand in operands:
            if operand.known == "-":
                line = Text.opaque(TextKind.SAFE, f"{call.name} digest") + Text.literal("  -\n")
                output = output.concat(Value.of(line), call.limits)
                statuses.add(Status.SUCCESS)
                continue
            _, status = read_target(call, operand.text, result)
            statuses.add(status)
            if status is not Status.FAILURE:
                digest = Text.opaque(TextKind.SAFE, f"{call.name} of {operand.text.describe()}")
                output = output.concat(Value.of(digest + Text.literal("  ") + operand.text + Text.literal("\n")),
                                       call.limits)
        if not operands:
            output = Value.of(Text.opaque(TextKind.SAFE, f"{call.name} digest") + Text.literal("  -\n"))
            statuses.add(Status.SUCCESS)
        if parsed.has("--tag", "-z", "--zero"):
            output = Value.opaque(TextKind.SAFE, f"{call.name} digests")
        result.stdout = output
        result.status = Status.SUCCESS if statuses == {Status.SUCCESS} else (
            Status.FAILURE if Status.FAILURE in statuses and len(statuses) == 1 else
            Status.FAILURE if Status.FAILURE in statuses and Status.UNKNOWN not in statuses else Status.UNKNOWN)
        return result
