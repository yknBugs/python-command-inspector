"""``mktemp``: create a uniquely named file or directory and print its path.

The generated name is unknown but *safe*, so the printed path stays inside the
temporary directory: ``rm -rf "$(mktemp -d)"`` deletes under ``/tmp``, not
somewhere unknown.
"""
from __future__ import annotations

from ..core.effects import Action, Effect
from ..core.evidence import FileKind
from ..core.text import Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, broken, unmodeled_options, unsupported, information
from .options import OptionSpec, parse, informational

SPEC = OptionSpec.of("dqtu", "p", long_flags=("--directory", "--quiet", "--dry-run"),
                     long_valued=("--tmpdir", "--suffix"))


class Mktemp:
    names = frozenset({"mktemp"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if len(parsed.operands) > 1:
            return broken(call, "too many templates")
        directory = parsed.has("-d", "--directory")
        tmpdir_arg = parsed.value("-p", "--tmpdir")
        if tmpdir_arg is None and "TMPDIR" in call.env:
            tmpdir = call.env["TMPDIR"].single or Text.opaque(TextKind.ANY, "$TMPDIR")
        elif tmpdir_arg is not None:
            tmpdir = tmpdir_arg.text
        else:
            tmpdir = Text.literal("/tmp")
        suffix = parsed.value("--suffix")
        name = Text.literal("tmp.") + Text.opaque(TextKind.SAFE, "generated name")
        if parsed.operands:
            template = parsed.operands[0].text.known
            if template is None or "XXX" not in template:
                return unsupported(call, "unknown template")
            stem = template.rstrip("X")
            name = Text.literal(stem) + Text.opaque(TextKind.SAFE, "generated name")
            # GNU mktemp: an explicit template is relative to the working
            # directory unless -t, -p or --tmpdir is given.
            if tmpdir_arg is None and not parsed.has("-t"):
                tmpdir = None  # type: ignore[assignment]
        if suffix is not None:
            name = name + suffix.text
        path = name if tmpdir is None else tmpdir + Text.literal("/") + name
        result = CommandResult(stdout=Value.of(path + Text.literal("\n")))
        if not parsed.has("-u", "--dry-run"):
            result.effects.append(Effect(Action.CREATE, call.paths.target(path),
                                         created=FileKind.DIRECTORY if directory else FileKind.FILE))
        return result
