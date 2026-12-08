"""``stat``, ``file`` and ``man``.

``stat`` reads a file's metadata (a LIST effect), ``file`` its first bytes
(a READ; a device only with ``-s``, otherwise only its metadata), ``man``
a manual page, which is no file the command names: no effect, unless it is
given a pager program (``-P``, ``$MANPAGER``), which runs, or local files
(``-l``), which are read.
"""
from __future__ import annotations

from ..core.effects import Action, Effect
from ..core.evidence import FileKind, Stat
from ..core.paths import FsPath
from ..core.state import Status
from ..core.targets import DeviceTarget, UnknownReason, UnknownTarget
from ..core.text import Text, TextKind
from ..core.values import Value
from .base import CodeRun, CommandResult, Invocation, broken, information, unmodeled_options
from .options import OptionSpec, parse

_STAT = OptionSpec.of("LftZ", "c", long_flags=("--dereference", "--file-system", "--terse"),
                      long_valued=("--format", "--printf", "--cached"))


def _exists(call: Invocation, target) -> Status:  # type: ignore[no-untyped-def]
    path = getattr(target, "path", None)
    info = call.fs.stat(path) if isinstance(path, FsPath) else None
    if isinstance(info, Stat):
        return Status.FAILURE if info.kind is FileKind.MISSING else Status.SUCCESS
    return Status.UNKNOWN


def _combined(statuses: list[Status]) -> Status:
    if all(s is Status.SUCCESS for s in statuses):
        return Status.SUCCESS
    return Status.FAILURE if all(s is Status.FAILURE for s in statuses) else Status.UNKNOWN


class StatCommand:
    """GNU ``stat [OPTIONS] FILE...``: the metadata of each FILE."""
    names = frozenset({"stat"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _STAT)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version"):
            return information(call)
        if not parsed.operands:
            return broken(call, "missing operand")
        result = CommandResult(stdout=Value.opaque(TextKind.ANY, "file status"))
        statuses = []
        for operand in parsed.operands:
            if operand.known == "-":
                statuses.append(Status.SUCCESS)
                continue
            target = call.paths.target(operand.text)
            result.effects.append(Effect(Action.LIST, target))
            statuses.append(_exists(call, target))
        result.status = _combined(statuses)
        return result


_FILE = OptionSpec.of("bcCdEhiklLnNprsSvzZ0", "eFfmP", long_flags=(
    "--brief", "--checking-printout", "--debug", "--no-dereference", "--mime", "--mime-type", "--mime-encoding",
    "--keep-going", "--list", "--dereference", "--no-buffer", "--no-pad", "--preserve-date", "--raw",
    "--special-files", "--no-sandbox", "--uncompress", "--uncompress-noreport", "--print0", "--apple",
    "--extension"), long_valued=("--exclude", "--exclude-quiet", "--separator", "--files-from", "--magic-file",
                                 "--parameter"))


class FileCommand:
    """``file [OPTIONS] FILE...``: what each FILE holds, from its first
    bytes. A device is only described, unless ``-s`` reads it."""
    names = frozenset({"file"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _FILE)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version", "-v"):
            return information(call)
        result = CommandResult(stdout=Value.opaque(TextKind.ANY, "file types"))
        for option in ("-f", "--files-from", "-m", "--magic-file"):
            for value in parsed.options.get(option, []):
                if value is not None and value.known != "-":
                    result.effects.append(Effect(Action.READ, call.paths.target(value.text)))
        if not parsed.operands and not parsed.has("-f", "--files-from", "-l", "--list"):
            return broken(call, "Usage: file [-bcdEhikLlNnprsSvzZ0] [file ...]")
        special = parsed.has("-s", "--special-files")
        statuses = []
        for operand in parsed.operands:
            if operand.known == "-":
                continue
            target = call.paths.target(operand.text)
            action = Action.LIST if isinstance(target, DeviceTarget) and not special else Action.READ
            result.effects.append(Effect(action, target))
            statuses.append(_exists(call, target))
        # file reports a missing file in its output and still succeeds.
        result.status = Status.SUCCESS
        return result


_MAN = OptionSpec.of(
    "akfwWlhVtZcdDu7iIKr", "PMSsLEmpRCe", short_optional="HTX",
    long_flags=("--apropos", "--whatis", "--all", "--where", "--path", "--location", "--where-cat",
                "--location-cat", "--local-file", "--usage", "--nh", "--nj", "--ditroff", "--troff", "--catman",
                "--debug", "--default", "--update", "--regex", "--wildcard", "--names-only", "--global-apropos",
                "--ignore-case", "--match-case", "--no-subpages", "--no-hyphenation", "--no-justification"),
    long_valued=("--pager", "--manpath", "--sections", "--locale", "--encoding", "--systems", "--extension",
                 "--prompt", "--recode", "--config-file", "--preprocessor"),
    long_optional=("--warnings", "--html", "--gxditview", "--troff-device"))


class Man:
    """``man [OPTIONS] [SECTION] PAGE...``: show manual pages."""
    names = frozenset({"man"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _MAN)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "-V", "--help", "--version", "--usage"):
            return information(call)
        result = CommandResult(stdout=Value.opaque(TextKind.ANY, "manual page"), status=Status.UNKNOWN)
        if not parsed.operands and not parsed.has("-k", "-f", "--apropos", "--whatis", "-K", "--global-apropos"):
            return broken(call, "What manual page do you want?")
        for option in ("-C", "--config-file"):
            for value in parsed.options.get(option, []):
                if value is not None:
                    result.effects.append(Effect(Action.READ, call.paths.target(value.text)))
        if parsed.has("-l", "--local-file"):
            for operand in parsed.operands:
                if operand.known != "-":
                    result.effects.append(Effect(Action.READ, call.paths.target(operand.text)))
        pager = parsed.value("-P", "--pager")
        given = pager.text if pager is not None else None
        for name in ("MANPAGER", "PAGER"):
            value = call.env.get(name)
            if given is None and value is not None:
                given = value.single if value.single is not None else Text.opaque(TextKind.ANY, f"${name}")
        if given is not None and given.known is not None:
            # The pager is shell code that reads the page.
            result.runs.append(CodeRun(given.known, Value.opaque(TextKind.ANY, "manual page")))
        elif given is not None:
            result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE,
                                                                       f"man pager {given.describe()}")))
        return result
