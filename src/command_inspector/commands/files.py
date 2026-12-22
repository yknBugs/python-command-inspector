"""Basic file programs: ``rm``, ``mkdir``, ``touch``.

Each reports the effect it requests on every operand, even when evidence
shows it will fail; the status tells whether it succeeds.
"""
from __future__ import annotations

import re

from ..core.effects import Action, Effect
from ..core.evidence import FileKind, Stat
from ..core.paths import FsPath
from ..core.state import Status
from ..core.targets import FileTarget, UsageTarget
from ..core.text import Text, TextKind
from ..core.values import Value
from .base import Arg, CommandResult, Invocation, broken, decide, information, unresolved_options, unmodeled_options
from .options import OptionSpec, informational, parse

RM = OptionSpec.of("fiIrRdv", long_flags=("--force", "--recursive", "--dir", "--verbose", "--one-file-system",
                                          "--no-preserve-root"),
                   long_optional=("--interactive", "--preserve-root"))
MKDIR = OptionSpec.of("pvZ", "m", long_flags=("--parents", "--verbose"), long_valued=("--mode",),
                      long_optional=("--context",))
TEE = OptionSpec.of("aip", long_flags=("--append", "--ignore-interrupts"), long_optional=("--output-error",))
CHMOD = OptionSpec.of("cfvR", long_flags=("--changes", "--silent", "--quiet", "--verbose", "--no-preserve-root",
                                          "--preserve-root", "--recursive"),
                      long_valued=("--reference",))
# chmod takes "-w", "-x", "-rwx" as modes, not options (GNU getopt string "r::w::x::X::s::t::u::g::o::a::,::+::=::0::1::...").
_MODE_OPTION = re.compile(r"^-[rwxXstugoa,+=0-7][rwxXstugoa,+=0-7-]*$")
_OWNERSHIP_FLAGS = ("--changes", "--silent", "--quiet", "--verbose", "--dereference", "--no-dereference",
                    "--no-preserve-root", "--preserve-root", "--recursive")
CHOWN = OptionSpec.of("cfvRhHLP", long_flags=_OWNERSHIP_FLAGS, long_valued=("--reference", "--from"))
CHCON = OptionSpec.of("vRhHLP", "urtl", long_flags=_OWNERSHIP_FLAGS[3:],
                      long_valued=("--reference", "--user", "--role", "--type", "--range"))
TOUCH = OptionSpec.of("acmfh", "drt", long_flags=("--no-create", "--no-dereference"),
                      long_valued=("--date", "--reference", "--time"))


def _combine(statuses: list[Status]) -> Status:
    if not statuses or all(s is Status.SUCCESS for s in statuses):
        return Status.SUCCESS
    if Status.FAILURE in statuses:
        return Status.FAILURE    # any failed operand makes the program exit non-zero
    return Status.UNKNOWN


def _stat(call: Invocation, target: object) -> Stat | None:
    path = getattr(target, "path", None)
    if not isinstance(path, FsPath) or path.has_glob:
        return None
    info = call.fs.stat(path)
    return info if isinstance(info, Stat) else None


def _error_output(statuses: list[Status], name: str) -> Value:
    return Value.literal("") if all(s is Status.SUCCESS for s in statuses) else Value.opaque(TextKind.ANY, f"{name} error")


def _flag_status(flag: bool | None) -> Status:
    return Status.SUCCESS if flag else Status.UNKNOWN if flag is None else Status.FAILURE


def _dot_operand(text: Text) -> bool:
    """Whether an rm operand's last component is ``.`` or ``..``: ``.``,
    ``./``, ``a/..``, ``"$X"/.`` (with X empty too: ``/.``)."""
    segments = text.segments
    if not segments or not isinstance(segments[-1], str):
        return False
    tail = segments[-1].rstrip("/")
    if not tail:
        return False                   # "$X/" or "/": the last component is before it
    last = tail.rsplit("/", 1)[-1]
    return last in (".", "..") and ("/" in tail or len(segments) == 1)


class Rm:
    names = frozenset({"rm"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, RM)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        force = parsed.flag("-f", "--force")
        if not parsed.operands:
            # rm -f without operands exits 0; plain rm reports a missing operand. Either way it does nothing.
            return broken(call, "missing operand", Status.SUCCESS if force else
                          Status.UNKNOWN if force is None else Status.FAILURE)
        recursive = parsed.flag("-r", "-R", "--recursive")
        empty_dirs = parsed.has("-d", "--dir")
        result = CommandResult()
        undecided = [name for name, flag in (("-r", recursive), ("-f", force)) if flag is None]
        if undecided:
            result.effects.append(unresolved_options(call, parsed.ambiguous, *undecided))
        statuses: list[Status] = []
        for operand in parsed.operands:
            if not operand.spread and _dot_operand(operand.text):
                # Every rm refuses . and .. (POSIX), GNU rm on Windows (Git Bash) too: nothing is removed.
                result.effects.append(Effect(Action.REJECT, UsageTarget(
                    "rm", f"refusing to remove '.' or '..' directory: skipping {operand.describe()}")))
                statuses.append(Status.FAILURE)
                continue
            target = call.paths.target(operand.text)
            result.effects.append(Effect(Action.DELETE, target, recursive=recursive, force=force))
            info = _stat(call, target)
            if operand.spread or info is None:
                statuses.append(Status.UNKNOWN)
            elif info.kind is FileKind.MISSING:
                statuses.append(_flag_status(force))
            elif info.kind is FileKind.DIRECTORY:
                root = isinstance(target, FileTarget) and isinstance(target.path, FsPath) and target.path.is_root
                if root and not parsed.has("--no-preserve-root"):
                    statuses.append(Status.FAILURE)     # GNU rm refuses "/" by default
                else:
                    statuses.append(Status.SUCCESS if recursive else
                                    Status.UNKNOWN if empty_dirs or recursive is None else Status.FAILURE)
            else:
                statuses.append(Status.SUCCESS)
        result.status = _combine(statuses)
        result.stderr = _error_output(statuses, "rm")
        if parsed.has("-v", "--verbose"):
            result.stdout = Value.opaque(TextKind.ANY, "removed paths")
        return result


class Mkdir:
    names = frozenset({"mkdir"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, MKDIR)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if not parsed.operands:
            return broken(call, "missing operand")
        parents = parsed.has("-p", "--parents")
        result = CommandResult()
        statuses: list[Status] = []
        for operand in parsed.operands:
            target = call.paths.target(operand.text)
            info = _stat(call, target)
            if info is not None and info.kind is not FileKind.MISSING:
                statuses.append(Status.SUCCESS if parents and info.kind is FileKind.DIRECTORY else Status.FAILURE)
                continue
            result.effects.append(Effect(Action.CREATE, target, created=FileKind.DIRECTORY))
            if info is None or parents:
                statuses.append(Status.UNKNOWN if info is None else Status.SUCCESS)
                continue
            parent = call.fs.stat(target.path.parent) if isinstance(target, FileTarget) and isinstance(target.path, FsPath) else None
            statuses.append(Status.UNKNOWN if not isinstance(parent, Stat) else
                            Status.SUCCESS if parent.kind is FileKind.DIRECTORY else Status.FAILURE)
        result.status = _combine(statuses)
        result.stderr = _error_output(statuses, "mkdir")
        if parsed.has("-v", "--verbose"):
            result.stdout = Value.opaque(TextKind.ANY, "created directories")
        return result


class Touch:
    names = frozenset({"touch"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, TOUCH)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if not parsed.operands:
            return broken(call, "missing operand")
        no_create = parsed.has("-c", "--no-create")
        reference = parsed.value("-r", "--reference")
        result = CommandResult()
        if reference is not None:
            result.effects.append(Effect(Action.LIST, call.paths.target(reference.text)))
        statuses: list[Status] = []
        for operand in parsed.operands:
            if operand.known == "-":
                continue
            target = call.paths.target(operand.text)
            info = _stat(call, target)
            if info is not None and info.kind is not FileKind.MISSING:
                result.effects.append(Effect(Action.CHANGE_METADATA, target))
                statuses.append(Status.SUCCESS)
            elif no_create:
                statuses.append(Status.SUCCESS)
            else:
                result.effects.append(Effect(Action.CREATE, target, created=FileKind.FILE))
                statuses.append(Status.UNKNOWN if info is None else Status.SUCCESS)
        result.status = _combine(statuses)
        result.stderr = _error_output(statuses, "touch")
        return result


class Tee:
    """Copy standard input to standard output and to every file."""
    names = frozenset({"tee"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, TEE)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        result = CommandResult(stdout=call.stdin)
        append = decide(call, parsed, result, append=("-a", "--append"))["append"]
        statuses: list[Status] = []
        for operand in parsed.operands:
            target = call.paths.target(operand.text)
            if append is None:
                # Appended or replaced: either may be what happens.
                result.effects.append(Effect(Action.APPEND, target, call.stdin))
                result.effects.append(Effect(Action.WRITE, target, call.stdin))
            else:
                result.effects.append(Effect(Action.APPEND if append else Action.WRITE, target, call.stdin))
            info = _stat(call, target)
            statuses.append(Status.UNKNOWN if info is None else
                            Status.FAILURE if info.kind is FileKind.DIRECTORY else Status.SUCCESS)
        result.status = _combine(statuses)
        result.stderr = _error_output(statuses, "tee")
        return result


class Ownership:
    """``chown OWNER[:GROUP] FILE...``, ``chgrp GROUP FILE...``, ``chcon
    CONTEXT FILE...`` (or ``chcon -u/-r/-t/-l ... FILE...``): change who owns
    a file or its SELinux security context. CHANGE_METADATA on every file
    (the tree with -R), judged by the file.write rules; ``--reference``
    reads the file it copies from."""
    names = frozenset({"chown", "chgrp", "chcon"})

    def run(self, call: Invocation) -> CommandResult:
        chcon = call.name == "chcon"
        parsed = parse(call.args, CHCON if chcon else CHOWN)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        result = CommandResult()
        recursive = decide(call, parsed, result, recursive=("-R", "--recursive"))["recursive"]
        reference = parsed.value("--reference")
        operands: list[Arg] = list(parsed.operands)
        parts = chcon and any(parsed.value(*names) is not None for names in
                              (("-u", "--user"), ("-r", "--role"), ("-t", "--type"), ("-l", "--range")))
        if reference is not None:
            result.effects.append(Effect(Action.LIST, call.paths.target(reference.text)))
        elif not parts:
            if not operands:
                return broken(call, "missing operand")
            operands = operands[1:]              # the owner, group or context
        if not operands:
            return broken(call, "missing operand after " + ("context" if chcon else "owner"))
        statuses: list[Status] = []
        for operand in operands:
            target = call.paths.target(operand.text)
            result.effects.append(Effect(Action.CHANGE_METADATA, target, recursive=recursive))
            info = _stat(call, target)
            statuses.append(Status.UNKNOWN if info is None else
                            Status.FAILURE if info.kind is FileKind.MISSING else Status.SUCCESS)
        result.status = _combine(statuses)
        result.stderr = _error_output(statuses, call.name)
        if parsed.has("-v", "--verbose", "-c", "--changes"):
            result.stdout = Value.opaque(TextKind.ANY, "changed files")
        return result


class Chmod:
    """Change permissions: CHANGE_METADATA on every file (the tree with -R)."""
    names = frozenset({"chmod"})

    def run(self, call: Invocation) -> CommandResult:
        modes = [a for a in call.args if a.known is not None and _MODE_OPTION.match(a.known)
                 and not set(a.known[1:]) <= set("cfvR")]
        words = tuple(a for a in call.args if not any(a is m for m in modes))
        parsed = parse(words, CHMOD)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        result = CommandResult()
        recursive = decide(call, parsed, result, recursive=("-R", "--recursive"))["recursive"]
        reference = parsed.value("--reference")
        operands: list[Arg] = list(parsed.operands)
        if reference is not None:
            result.effects.append(Effect(Action.LIST, call.paths.target(reference.text)))
        elif not modes:
            if not operands:
                return broken(call, "missing operand")
            operands = operands[1:]              # the first operand is the mode
        if not operands:
            return broken(call, "missing operand after mode")
        statuses: list[Status] = []
        mode = None
        if reference is None:
            mode = Value.of(modes[0].text) if modes else Value.of(parsed.operands[0].text)
        for operand in operands:
            target = call.paths.target(operand.text)
            result.effects.append(Effect(Action.CHANGE_METADATA, target, mode, recursive=recursive))
            info = _stat(call, target)
            statuses.append(Status.UNKNOWN if info is None else
                            Status.FAILURE if info.kind is FileKind.MISSING else Status.SUCCESS)
        result.status = _combine(statuses)
        result.stderr = _error_output(statuses, "chmod")
        if parsed.has("-v", "--verbose", "-c", "--changes"):
            result.stdout = Value.opaque(TextKind.ANY, "changed modes")
        return result
