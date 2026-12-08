"""``cp`` and ``mv`` (GNU coreutils): copy or move sources to a destination.

The destination of one source is:

* ``DIR/NAME`` with ``-t DIR``, with several sources (the last operand is
  then a directory), or when the one destination is an existing directory;
* the destination itself with ``-T``, or when it is not a directory;
* either, as two possible effects, when the evidence does not say.

``NAME`` is the source's last path component; with ``cp --parents`` it is
the source path as written. ``cp`` reads every source (the whole tree with
``-r``/``-R``/``-a``) and writes its copy; ``mv`` deletes every source (a
directory with everything in it) and writes it at the destination.

A write that may replace an existing file clobbers it unless ``-n``
(``--no-clobber``, ``--update=none``), ``-i`` (asks first) or ``-b``
(``--backup``, which keeps the old file) is given.
"""
from __future__ import annotations

from ..core.effects import Action, Effect, Reach
from ..core.evidence import FileKind, Stat
from ..core.paths import FsPath
from ..core.state import Status
from ..core.text import Text, TextKind
from ..core.values import Value
from .base import Arg, CommandResult, Invocation, broken, decide, information, unmodeled_options
from .options import OptionSpec, informational, parse

CP = OptionSpec.of(
    "abdfHilLnPprRsStTuvxZ", "St",
    long_flags=("--archive", "--attributes-only", "--copy-contents", "--dereference", "--force", "--interactive",
                "--link", "--no-clobber", "--no-dereference", "--parents", "--recursive", "--remove-destination",
                "--strip-trailing-slashes", "--symbolic-link", "--no-target-directory", "--verbose",
                "--one-file-system", "--debug", "--keep-directory-symlink"),
    long_valued=("--suffix", "--target-directory", "--no-preserve", "--sparse"),
    long_optional=("--backup", "--preserve", "--reflink", "--update", "--context"))
MV = OptionSpec.of(
    "bfinStTuvZ", "St",
    long_flags=("--force", "--interactive", "--no-clobber", "--no-copy", "--strip-trailing-slashes",
                "--no-target-directory", "--verbose", "--debug", "--exchange"),
    long_valued=("--suffix", "--target-directory"),
    long_optional=("--backup", "--update", "--context"))


class Cp:
    names = frozenset({"cp"})

    def run(self, call: Invocation) -> CommandResult:
        return _transfer(call, move=False)


class Mv:
    names = frozenset({"mv"})

    def run(self, call: Invocation) -> CommandResult:
        return _transfer(call, move=True)


def _transfer(call: Invocation, *, move: bool) -> CommandResult:
    parsed = parse(call.args, MV if move else CP)
    if parsed.unknown:
        return unmodeled_options(call, parsed.unknown)
    if informational(parsed):
        return information(call)
    result = CommandResult()
    decided = decide(call, parsed, result,
                     **({} if move else {"recursive": ("-r", "-R", "--recursive", "-a", "--archive")}),
                     keep=("-n", "--no-clobber", "-i", "--interactive", "-b", "--backup"))
    recursive = True if move else decided["recursive"]
    update = parsed.value("--update")
    keep = decided["keep"] or (update is not None and update.known == "none")
    directory = parsed.value("-t", "--target-directory")
    operands = list(parsed.operands)
    if directory is None:
        if len(operands) < 2:
            return broken(call, "missing destination file operand" if operands else "missing file operand")
        destination, sources = operands[-1], operands[:-1]
    else:
        destination, sources = directory, operands
        if not sources:
            return broken(call, "missing file operand")
    no_target = parsed.has("-T", "--no-target-directory")
    if no_target and (directory is not None or len(sources) > 1):
        return broken(call, "extra operand")
    # -T: the sources become the destination; -t or several sources: they go into it.
    parents = parsed.has("--parents")      # GNU: the destination must then be a directory
    into = False if no_target else True if directory is not None or len(sources) > 1 or parents \
        else _into(call, destination)
    statuses: list[Status] = []
    for source in sources:
        target = call.paths.target(source.text)
        info = _stat(call, target)
        if move:
            result.effects.append(Effect(Action.DELETE, target, recursive=True, force=True))
        else:
            result.effects.append(Effect(Action.READ, target, recursive=recursive))
        if info is not None and info.kind is FileKind.MISSING:
            statuses.append(Status.FAILURE)
            continue
        if not move and info is not None and info.kind is FileKind.DIRECTORY and recursive is False:
            statuses.append(Status.FAILURE)         # cp: -r not specified; omitting directory
            continue
        tree = None if info is None else info.kind is FileKind.DIRECTORY
        names = [source.text if parents else _last_name(source)]
        for reading in ((True,) if into is True else (False,) if into is False else (True, False)):
            written = call.paths.target(_join(destination.text, names[0]) if reading else destination.text)
            result.effects.append(Effect(Action.WRITE, written, recursive=tree if recursive is not False else False,
                                         clobbers=not keep, reach=Reach.POSSIBLE if into is None else Reach.CERTAIN))
        statuses.append(Status.UNKNOWN if info is None else Status.SUCCESS)
    result.status = Status.SUCCESS if statuses and all(s is Status.SUCCESS for s in statuses) else \
        Status.FAILURE if Status.FAILURE in statuses else Status.UNKNOWN
    if result.status is not Status.SUCCESS:
        result.stderr = Value.opaque(TextKind.ANY, f"{call.name} error")
    if parsed.has("-v", "--verbose"):
        result.stdout = Value.opaque(TextKind.ANY, f"{call.name} progress")
    return result


def _into(call: Invocation, destination: Arg) -> bool | None:
    """Whether one source goes *into* the destination (an existing
    directory, or a name ending in "/"); None when the evidence does not say."""
    if destination.known is not None and destination.known.endswith("/"):
        return True
    info = _stat(call, call.paths.target(destination.text))
    return None if info is None else info.kind is FileKind.DIRECTORY


def _stat(call: Invocation, target: object) -> Stat | None:
    path = getattr(target, "path", None)
    if not isinstance(path, FsPath) or path.has_glob:
        return None
    info = call.fs.stat(path)
    return info if isinstance(info, Stat) else None


def _last_name(source: Arg) -> Text:
    """The last path component (``a/b/`` is ``b``)."""
    if source.spread:
        return Text.opaque(TextKind.ANY, "name of " + source.text.describe())
    parts = source.text.split("/")
    if parts is None:
        return Text.opaque(TextKind.ANY, "name of " + source.text.describe())
    while len(parts) > 1 and parts[-1].segments == ():
        parts.pop()
    return parts[-1]


def _join(directory: Text, name: Text) -> Text:
    known = directory.known
    if known is not None and known.endswith("/"):
        return directory + name
    return directory + Text.literal("/") + name
