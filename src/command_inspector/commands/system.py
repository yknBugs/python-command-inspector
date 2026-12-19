"""Programs that act on the whole machine: ``reboot``, ``poweroff``,
``halt``, ``shutdown`` (systemd and sysvinit forms, and the Windows
``shutdown``), ``umount`` (util-linux), and ``dd``, which copies raw bytes.

The power commands record a POWER effect naming the operation; ``umount``
an UNMOUNT effect per filesystem. ``dd`` reads and writes like any other
program: its input and output are files or devices, and a raw disk among
them is judged by the system rules, an ordinary file by the file rules.
What follows any of them is analyzed as usual.
"""
from __future__ import annotations

from ..core.effects import Action, Effect
from ..core.state import Status
from ..core.targets import MachineTarget, MountTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, broken, information, unmodeled_options
from .cat import read_target
from .options import OptionSpec, parse

# reboot, poweroff and halt share their options (systemd; sysvinit adds -i, -h).
_POWER = OptionSpec.of("pfwdnih", long_flags=(
    "--help", "--halt", "--poweroff", "--reboot", "--force", "--wtmp-only", "--no-wtmp", "--no-sync", "--no-wall"))
_SHUTDOWN = OptionSpec.of("HPrhkcqfFnaos", "t", long_flags=(
    "--help", "--halt", "--poweroff", "--reboot", "--no-wall", "--show"), long_valued=("--when",))


def _powered(call: Invocation, operation: str, host: Text | None = None) -> CommandResult:
    return CommandResult(effects=[Effect(Action.POWER, MachineTarget(operation, host))],
                         stdout=Value.opaque(TextKind.ANY, f"messages of {call.name}"), status=Status.UNKNOWN)


class Power:
    """``reboot``, ``poweroff``, ``halt`` [OPTIONS] [ARG]: the name is the
    operation, unless ``--reboot``, ``-p``/``--poweroff`` or ``--halt``
    says otherwise. ``-w``/``--wtmp-only`` only writes the wtmp record."""
    names = frozenset({"reboot", "poweroff", "halt"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _POWER)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help"):
            return information(call)
        if parsed.has("-w", "--wtmp-only"):
            return CommandResult(status=Status.UNKNOWN)
        operation = {"reboot": "reboot", "poweroff": "poweroff", "halt": "halt"}[call.name]
        if parsed.has("--reboot"):
            operation = "reboot"
        elif parsed.has("-p", "--poweroff"):
            operation = "poweroff"
        elif parsed.has("--halt"):
            operation = "halt"
        return _powered(call, operation)


class Shutdown:
    """POSIX ``shutdown [OPTIONS] [TIME] [MESSAGE...]``: power off (``-P``,
    ``-h``, the default), reboot (``-r``), halt (``-H``), sleep (``-s``,
    macOS). ``-c`` cancels a scheduled shutdown and ``-k`` only warns the
    users: neither changes anything. A TIME only delays it."""
    names = frozenset({"shutdown"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _SHUTDOWN)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help"):
            return information(call)
        if parsed.has("-c", "-k", "--show"):
            return CommandResult(status=Status.UNKNOWN)
        if parsed.has("-r", "--reboot"):
            operation = "reboot"
        elif parsed.has("-H", "--halt"):
            operation = "halt"
        elif parsed.has("-s"):
            operation = "suspend"
        else:
            operation = "poweroff"
        return _powered(call, operation)


_WINDOWS_POWER = {"/s": "poweroff", "/sg": "poweroff", "/p": "poweroff", "/r": "reboot", "/g": "reboot",
                  "/h": "hibernate", "/l": "logoff"}
_WINDOWS_FLAGS = {"/f", "/e", "/o", "/fw", "/hybrid", "/soft", "/a", "/i"}
_WINDOWS_VALUED = {"/m", "/t", "/d", "/c"}


class WindowsShutdown:
    """Windows ``shutdown {/s | /r | /g | /sg | /p | /h | /l | /a | /i}
    [/m \\\\COMPUTER] [/t SECONDS] [/d REASON] [/c COMMENT] [/f]``: ``/a``
    aborts a pending shutdown, ``/i`` opens a dialog, and without an
    operation it shows its usage; ``/m`` acts on another computer."""
    names = frozenset({"shutdown"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        operation: str | None = None
        host: Text | None = None
        flags: set[str] = set()
        while words:
            arg = words.pop(0)
            word = arg.known
            if word is None:
                return unmodeled_options(call, [arg.describe()])
            switch = "/" + word[1:].casefold() if word[:1] in "/-" else None
            if switch == "/?":
                return information(call)
            if switch in _WINDOWS_POWER:
                operation = _WINDOWS_POWER[switch]
            elif switch in _WINDOWS_FLAGS:
                flags.add(switch)
            elif switch in _WINDOWS_VALUED:
                if not words:
                    return broken(call, f"Missing value for '{word}' option.")
                value = words.pop(0)
                if switch == "/m":
                    host = value.text
            else:
                return unmodeled_options(call, [word])
        if "/a" in flags or "/i" in flags or operation is None:
            return CommandResult(status=Status.UNKNOWN) if flags & {"/a", "/i"} else information(call)
        if host is not None and host.known is not None and host.known.lstrip("\\").casefold() in (
                "localhost", ".", "127.0.0.1"):
            host = None
        return _powered(call, operation, host)


_UMOUNT = OptionSpec.of("aAcdfilnrRvqhV", "tON", long_flags=(
    "--all", "--all-targets", "--no-canonicalize", "--detach-loop", "--fake", "--force", "--internal-only",
    "--no-mtab", "--lazy", "--read-only", "--recursive", "--verbose", "--quiet", "--help", "--version"),
    long_valued=("--types", "--test-opts", "--namespace"))


class Umount:
    """util-linux ``umount [OPTIONS] {DIRECTORY | DEVICE}...``, or ``-a``
    for every mounted filesystem (of the ``-t`` types). ``--fake`` only
    updates the mount table."""
    names = frozenset({"umount"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _UMOUNT)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help", "-V", "--version"):
            return information(call)
        if parsed.has("--fake"):
            return CommandResult(status=Status.UNKNOWN)
        targets = [MountTarget(call.paths.target(arg.text)) for arg in parsed.operands]
        if parsed.has("-a", "--all"):
            targets.insert(0, MountTarget(None))
        if not targets:
            return broken(call, "bad usage")
        return CommandResult(effects=[Effect(Action.UNMOUNT, t) for t in targets],
                             stderr=Value.opaque(TextKind.ANY, "errors of umount"), status=Status.UNKNOWN)


_DD_KEYS = {"if", "of", "bs", "ibs", "obs", "cbs", "count", "skip", "seek", "iseek", "oseek", "conv", "iflag",
            "oflag", "status"}
# Operands that change which bytes are copied or how: the content is then not known.
# The symbols conv=, iflag= and oflag= take in GNU or BSD dd; another fails before anything is copied.
_DD_SYMBOLS = {
    "conv": frozenset("ascii ebcdic ibm block unblock lcase ucase sparse swab sync excl nocreat notrunc noerror "
                      "fdatasync fsync oldascii oldebcdic oldibm osync pareven parnone parodd parset".split()),
    "iflag": frozenset("append direct directory dsync sync fullblock nonblock noatime nocache noctty nofollow "
                       "count_bytes skip_bytes seek_bytes binary text fsync".split()),
    "oflag": frozenset("append direct directory dsync sync fullblock nonblock noatime nocache noctty nofollow "
                       "count_bytes skip_bytes seek_bytes binary text fsync".split()),
}
_DD_SHAPING = {"cbs", "count", "skip", "iseek", "conv"}


def _operand(arg: Arg) -> tuple[str, Text] | None:
    """``key=value`` (the value may have unknown parts); None otherwise."""
    first = arg.text.segments[0] if arg.text.segments else None
    if not isinstance(first, str) or "=" not in first:
        return None
    key, rest = first.split("=", 1)
    return key, Text(((rest,) if rest else ()) + tuple(arg.text.segments[1:]))


class Dd:
    """coreutils ``dd [OPERAND]...``: copy ``if=`` (standard input by
    default) to ``of=`` (standard output by default). ``of=`` is truncated
    unless ``conv=notrunc``; ``oflag=append`` adds to its end; ``conv=excl``
    fails on an existing file. A conversion or flag no dd knows
    (``oflag=excl``) fails before anything is copied."""
    names = frozenset({"dd"})

    def run(self, call: Invocation) -> CommandResult:
        given: dict[str, Text] = {}
        for arg in call.args:
            if arg.known in ("--help", "--version"):
                return information(call)
            operand = _operand(arg)
            if operand is None or operand[0] not in _DD_KEYS:
                return unmodeled_options(call, [arg.describe()])
            given[operand[0]] = operand[1]
        for key, symbols in _DD_SYMBOLS.items():
            known = given[key].known if key in given else None
            for symbol in (known.split(",") if known else ()):
                if symbol not in symbols:
                    what = {"conv": "conversion", "iflag": "input flag", "oflag": "output flag"}[key]
                    return broken(call, f"dd: invalid {what}: '{symbol}'")
        result = CommandResult()
        status = Status.SUCCESS
        if "if" in given:
            content, status = read_target(call, given["if"], result)
        else:
            content = call.stdin
        if given.keys() & _DD_SHAPING:
            content = Value.opaque(TextKind.ANY, "bytes copied by dd")
        if "of" in given:
            conv = (given.get("conv") or Text(())).known or ""
            oflag = (given.get("oflag") or Text(())).known or ""
            append = "append" in oflag.split(",") and "notrunc" in conv.split(",")
            in_place = "notrunc" in conv.split(",") or "seek" in given or "oseek" in given
            if in_place and not append:
                content = Value.opaque(TextKind.ANY, "bytes dd wrote into the file")
            # conv=notrunc: dd changes the bytes it writes and the rest stays; without it the file is
            # truncated first (at seek=, losing what follows).
            # conv=excl: dd fails on an existing file, so it never replaces one.
            result.effects.append(Effect(Action.APPEND if append else Action.WRITE, call.paths.target(given["of"]),
                                         content, clobbers=not {"notrunc", "excl"} & set(conv.split(","))))
        else:
            result.stdout = content
        if (given.get("status") or Text(())).known != "none":
            result.stderr = Value.opaque(TextKind.ANY, "dd statistics")
        result.status = status if status is not Status.SUCCESS else Status.UNKNOWN if "of" in given else status
        return result
