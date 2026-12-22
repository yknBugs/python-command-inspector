"""System administration programs: v1's ``admin/windows.py``,
``admin/linux_disks.py`` and the system part of ``misc/tools.py``.

Windows: format, diskpart, vssadmin, cipher, wevtutil, reg, netsh, net,
mshta, certutil, sc, schtasks. POSIX: systemctl, journalctl, fdisk, wipefs,
lsblk, nvidia-smi, javap. Each change is a CONFIGURE effect on a
``SystemTarget`` whose ``kind`` names the rule (service, registry,
security, account, format, backup, wipe, eventlog, setting); what a
program only reports is a READ (system.read). Files and drives they name
are file and device effects. A form v1 did not support stays an unknown
option.
"""
from __future__ import annotations

from ..core.effects import Action, Effect, Reach
from ..core.network import url
from ..core.state import Status
from ..core.targets import CredentialTarget, MachineTarget, SystemTarget, UnknownReason, UnknownTarget, VariableTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, broken, information, unmodeled_options
from .network import _Request
from .options import OptionSpec, parse


def _change(kind: str, subject: str, detail: Text | None = None, *, reach: Reach = Reach.CERTAIN) -> Effect:
    return Effect(Action.CONFIGURE, SystemTarget(subject, detail, kind), reach=reach)


def _read(subject: str) -> Effect:
    return Effect(Action.READ, SystemTarget(subject))


def _result(call: Invocation, *effects: Effect) -> CommandResult:
    return CommandResult(effects=list(effects), stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                         stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)


def _code_unavailable(call: Invocation, what: str) -> Effect:
    return Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE, f"{call.name}: {what}"))


def _words(call: Invocation) -> list[str | None]:
    return [a.known.casefold() if a.known is not None else None for a in call.args]


def _help(words: list[str | None]) -> bool:
    return words in (["/?"], ["-?"], ["/help"], ["-h"], ["--help"])


def _detail(arg: Arg | None, fallback: str) -> Text:
    return arg.text if arg is not None else Text.literal(fallback)


# Windows ----------------------------------------------------------------------------------------

class Format:
    """``format VOLUME [/FS:...] [/Q] [/Y] ...``: erases a volume."""
    names = frozenset({"format"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = _words(call)
        if _help(words):
            return information(call)
        operands = [a for a, w in zip(call.args, words) if w is None or not w.startswith("/")]
        if len(operands) != 1:
            return broken(call, "Required parameter missing" if not operands else "Too many parameters")
        return _result(call, _change("format", "volume", operands[0].text))


class Diskpart:
    """``diskpart [/s SCRIPT]``: its commands come from the script or the
    input. A script whose content is known is analyzed (``_diskpart``);
    otherwise its commands and the disks they select cannot be read."""
    names = frozenset({"diskpart"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        from ..languages.python import read_source
        words = _words(call)
        if _help(words):
            return information(call)
        effects = []
        script: str | None = None
        given = False
        for index, word in enumerate(words):
            if word == "/s" and index + 1 < len(call.args):
                target = call.paths.target(call.args[index + 1].text)
                effects.append(Effect(Action.READ, target))
                script, given = read_source(call, target), True
        if not given and call.piped:
            single = call.stdin.single
            script = single.known if single is not None else None
        if script is None:
            effects.append(_code_unavailable(call, "DiskPart commands and the disks they select"))
            return _result(call, *effects)
        return _result(call, *effects, *_diskpart(call, script))


# DiskPart's words, by their shortest accepted abbreviation (``sel dis 1``, ``cle``, ``del par``).
def _dp(word: str, full: str) -> bool:
    return len(word) >= min(3, len(full)) and full.startswith(word)


def _diskpart(call: Invocation, script: str) -> list[Effect]:
    """What a DiskPart script does: ``select disk|volume|partition`` picks
    the object; ``clean``, ``create``, ``delete``, ``convert``, ``active``,
    ``extend``, ``shrink``, ``gpt``, ``set id``, ``uniqueid`` write the
    selected disk (system.drive-write); ``format`` formats the selected
    volume; ``assign``/``remove`` mount and unmount it; ``online``,
    ``offline``, ``attributes`` are settings; ``list``, ``detail`` read.
    A script starts with nothing selected: a command that needs a selection
    fails without one. A command no model knows cannot be read."""
    from ..core.targets import FileTarget, MountTarget, unknown_drive
    disk: object = None            # the selected disk's target
    volume: Text | None = None     # how the selected volume (or partition) is named
    effects: list[Effect] = []

    def drive() -> object:
        if disk is not None or volume is None:
            return disk
        return unknown_drive(f"the disk of {volume.describe()}")

    for line in script.splitlines():
        words = line.strip().casefold().split()
        if not words or words[0] in ("rem", "exit", "help", "?"):
            continue
        verb, rest = words[0], words[1:]
        if _dp(verb, "select"):
            what = rest[0] if rest else ""
            name = rest[1] if len(rest) > 1 else None
            if _dp(what, "disk"):
                target = call.paths.target(Text.literal(f"\\\\.\\PhysicalDrive{name}")) \
                    if name is not None and name.isdigit() else None
                disk = target if target is not None and not isinstance(target, FileTarget) else \
                    unknown_drive(f"disk {name or 'not known'}")
                volume = None
            elif _dp(what, "volume"):
                volume, disk = Text.literal(f"{name.upper()}:" if name and len(name) == 1 and name.isalpha()
                                            else f"volume {name}"), None
            elif _dp(what, "partition") and disk is not None:
                held = disk.describe().rstrip("\\")  # type: ignore[attr-defined]
                volume = Text.literal(f"partition {name} of {held}")
            continue
        if _dp(verb, "list") or _dp(verb, "detail") or _dp(verb, "filesystems") or _dp(verb, "rescan"):
            effects.append(_read("disks"))
        elif any(_dp(verb, w) for w in ("clean", "create", "delete", "convert", "active", "inactive", "extend",
                                         "shrink", "gpt", "set", "uniqueid", "repair", "recover", "merge")):
            what = "zeros" if verb.startswith("cle") and "all" in rest else f"DiskPart {verb}"
            if drive() is not None:
                effects.append(Effect(Action.WRITE, drive(), Value.opaque(TextKind.ANY, what)))  # type: ignore[arg-type]
        elif _dp(verb, "format"):
            if volume is not None:
                effects.append(_change("format", "volume", volume))
        elif (_dp(verb, "assign") or _dp(verb, "remove")) and volume is not None:
            letter = next((w.split("=", 1)[1] for w in rest if w.startswith("letter=")), None)
            place = call.paths.target(Text.literal(f"{letter.upper()}:\\")) if letter else None
            where = place if isinstance(place, FileTarget) else unknown_drive(f"the drive of {volume.describe()}")
            effects.append(Effect(Action.MOUNT if verb.startswith("as") else Action.UNMOUNT,
                                  MountTarget(where, "a volume")))
        elif _dp(verb, "online") or _dp(verb, "offline") or _dp(verb, "attributes") or _dp(verb, "automount"):
            effects.append(_change("setting", "disks", Text.literal(" ".join(words))))
        else:
            effects.append(_code_unavailable(call, f"the DiskPart command {verb}"))
    return effects


class Vssadmin:
    """``vssadmin delete shadows ...`` deletes shadow copies (backups);
    ``vssadmin resize shadowstorage`` may delete them; ``list`` reports."""
    names = frozenset({"vssadmin"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = _words(call)
        if _help(words) or not words:
            return information(call)
        if words[:2] == ["delete", "shadows"]:
            target = next((a for a, w in zip(call.args[2:], words[2:]) if w and w.startswith("/for=")), None)
            return _result(call, _change("backup", "shadow copies", _detail(target, "/all" if "/all" in words else
                                                                            "shadow copies")))
        if words[:2] == ["resize", "shadowstorage"]:
            return _result(call, _change("backup", "shadow copies", Text.literal("resize shadowstorage"),
                                         reach=Reach.POSSIBLE))
        if words[:1] == ["list"] and len(words) >= 2 and words[1] in (
                "shadows", "shadowstorage", "writers", "providers", "volumes"):
            return _result(call, _read("backups"))
        return unmodeled_options(call, [f"vssadmin {' '.join(w or '?' for w in words[:2])}"])


class Cipher:
    """``cipher /w:DIR`` overwrites the free space of DIR's volume."""
    names = frozenset({"cipher"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = _words(call)
        if _help(words):
            return information(call)
        wipes = [a for a, w in zip(call.args, words) if w is not None and w.startswith("/w:")]
        if wipes:
            return _result(call, *(_change("wipe", "free space", Text.literal(a.known[3:])) for a in wipes))
        if not words or words == ["/y"]:
            return _result(call)
        return unmodeled_options(call, [w or "?" for w in words if w is None or w.startswith("/")][:3] or ["cipher"])


class Wevtutil:
    """``wevtutil cl LOG`` clears an event log; ``sl`` sets a log's
    configuration; ``el``, ``gl``, ``qe``, ``gli`` report."""
    names = frozenset({"wevtutil"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = _words(call)
        if _help(words) or not words:
            return information(call)
        first = words[0]
        log = call.args[1] if len(call.args) > 1 else None
        if first in ("cl", "clear-log"):
            if log is None:
                return broken(call, "The log name is missing")
            return _result(call, _change("eventlog", "event log", log.text))
        if first in ("sl", "set-log"):
            return _result(call, _change("setting", "event log", _detail(log, "a log")))
        if first in ("el", "enum-logs", "gl", "get-log", "qe", "query-events", "gli", "get-log-info", "ep",
                     "enum-publishers", "gp", "get-publisher"):
            return _result(call, _read("event logs"))
        if first in ("epl", "export-log") and len(call.args) > 2:
            return _result(call, _read("event logs"), Effect(Action.WRITE, call.paths.target(call.args[2].text),
                                                             Value.opaque(TextKind.ANY, "an event log")))
        return unmodeled_options(call, [f"wevtutil {first or '?'}"])


class Setx:
    """``setx NAME VALUE [/m]`` keeps an environment variable for the user
    (or, with /m, the computer): later programs inherit it
    (environment.variable-persisted). ``/k`` copies a registry value, ``/f``
    a value from a file (read). ``/s``, ``/u``, ``/p`` act on another
    computer: the password is credentials.exposed."""
    names = frozenset({"setx"})
    platform = "windows"
    _VALUES = ("/s", "/u", "/p", "/k", "/f", "/a", "/r", "/d")

    def run(self, call: Invocation) -> CommandResult:
        words = _words(call)
        if _help(words) or not words:
            return information(call) if words else broken(call, "Invalid syntax")
        operands: list[Arg] = []
        bound: dict[str, Arg | None] = {}
        index = 0
        while index < len(call.args):
            word = words[index]
            if word is not None and word.startswith("/") and len(word) > 1:
                if word in self._VALUES:
                    bound[word] = call.args[index + 1] if index + 1 < len(call.args) else None
                    index += 2
                    continue
                if word in ("/m", "/x"):
                    bound[word] = None
                    index += 1
                    continue
                return unmodeled_options(call, [f"setx {call.args[index].describe()}"])
            operands.append(call.args[index])
            index += 1
        effects: list[Effect] = []
        if "/p" in bound and bound["/p"] is not None:
            effects.append(Effect(Action.AUTHENTICATE, CredentialTarget("setx", "argument", True)))
        if "/f" in bound:
            source = bound["/f"]
            if source is not None:
                effects.append(Effect(Action.READ, call.paths.target(source.text)))
            if "/x" in bound or not operands:
                return _result(call, *effects)
        if not operands:
            return broken(call, "Invalid syntax")
        name = operands[0].known
        if name is None:
            effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.UNSUPPORTED_ARGUMENTS,
                                                                "setx: unknown variable name")))
            return _result(call, *effects)
        value = operands[1].text if len(operands) > 1 else Text.opaque(TextKind.ANY, "a registry value")
        scope = "Machine" if "/m" in bound else "User"
        effects.append(Effect(Action.SET, VariableTarget(name, True, persisted=scope), Value.of(value)))
        return _result(call, *effects)


class Reg:
    """``reg add|delete|import|restore|load|unload|copy`` change the
    registry; ``query``/``compare`` read it; ``export``/``save`` write a file."""
    names = frozenset({"reg"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = _words(call)
        if _help(words) or not words:
            return information(call)
        first = words[0]
        key = call.args[1] if len(call.args) > 1 else None
        if first in ("add", "delete", "copy", "load", "unload", "restore", "import"):
            if key is None:
                return broken(call, "Invalid syntax")
            effects = [_change("registry", "registry", key.text)]
            if first == "import":
                effects.insert(0, Effect(Action.READ, call.paths.target(key.text)))
            if first in ("load", "restore") and len(call.args) > 2:
                effects.insert(0, Effect(Action.READ, call.paths.target(call.args[2].text)))
            return _result(call, *effects)
        if first in ("query", "compare"):
            return _result(call, _read("registry"))
        if first in ("export", "save"):
            if len(call.args) < 3:
                return broken(call, "Invalid syntax")
            return _result(call, _read("registry"), Effect(Action.WRITE, call.paths.target(call.args[2].text),
                                                           Value.opaque(TextKind.ANY, "registry data")))
        return unmodeled_options(call, [f"reg {first or '?'}"])


class Netsh:
    """``netsh advfirewall set ...`` / ``netsh advfirewall firewall
    add|delete|set ...`` change the firewall policy; ``show`` reports;
    ``netsh interface ... set|add|delete`` change network settings."""
    names = frozenset({"netsh"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = _words(call)
        if _help(words) or not words:
            return information(call)
        shown = Text.literal(" ".join(w or "?" for w in words[:4]))
        if None in words[:3]:
            return _result(call, _change("security", "firewall", shown, reach=Reach.POSSIBLE))
        if words[0] == "advfirewall":
            if "show" in words[:3]:
                return _result(call, _read("firewall"))
            if words[1:2] in (["set"], ["reset"], ["import"]) or words[1:3] in (
                    ["firewall", "add"], ["firewall", "delete"], ["firewall", "set"]):
                return _result(call, _change("security", "firewall", shown))
        if words[0] == "firewall" and words[1:2] in (["add"], ["delete"], ["set"]):
            return _result(call, _change("security", "firewall", shown))
        if "show" in words[:4]:
            return _result(call, _read("network"))
        if words[0] in ("interface", "int", "wlan", "winhttp") and any(
                w in ("set", "add", "delete", "reset", "import", "connect", "disconnect") for w in words[1:4]):
            return _result(call, _change("setting", "network", shown))
        return unmodeled_options(call, [f"netsh {' '.join(w or '?' for w in words[:2])}"])


class Net:
    """``net user|localgroup|group`` with ``/add``, ``/delete`` or a new
    password change accounts; ``net start|stop|pause|continue SERVICE``
    change a service; listings report."""
    names = frozenset({"net", "net1"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = _words(call)
        if _help(words) or not words or words[0] == "help":
            return information(call)
        first, args = words[0], call.args
        if first in ("user", "users", "localgroup", "group"):
            operands = [a for a, w in zip(args[1:], words[1:]) if w is None or not w.startswith("/")]
            switches = {w.split(":")[0] for w in words[1:] if w is not None and w.startswith("/")}
            effects: list[Effect] = []
            changes = bool(switches & {"/add", "/delete", "/del"}) or (first.startswith("user") and len(operands) >= 2) \
                or bool(switches - {"/domain"})
            if first.startswith("user") and len(operands) >= 2:
                # A password: never copied into the finding; written in the command, it is exposed.
                if operands[1].known != "*":
                    effects.append(Effect(Action.AUTHENTICATE, CredentialTarget("net user", "argument",
                                                                                operands[1].known is not None)))
            if changes:
                return _result(call, _change("account", "account" if first.startswith("user") else "group",
                                             operands[0].text if operands else Text.literal(first)), *effects)
            return _result(call, _read("accounts"))
        if first in ("start", "stop", "pause", "continue"):
            if len(args) < 2:
                return _result(call, _read("services"))
            return _result(call, _change("service", "service", args[1].text))
        if first in ("view", "session", "share", "accounts", "config", "statistics", "file") and len(words) == 1:
            return _result(call, _read("network"))
        return unmodeled_options(call, [f"net {first or '?'}"])


class Mshta:
    """``mshta URL|FILE``: runs an HTML application, which cannot be read;
    from a URL it is downloaded too."""
    names = frozenset({"mshta"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        if not call.args:
            return information(call)
        source = call.args[0]
        effects = [_code_unavailable(call, f"the HTML application {source.describe()}")]
        written = source.known or ""
        if written.casefold().startswith(("http://", "https://")):
            effects.extend(_Request().effects(call, source.text, url(source.text)))
        elif not written.casefold().startswith(("javascript:", "vbscript:", "about:")):
            effects.insert(0, Effect(Action.READ, call.paths.target(source.text)))
        return _result(call, *effects)


class Certutil:
    """``certutil -decode|-encode IN OUT``; ``-urlcache [-split] [-f] URL
    [OUT]`` downloads; ``-hashfile FILE`` reads; ``-dump FILE`` reads."""
    names = frozenset({"certutil"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = _words(call)
        if _help(words) or not words:
            return information(call)
        operands = [a for a, w in zip(call.args, words) if w not in ("-f", "/f", "-split", "/split", "-v", "/v")]
        verb = (operands[0].known or "").casefold().replace("/", "-", 1) if operands else ""
        rest = operands[1:]
        if verb in ("-decode", "-encode", "-decodehex", "-encodehex") and len(rest) == 2:
            return _result(call, Effect(Action.READ, call.paths.target(rest[0].text)),
                           Effect(Action.WRITE, call.paths.target(rest[1].text),
                                  Value.opaque(TextKind.ANY, f"{verb[1:]}d data")))
        if verb in ("-urlcache", "-verifyctl") and rest:
            source = rest[0]
            effects = list(_Request().effects(call, source.text, url(source.text), saved=len(rest) > 1))
            if len(rest) > 1:
                effects.append(Effect(Action.WRITE, call.paths.target(rest[1].text),
                                      Value.opaque(TextKind.ANY, f"data from {source.describe()}")))
            return _result(call, *effects)
        if verb in ("-hashfile", "-dump", "-dumppfx", "-verify") and rest:
            return _result(call, Effect(Action.READ, call.paths.target(rest[0].text)))
        return unmodeled_options(call, [f"certutil {verb or '?'}"])


class Sc:
    """``sc [\\\\server] start|stop|pause|continue|config|create|delete|
    failure|description|sdset SERVICE ...`` change a service; ``query``,
    ``queryex``, ``qc``, ``qdescription``, ``sdshow`` report."""
    names = frozenset({"sc"})
    platform = "windows"
    _CHANGES = {"start", "stop", "pause", "continue", "config", "create", "delete", "failure", "failureflag",
                "description", "sdset", "privs", "sidtype", "control", "triggerinfo", "preferrednode"}
    _READS = {"query", "queryex", "qc", "qdescription", "qfailure", "qfailureflag", "sdshow", "qprivs", "qsidtype",
              "qtriggerinfo", "qpreferrednode", "enumdepend", "getdisplayname", "getkeyname", "showsid"}

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        if args and (args[0].known or "").startswith("\\\\"):
            args = args[1:]
        words = [a.known.casefold() if a.known is not None else None for a in args]
        if _help(words) or not words:
            return information(call)
        if words[0] in self._CHANGES:
            return _result(call, _change("service", "service", _detail(args[1] if len(args) > 1 else None,
                                                                       "a service")))
        if words[0] in self._READS:
            return _result(call, _read("services"))
        return unmodeled_options(call, [f"sc {words[0] or '?'}"])


class Schtasks:
    """``schtasks /create|/delete|/change|/run|/end`` change scheduled
    tasks; ``/query`` reports. The program a task runs later is not run now."""
    names = frozenset({"schtasks"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = _words(call)
        if _help(words) or not words:
            return _result(call, _read("scheduled tasks"))
        verb = (words[0] or "").replace("-", "/", 1)
        name = next((call.args[i + 1] for i, w in enumerate(words[:-1]) if w in ("/tn", "-tn")), None)
        if verb in ("/create", "/delete", "/change", "/run", "/end"):
            return _result(call, _change("service", "scheduled task", _detail(name, "a scheduled task")))
        if verb in ("/query", "/showsid"):
            return _result(call, _read("scheduled tasks"))
        return unmodeled_options(call, [f"schtasks {verb or '?'}"])


# POSIX ------------------------------------------------------------------------------------------

_SYSTEMCTL = OptionSpec.of("alqtpH", "", long_flags=(
    "--all", "--full", "--quiet", "--no-pager", "--user", "--system", "--global", "--failed", "--now", "--force",
    "--no-block", "--plain", "--legend", "--no-legend", "--no-ask-password", "--no-reload", "--runtime",
    "--recursive", "--reverse", "--after", "--before", "--show-types", "--value", "--wait", "--dry-run", "--quiet"),
    long_valued=("--type", "--state", "--property", "--signal", "--kill-whom", "--root", "--machine", "--host",
                 "--job-mode", "--output", "--lines", "--kill-value", "--what", "--boot-loader-entry",
                 "--message", "--timestamp", "--image"), gnu=True)
_SYSTEMCTL_VALUES = {"-t": "--type", "-p": "--property", "-H": "--host", "-M": "--machine", "-n": "--lines",
                     "-o": "--output", "-s": "--signal"}
_SYSTEMCTL_QUERIES = {"status", "show", "cat", "help", "is-active", "is-enabled", "is-failed", "is-system-running",
                      "list-units", "list-unit-files", "list-jobs", "list-timers", "list-sockets", "list-automounts",
                      "list-paths", "list-dependencies", "list-machines", "get-default", "show-environment"}
_SYSTEMCTL_CHANGES = {"start", "stop", "restart", "try-restart", "reload", "reload-or-restart",
                      "try-reload-or-restart", "condrestart", "force-reload", "enable", "disable", "reenable",
                      "mask", "unmask", "preset", "preset-all", "daemon-reload", "daemon-reexec", "reset-failed",
                      "kill", "clean", "freeze", "thaw", "edit", "set-default", "set-property", "link", "revert",
                      "isolate", "cancel", "add-wants", "add-requires", "set-environment", "unset-environment",
                      "import-environment", "bind", "mount-image", "default", "rescue", "emergency"}
_SYSTEMCTL_POWER = {"reboot": "reboot", "poweroff": "poweroff", "halt": "halt", "suspend": "suspend",
                    "hibernate": "hibernate", "hybrid-sleep": "suspend", "suspend-then-hibernate": "suspend",
                    "kexec": "reboot", "soft-reboot": "reboot", "sleep": "suspend"}


class Systemctl:
    """``systemctl OPERATION [UNIT...]``: start, stop, enable... change
    services; reboot, poweroff... change the power state; status, list-*
    report."""
    names = frozenset({"systemctl"})

    def run(self, call: Invocation) -> CommandResult:
        spec = OptionSpec(_SYSTEMCTL.flags, _SYSTEMCTL.valued | frozenset(_SYSTEMCTL_VALUES), False,
                          _SYSTEMCTL.optional, True)
        parsed = parse(call.args, spec)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version", "-h"):
            return information(call)
        operation = parsed.operands[0] if parsed.operands else None
        if operation is None:
            return _result(call, _read("services"))
        name = operation.known
        if name is None:
            return _result(call, _change("service", "service", operation.text, reach=Reach.POSSIBLE))
        if name in _SYSTEMCTL_POWER:
            return CommandResult(effects=[Effect(Action.POWER, MachineTarget(_SYSTEMCTL_POWER[name]))],
                                 status=Status.UNKNOWN)
        if name in _SYSTEMCTL_QUERIES:
            return _result(call, _read("services"))
        if name in _SYSTEMCTL_CHANGES:
            if parsed.has("--dry-run"):
                return _result(call, _read("services"))
            units = parsed.operands[1:]
            scope = "user service" if parsed.has("--user") else "service"
            effects = [_change("service", scope, u.text) for u in units] or \
                [_change("service", scope, Text.literal(name))]
            return _result(call, *effects)
        return unmodeled_options(call, [f"systemctl {name}"])


_JOURNALCTL = OptionSpec.of("abefklqrxmNh", "unpogDMtSUIFIc", long_flags=(
    "--boot", "--follow", "--no-pager", "--pager-end", "--reverse", "--quiet", "--utc", "--disk-usage",
    "--list-boots", "--system", "--user", "--verify", "--rotate", "--flush", "--sync", "--relinquish-var",
    "--smart-relinquish-var", "--setup-keys", "--merge", "--no-hostname", "--no-full", "--full", "--all",
    "--catalog", "--dmesg", "--header", "--list-catalog", "--update-catalog", "--show-cursor", "--force",
    "--list-fields", "--list-namespaces", "--version", "--help", "--no-tail", "--truncate-newline", "--lines"),
    long_valued=("--unit", "--user-unit", "--since", "--until", "--priority", "--output", "--grep", "--identifier",
                 "--file", "--directory", "--root", "--image", "--vacuum-time", "--vacuum-size", "--vacuum-files",
                 "--cursor", "--after-cursor", "--cursor-file", "--namespace", "--facility", "--field",
                 "--output-fields", "--case-sensitive", "--interval", "--verify-key", "--machine", "--boot",
                 "--exclude-identifier", "--invocation"), gnu=False)


class Journalctl:
    """``journalctl``: reads the system logs; ``--vacuum-*``, ``--rotate``,
    ``--flush``, ``--sync``, ``--relinquish-var``, ``--setup-keys`` change
    the journal's storage. ``--file``/``--directory`` read what they name."""
    names = frozenset({"journalctl"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _JOURNALCTL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version", "-h"):
            return information(call)
        effects = [Effect(Action.READ, call.paths.target(v.text), recursive=name == "--directory")
                   for name in ("--file", "--directory") for v in parsed.options.get(name, []) if v is not None]
        changes = [n for n in parsed.options if n.startswith("--vacuum-") or n in (
            "--rotate", "--flush", "--sync", "--relinquish-var", "--smart-relinquish-var", "--setup-keys")]
        if changes:
            effects.append(_change("setting", "journal", Text.literal(" ".join(changes))))
        else:
            effects.append(_read("logs"))
        return _result(call, *effects)


_FDISK = OptionSpec.of("BclLnsuxhVbotCHSwW", "", long_flags=(
    "--protect-boot", "--list", "--list-details", "--noauto-pt", "--getsz", "--bytes", "--help", "--version"),
    long_valued=("--sector-size", "--output", "--type", "--cylinders", "--heads", "--sectors", "--wipe",
                 "--wipe-partitions"), long_optional=("--compatibility", "--color", "--units", "--lock"),
    short_optional="cLu", gnu=False)
_FDISK = OptionSpec(_FDISK.flags - {"-b", "-o", "-t", "-C", "-H", "-S", "-w", "-W"},
                    _FDISK.valued | frozenset({"-b", "-o", "-t", "-C", "-H", "-S", "-w", "-W"}), False,
                    _FDISK.optional, False, _FDISK.short_optional)


class Fdisk:
    """``fdisk -l [DEVICE...]`` lists partitions (reads the drives);
    ``fdisk DEVICE`` opens a dialog that may rewrite the partition table:
    a possible write of the drive."""
    names = frozenset({"fdisk"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _FDISK)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "-V", "--help", "--version"):
            return information(call)
        if parsed.has("-l", "--list", "-x", "--list-details", "-s", "--getsz"):
            reads = [Effect(Action.READ, call.paths.target(o.text)) for o in parsed.operands]
            return _result(call, *(reads or [_read("block devices")]))
        if len(parsed.operands) != 1:
            return broken(call, "bad usage")
        device = call.paths.target(parsed.operands[0].text)
        return _result(call, Effect(Action.READ, device), Effect(Action.WRITE, device, Value.opaque(
            TextKind.ANY, "a partition table"), reach=Reach.POSSIBLE))


_WIPEFS = OptionSpec.of("afJinpqhV", "oOt", long_flags=(
    "--all", "--force", "--json", "--noheadings", "--no-act", "--parsable", "--quiet", "--help", "--version"),
    long_valued=("--offset", "--output", "--types"), long_optional=("--backup", "--lock"), short_optional="b",
    gnu=False)


class Wipefs:
    """``wipefs DEVICE`` lists filesystem signatures (reads the drive);
    ``-a``/``-o`` erase them (writes it), unless ``-n``."""
    names = frozenset({"wipefs"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _WIPEFS)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "-V", "--help", "--version"):
            return information(call)
        if not parsed.operands:
            return broken(call, "no device specified")
        effects = []
        erase = parsed.has("-a", "--all", "-o", "--offset") and not parsed.has("-n", "--no-act")
        for operand in parsed.operands:
            device = call.paths.target(operand.text)
            effects.append(Effect(Action.READ, device))
            if erase:
                effects.append(Effect(Action.WRITE, device, Value.opaque(TextKind.ANY, "erased signatures")))
        return _result(call, *effects)


_NVIDIA_CHANGES = {"-pm", "--persistence-mode", "-pl", "--power-limit", "-ac", "--applications-clocks", "-rac",
                   "--reset-applications-clocks", "-c", "--compute-mode", "-lgc", "--lock-gpu-clocks", "-rgc",
                   "--reset-gpu-clocks", "-lmc", "--lock-memory-clocks", "-rmc", "--reset-memory-clocks", "-r",
                   "--gpu-reset", "-e", "--ecc-config", "-p", "--reset-ecc-errors", "-am", "--accounting-mode",
                   "-caa", "--clear-accounted-apps", "-mig", "--multi-instance-gpu"}


class NvidiaSmi:
    """``nvidia-smi``: reports the GPUs; persistence mode, power limit,
    clocks, compute mode, ECC and resets change them; ``-f FILE`` writes."""
    names = frozenset({"nvidia-smi"})

    def run(self, call: Invocation) -> CommandResult:
        words = [a.known for a in call.args]
        if any(w in ("-h", "--help", "--version") for w in words):
            return information(call)
        effects = []
        for index, word in enumerate(words):
            name = (word or "").split("=", 1)[0]
            if name in _NVIDIA_CHANGES:
                effects.append(_change("setting", "GPU", Text.literal(name)))
            if name in ("-f", "--filename"):
                value = Text.literal(word.split("=", 1)[1]) if word and "=" in word else (
                    call.args[index + 1].text if index + 1 < len(call.args) else None)
                if value is not None:
                    effects.append(Effect(Action.WRITE, call.paths.target(value), Value.opaque(TextKind.ANY,
                                                                                               "GPU report")))
        return _result(call, *(effects or [_read("hardware")]))


class WindowsNvidiaSmi(NvidiaSmi):
    """``nvidia-smi.exe``: the same program on Windows."""
    platform = "windows"


class Javap:
    """``javap CLASS...``: prints class files; reads the ones named by path."""
    names = frozenset({"javap"})
    platform = "posix"
    _VALUED = {"-classpath", "-cp", "--class-path", "--module-path", "--module", "-bootclasspath", "-m",
               "--system", "--upgrade-module-path", "--multi-release"}

    def run(self, call: Invocation) -> CommandResult:
        effects = []
        skip = False
        for arg in call.args:
            word = arg.known
            if skip:
                skip = False
                continue
            if word in ("-help", "--help", "-?", "-version", "--version"):
                return information(call)
            if word is not None and word.startswith("-"):
                skip = word in self._VALUED
                continue
            if word is None or word.endswith(".class") or "/" in word or "\\" in word:
                effects.append(Effect(Action.READ, call.paths.target(arg.text)))
        return CommandResult(effects=effects, stdout=Value.opaque(TextKind.ANY, "class description"))


class WindowsJavap(Javap):
    platform = "windows"
