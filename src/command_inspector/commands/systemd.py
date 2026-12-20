"""systemd's control programs that report on the machine or change one of
its settings: ``coredumpctl``, ``hostnamectl``, ``timedatectl``,
``localectl``, ``loginctl``, and ``udevadm``.

Each takes a verb. A verb that reports is a READ of a
:class:`~..core.targets.SystemTarget` (system.read); a verb that sets
something is a CONFIGURE (system.settings-change, or the rule its ``kind``
names). A verb the model does not know is an unknown option, like an
option it does not know: ``-H HOST`` and ``-M MACHINE`` (another machine)
are left out on purpose.
"""
from __future__ import annotations

from ..core.effects import Action, Effect, Reach
from ..core.state import Status
from ..core.targets import MachineTarget, SystemTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, broken, information, unmodeled_options
from .options import OptionSpec, Parsed, parse


def _result(call: Invocation, *effects: Effect) -> CommandResult:
    return CommandResult(effects=list(effects), stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                         stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)


def _read(subject: str) -> Effect:
    return Effect(Action.READ, SystemTarget(subject))


def _change(subject: str, detail: Text | None, kind: str = "setting") -> Effect:
    return Effect(Action.CONFIGURE, SystemTarget(subject, detail, kind))


def _spec(flags: tuple[str, ...], valued: tuple[str, ...] = (), *, short: str = "", short_valued: str = "",
          optional: tuple[str, ...] = ()) -> OptionSpec:
    return OptionSpec.of(short + "h", short_valued, long_flags=flags, long_valued=valued, long_optional=optional,
                         gnu=False)


_COMMON = ("--help", "--version", "--no-pager", "--no-legend", "--no-ask-password")


def _verb(call: Invocation, spec: OptionSpec) -> tuple[Parsed, str | None, list[Arg]] | CommandResult:
    """The parsed line, its verb (None when not written) and the verb's
    arguments; or the result for --help and unknown options."""
    parsed = parse(call.args, spec)
    if parsed.unknown:
        return unmodeled_options(call, parsed.unknown)
    if parsed.has("-h", "--help", "--version"):
        return information(call)
    if not parsed.operands:
        return parsed, None, []
    return parsed, parsed.operands[0].known, parsed.operands[1:]


def _verb_unresolved(call: Invocation, parsed: Parsed, subject: str) -> CommandResult:
    """A verb whose text is not known: it may report or change."""
    verb = parsed.operands[0]
    return _result(call, Effect(Action.CONFIGURE, SystemTarget(subject, verb.text), reach=Reach.POSSIBLE))


# coredumpctl ------------------------------------------------------------------------------------

_COREDUMPCTL = _spec(_COMMON + ("--reverse", "--quiet", "--all"),
                     ("--since", "--until", "--field", "--output", "--file", "--directory", "--root", "--image"),
                     short="1rq", short_valued="SUFoDn", optional=("--json",))


class Coredumpctl:
    """``coredumpctl [list|info|dump|debug] [MATCH...]``: the crash dumps
    systemd keeps: listing them and dumping one read them (the memory of the
    crashed process); ``-o FILE`` writes the dump to FILE; ``--file`` and
    ``-D`` read the journal they name. ``debug``'s ``--debugger`` and
    ``-A`` (a program to run) are left out."""
    names = frozenset({"coredumpctl"})

    def run(self, call: Invocation) -> CommandResult:
        found = _verb(call, _COREDUMPCTL)
        if isinstance(found, CommandResult):
            return found
        parsed, verb, _ = found
        if parsed.operands and verb is None:
            return _verb_unresolved(call, parsed, "crash dumps")
        verb = verb or "list"
        if verb not in ("list", "info", "dump", "debug", "gdb"):
            return unmodeled_options(call, [f"coredumpctl {verb}"])
        effects = [Effect(Action.READ, call.paths.target(v.text), recursive=name in ("-D", "--directory"))
                   for name in ("--file", "-D", "--directory") for v in parsed.options.get(name, []) if v is not None]
        effects.append(_read("crash dumps"))
        output = parsed.value("-o", "--output")
        if output is not None and verb == "dump":
            effects.append(Effect(Action.WRITE, call.paths.target(output.text),
                                  Value.opaque(TextKind.ANY, "a crash dump")))
        return _result(call, *effects)


# hostnamectl, timedatectl, localectl -----------------------------------------------------------

_HOSTNAMECTL = _spec(_COMMON + ("--transient", "--static", "--pretty"), optional=("--json",))
_HOSTNAME_FIELDS = {"hostname": "hostname", "set-hostname": "hostname", "icon-name": "machine information",
                    "set-icon-name": "machine information", "chassis": "machine information",
                    "set-chassis": "machine information", "deployment": "machine information",
                    "set-deployment": "machine information", "location": "machine information",
                    "set-location": "machine information"}


class Hostnamectl:
    """``hostnamectl [status | hostname [NAME] | icon-name|chassis|
    deployment|location [VALUE]]``: report the host's names; with a value,
    set it (``set-*`` are the old spellings)."""
    names = frozenset({"hostnamectl"})

    def run(self, call: Invocation) -> CommandResult:
        found = _verb(call, _HOSTNAMECTL)
        if isinstance(found, CommandResult):
            return found
        parsed, verb, args = found
        if parsed.operands and verb is None:
            return _verb_unresolved(call, parsed, "hostname")
        if verb in (None, "status"):
            return _result(call, _read("hostname"))
        if verb not in _HOSTNAME_FIELDS:
            return unmodeled_options(call, [f"hostnamectl {verb}"])
        subject = _HOSTNAME_FIELDS[verb]
        if not args:
            if verb.startswith("set-"):
                return broken(call, "too few arguments")
            return _result(call, _read(subject))
        detail = args[0].text if subject == "hostname" else Text.literal(verb.removeprefix("set-"))
        return _result(call, _change(subject, detail))


_TIMEDATECTL = _spec(_COMMON + ("--adjust-system-clock", "--all", "--value", "--monitor"), ("--property",),
                     short="a", short_valued="p")
_TIME_READS = {"status", "show", "show-timesync", "timesync-status", "list-timezones"}
_TIME_CHANGES = {"set-time": "clock", "set-timezone": "time zone", "set-local-rtc": "clock",
                 "set-ntp": "clock synchronization", "ntp-servers": "clock synchronization",
                 "revert": "clock synchronization"}


class Timedatectl:
    """``timedatectl [status|show|list-timezones|set-time TIME|
    set-timezone ZONE|set-local-rtc BOOL|set-ntp BOOL]``: report the clock
    and its settings, or change them."""
    names = frozenset({"timedatectl"})

    def run(self, call: Invocation) -> CommandResult:
        found = _verb(call, _TIMEDATECTL)
        if isinstance(found, CommandResult):
            return found
        parsed, verb, args = found
        if parsed.operands and verb is None:
            return _verb_unresolved(call, parsed, "clock")
        if verb is None or verb in _TIME_READS:
            return _result(call, _read("clock"))
        if verb not in _TIME_CHANGES:
            return unmodeled_options(call, [f"timedatectl {verb}"])
        if not args and verb != "revert":
            return broken(call, "too few arguments")
        return _result(call, _change(_TIME_CHANGES[verb], args[0].text if args else Text.literal(verb)))


_LOCALECTL = _spec(_COMMON + ("--no-convert",))
_LOCALE_READS = {"status", "list-locales", "list-keymaps", "list-x11-keymap-models", "list-x11-keymap-layouts",
                 "list-x11-keymap-variants", "list-x11-keymap-options"}
_LOCALE_CHANGES = {"set-locale": "locale", "set-keymap": "keyboard layout", "set-x11-keymap": "keyboard layout"}


class Localectl:
    """``localectl [status|list-*|set-locale|set-keymap|set-x11-keymap]``:
    report the system locale and keyboard layout, or change them."""
    names = frozenset({"localectl"})

    def run(self, call: Invocation) -> CommandResult:
        found = _verb(call, _LOCALECTL)
        if isinstance(found, CommandResult):
            return found
        parsed, verb, args = found
        if parsed.operands and verb is None:
            return _verb_unresolved(call, parsed, "locale")
        if verb is None or verb in _LOCALE_READS:
            return _result(call, _read("locale"))
        if verb not in _LOCALE_CHANGES:
            return unmodeled_options(call, [f"localectl {verb}"])
        if not args:
            return broken(call, "too few arguments")
        return _result(call, _change(_LOCALE_CHANGES[verb], args[0].text))


# loginctl ---------------------------------------------------------------------------------------

_LOGINCTL = _spec(_COMMON + ("--all", "--value", "--full"), ("--property", "--kill-whom", "--signal",
                                                                        "--output", "--lines"),
                  short="al", short_valued="psno")
_LOGIN_READS = {"list-sessions", "session-status", "show-session", "list-users", "user-status", "show-user",
                "list-seats", "seat-status", "show-seat"}
_LOGIN_ENDS = {"terminate-session", "kill-session", "terminate-user", "kill-user", "terminate-seat"}
_LOGIN_SETTINGS = {"lock-session", "unlock-session", "lock-sessions", "unlock-sessions", "activate",
                   "attach", "flush-devices"}


class Loginctl:
    """``loginctl VERB``: list and show sessions, users and seats (reads);
    end sessions (terminate-*, kill-*: a logoff); lock or unlock them;
    ``enable-linger``/``disable-linger`` decide whether a user's services
    run without a login (system.service-change)."""
    names = frozenset({"loginctl"})

    def run(self, call: Invocation) -> CommandResult:
        found = _verb(call, _LOGINCTL)
        if isinstance(found, CommandResult):
            return found
        parsed, verb, args = found
        if parsed.operands and verb is None:
            return _verb_unresolved(call, parsed, "sessions")
        if verb is None or verb in _LOGIN_READS:
            return _result(call, _read("sessions"))
        if verb in _LOGIN_ENDS:
            if not args:
                return broken(call, "too few arguments")
            return _result(call, *(Effect(Action.POWER, MachineTarget("logoff")) for _ in args[:1]))
        if verb in _LOGIN_SETTINGS:
            return _result(call, _change("sessions", Text.literal(verb)))
        if verb in ("enable-linger", "disable-linger"):
            users = [a.text for a in args] or [Text.literal("the current user")]
            return _result(call, *(_change("user services", u, "service") for u in users))
        return unmodeled_options(call, [f"loginctl {verb}"])


# udevadm ----------------------------------------------------------------------------------------

_UDEV_READS = {"info", "monitor", "test", "test-builtin", "verify", "cat", "settle", "wait"}


class Udevadm:
    """``udevadm info|monitor|test|cat|settle|wait ...`` report on devices;
    ``trigger`` replays device events (unless ``-n``), ``control`` changes
    the udev daemon, ``hwdb --update`` rebuilds the hardware database."""
    names = frozenset({"udevadm"})

    def run(self, call: Invocation) -> CommandResult:
        words = [a.known for a in call.args]
        if not words or words[0] in ("-h", "--help", "-V", "--version"):
            return information(call)
        verb, rest = words[0], words[1:]
        if verb is None:
            return _result(call, Effect(Action.CONFIGURE, SystemTarget("devices", call.args[0].text),
                                        reach=Reach.POSSIBLE))
        if any(w in ("-h", "--help") for w in rest):
            return information(call)
        if verb in _UDEV_READS:
            return _result(call, _read("devices"))
        if verb == "trigger":
            if any(w in ("-n", "--dry-run") for w in rest):
                return _result(call, _read("devices"))
            return _result(call, _change("devices", Text.literal("udevadm trigger")))
        if verb == "control":
            return _result(call, _change("devices", Text.literal("udev daemon")))
        if verb == "hwdb":
            if any(w in ("-u", "--update") for w in rest):
                return _result(call, _change("devices", Text.literal("hardware database")))
            return _result(call, _read("devices"))
        return unmodeled_options(call, [f"udevadm {verb}"])


MODELS = [Coredumpctl(), Hostnamectl(), Timedatectl(), Localectl(), Loginctl(), Udevadm()]
