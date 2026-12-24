"""Android's package, settings and app-ops services, as the device shell runs
them: ``pm``, ``settings`` and ``appops``; and the programs that report on
the device or change its state: ``dumpsys``, ``getprop``, ``setprop`` and
``logcat``; ``am`` and ``monkey``, which start and stop apps; and ``cmd SERVICE COMMAND``, which reaches the same services
(``cmd package`` is ``pm``). Windows has a program of that name too: the
cmd shell; this model is the POSIX (Android) one.

What they change is a CONFIGURE effect on an :class:`AndroidTarget` whose
``kind`` names the rule (android.*); what they only report is a READ
(android.settings-read). A setting's change is judged by the rule, with the
policy's ``android`` lists: the model records the key and the new value.
Android users (``pm create-user``, ``remove-user``) are accounts
(system.account-change). APK files ``pm install`` names are read.

Forms the model does not know stay unknown options; an unresolved
subcommand is a possible change.
"""
from __future__ import annotations

from dataclasses import replace

from ..core.effects import Action, Effect, Reach
from ..core.state import Status
from ..core.targets import AndroidTarget, SystemTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, broken, information, unmodeled_options
from .options import OptionSpec, parse


def _change(kind: str, subject: str, name: Arg | Text | None = None, *, app: Arg | Text | None = None,
            value: Arg | Text | None = None, namespace: str | None = None, user: Arg | None = None,
            reach: Reach = Reach.CERTAIN) -> Effect:
    return Effect(Action.CONFIGURE, _target(kind, subject, name, app, value, namespace, user), reach=reach)


def _read(subject: str, name: Arg | None = None, *, app: Arg | None = None, namespace: str | None = None,
          user: Arg | None = None) -> Effect:
    return Effect(Action.READ, _target("read", subject, name, app, None, namespace, user))


def _target(kind, subject, name, app, value, namespace, user) -> AndroidTarget:
    def text(item):
        return item.text if isinstance(item, Arg) else item
    return AndroidTarget(kind, subject, text(name), text(app), text(value), namespace, text(user))


def _result(call: Invocation, *effects: Effect) -> CommandResult:
    return CommandResult(effects=list(effects), stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                         stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)


def _spec(flags: tuple[str, ...] = (), valued: tuple[str, ...] = ()) -> OptionSpec:
    return OptionSpec(frozenset(flags), frozenset(valued), False, frozenset(), False)


_HELP = frozenset({"help", "-h", "--help"})


# pm ---------------------------------------------------------------------------------------------

_INSTALL = _spec(
    ("-r", "-t", "-d", "-g", "-f", "-l", "-s", "-R", "--dont-kill", "--full", "--instant", "--instantapp",
     "--ephemeral", "--preload", "--apex", "--staged", "--force-non-staged", "--enable-rollback",
     "--force-queryable", "--restrict-permissions", "--wait", "--no-wait", "--skip-verification", "--skip-enable",
     "--bypass-low-target-sdk-block", "--ignore-dexopt-profile", "--update-ownership", "--multi-package"),
    ("-i", "-p", "-S", "--user", "--install-reason", "--originating-uri", "--referrer", "--abi", "--pkg",
     "--force-uuid", "--staged-ready-timeout", "--install-location", "--package-source", "--rollback-impact"))
_USER = _spec((), ("--user",))
_UNINSTALL = _spec(("-k",), ("--user", "--versionCode"))
_CLEAR = _spec(("--cache-only",), ("--user",))
_PERMISSION = _spec(("--all-permissions",), ("--user",))
_RESET_PERMISSIONS = _spec((), ("--user", "-p"))

_PM_READS = {
    "path": "app path", "dump": "app state", "has-feature": "device features",
    "resolve-activity": "app components", "query-activities": "app components", "query-services": "app components",
    "query-receivers": "app components", "get-install-location": "install location", "get-max-users": "users",
    "get-max-running-users": "users", "get-app-links": "app links", "get-privapp-permissions": "app permissions",
    "get-privapp-deny-permissions": "app permissions", "get-oem-permissions": "app permissions",
    "get-harmful-app-warning": "app warnings", "get-instantapp-resolver": "instant apps",
    "get-moduleinfo": "system modules",
}
_PM_LISTS = {"packages": "installed apps", "permissions": "permissions", "permission-groups": "permissions",
             "features": "device features", "libraries": "shared libraries", "instrumentation": "app components",
             "users": "users", "staged-sessions": "install sessions"}
# Changes judged as android.settings-change: what the subject is.
_PM_CHANGES = {
    "set-install-location": "install location", "set-app-links": "app links",
    "set-app-links-user-selection": "app links", "set-app-links-allowed": "app links",
    "verify-app-links": "app links", "reset-app-links": "app links", "set-home-activity": "home app",
    "set-installer": "app installer", "set-harmful-app-warning": "app warnings",
    "set-distracting-restriction": "app restrictions", "trim-caches": "app caches", "compile": "compiled code",
    "force-dex-opt": "compiled code", "bg-dexopt-job": "compiled code", "delete-dexopt": "compiled code",
    "reconcile-secondary-dex-files": "compiled code", "dump-profiles": "app profiles",
    "snapshot-profile": "app profiles", "set-silent-updates-policy": "app updates",
    "set-permission-flags": "permission flags", "clear-permission-flags": "permission flags",
    "move-package": "app storage", "move-primary-storage": "app storage",
    "install-abandon": "install session", "install-destroy": "install session",
    "install-add-session": "install session", "install-remove": "install session",
}
_PM_DISABLE = {"disable", "disable-user", "disable-until-used", "hide", "suspend"}
_PM_ENABLE = {"enable", "unhide", "unsuspend", "default-state"}
_PM_USERS = {"create-user", "remove-user", "remove-user-when-possible", "mark-guest-for-deletion", "rename-user"}


class Pm:
    """``pm SUBCOMMAND ...``, Android's package manager: install, uninstall,
    disable, clear and grant change apps; list, path, dump report."""
    names = frozenset({"pm"})

    def run(self, call: Invocation) -> CommandResult:
        if not call.args or (call.args[0].known or "") in _HELP:
            return information(call)
        first, rest = call.args[0], call.args[1:]
        sub = first.known
        if sub is None:
            return _result(call, _change("change", "apps", first, reach=Reach.POSSIBLE))
        if sub == "list":
            what = rest[0].known if rest else None
            subject = _PM_LISTS.get(what or "", "package manager lists") if what is not None else "package manager lists"
            return _result(call, _read(subject, user=_user(rest)))
        if sub in _PM_READS:
            operands = [a for a in rest if not (a.known or "").startswith("-")]
            return _result(call, _read(_PM_READS[sub], operands[0] if sub in ("path", "dump") and operands else None,
                                       user=_user(rest)))
        if sub in _PM_CHANGES:
            operands = [a for a in rest if not (a.known or "").startswith("-")]
            return _result(call, _change("change", _PM_CHANGES[sub], operands[0] if operands else None,
                                         user=_user(rest)))
        handler = getattr(self, "_" + sub.replace("-", "_"), None)
        if sub in _PM_DISABLE or sub in _PM_ENABLE:
            return self._enablement(call, sub, rest)
        if sub in _PM_USERS:
            operands = [a for a in rest if not (a.known or "").startswith("-")]
            detail = operands[0].text if operands else Text.literal(sub)
            return _result(call, Effect(Action.CONFIGURE, SystemTarget("Android users", detail, "account")))
        if handler is None:
            return unmodeled_options(call, [f"pm {sub}"])
        return handler(call, rest)

    @staticmethod
    def _install(call: Invocation, rest, subject: str = "app from") -> CommandResult:
        parsed = parse(rest, _INSTALL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        user = parsed.value("--user")
        files = [a for a in parsed.operands if a.known != "-"]
        if not parsed.operands and not parsed.has("-S"):
            return broken(call, "no package file given")
        effects = [Effect(Action.READ, call.paths.target(a.text)) for a in files]
        name = files[0] if files else Text.literal("the input")
        effects.append(_change("install", subject, name, user=user))
        if parsed.has("-g"):
            effects.append(_change("permission", "all runtime permissions", app=files[0] if files else None,
                                   value=Text.literal("granted"), user=user))
        return _result(call, *effects)

    def _install_multiple(self, call, rest):
        return self._install(call, rest)

    def _install_streaming(self, call, rest):
        return self._install(call, rest)

    def _install_incremental(self, call, rest):
        return self._install(call, rest)

    @staticmethod
    def _install_create(call, rest):
        parsed = parse(rest, _INSTALL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        effects = [_change("install", "app (install session)", user=parsed.value("--user"))]
        if parsed.has("-g"):
            effects.append(_change("permission", "all runtime permissions of the installed app", value=Text.literal("granted"),
                                   user=parsed.value("--user")))
        return _result(call, *effects)

    @staticmethod
    def _install_write(call, rest):
        parsed = parse(rest, _spec((), ("-S",)))
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if len(parsed.operands) < 2:
            return broken(call, "install-write needs a session and a name")
        files = [a for a in parsed.operands[2:3] if a.known != "-"]
        return _result(call, *[Effect(Action.READ, call.paths.target(a.text)) for a in files])

    @staticmethod
    def _install_commit(call, rest):
        if not rest:
            return broken(call, "install-commit needs a session")
        return _result(call, _change("install", "app from install session", rest[0]))

    @staticmethod
    def _install_existing(call, rest):
        parsed = parse(rest, _spec(("--instant", "--full", "--wait", "--restrict-permissions"), ("--user",)))
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if not parsed.operands:
            return broken(call, "no package given")
        return _result(call, *[_change("install", "app", a, user=parsed.value("--user")) for a in parsed.operands])

    @staticmethod
    def _uninstall(call, rest):
        parsed = parse(rest, _UNINSTALL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if not parsed.operands:
            return broken(call, "no package given")
        keep = Text.literal("-k") if parsed.has("-k") else None
        return _result(call, _change("uninstall", "app", parsed.operands[0], value=keep, user=parsed.value("--user")))

    @staticmethod
    def _uninstall_system_updates(call, rest):
        operands = [a for a in rest if not (a.known or "").startswith("-")]
        if operands:
            return _result(call, _change("uninstall", "updates of", operands[0], user=_user(rest)))
        return _result(call, _change("uninstall", "updates of every system app", user=_user(rest)))

    @staticmethod
    def _clear(call, rest):
        parsed = parse(rest, _CLEAR)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if not parsed.operands:
            return broken(call, "no package given")
        if parsed.has("--cache-only"):
            return _result(call, _change("change", "cache of", parsed.operands[0], user=parsed.value("--user")))
        return _result(call, _change("clear", "data of", parsed.operands[0], user=parsed.value("--user")))

    @staticmethod
    def _enablement(call, sub, rest):
        spec = _spec(("-r",), ("--user", "--dialogMessage")) if sub in ("suspend", "unsuspend") else _USER
        parsed = parse(rest, spec)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if not parsed.operands:
            return broken(call, "no package or component given")
        kind = "disable" if sub in _PM_DISABLE else "change"
        subject = "app (enabled state)" if sub == "enable" or sub == "default-state" else \
            "app (hidden state)" if sub == "unhide" else "app (suspended state)" if sub == "unsuspend" else "app"
        return _result(call, *[_change(kind, subject, a, user=parsed.value("--user")) for a in parsed.operands])

    @staticmethod
    def _permissions(call, rest, state):
        parsed = parse(rest, _PERMISSION)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if not parsed.operands:
            return broken(call, "no package given")
        app, permissions = parsed.operands[0], parsed.operands[1:]
        user, value = parsed.value("--user"), Text.literal(state)
        if parsed.has("--all-permissions"):
            return _result(call, _change("permission", "all runtime permissions", app=app, value=value, user=user))
        if not permissions:
            return broken(call, "no permission given")
        return _result(call, *[_change("permission", "permission", p, app=app, value=value, user=user)
                               for p in permissions])

    def _grant(self, call, rest):
        return self._permissions(call, rest, "granted")

    def _revoke(self, call, rest):
        return self._permissions(call, rest, "revoked")

    @staticmethod
    def _reset_permissions(call, rest):
        parsed = parse(rest, _RESET_PERMISSIONS)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        app = parsed.value("-p")
        subject = "runtime permissions" if app is not None else "runtime permissions of every app"
        return _result(call, _change("permission", subject, app=app, value=Text.literal("default"),
                                     user=parsed.value("--user")))

    @staticmethod
    def _set_permission_enforced(call, rest):
        if len(rest) < 2:
            return broken(call, "set-permission-enforced needs a permission and true or false")
        return _result(call, _change("security", "permission enforcement", rest[0], value=rest[1]))

    @staticmethod
    def _set_user_restriction(call, rest):
        parsed = parse(rest, _USER)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if len(parsed.operands) < 2:
            return broken(call, "set-user-restriction needs a restriction and a value")
        return _result(call, _change("security", "user restriction", parsed.operands[0], value=parsed.operands[1],
                                     user=parsed.value("--user")))


def _user(args) -> Arg | None:
    """The value of ``--user`` among ``args``, for subcommands whose other
    options do not matter."""
    for index, arg in enumerate(args[:-1]):
        if arg.known == "--user":
            return args[index + 1]
    return None


# settings ---------------------------------------------------------------------------------------

_NAMESPACES = frozenset({"system", "secure", "global"})


class Settings:
    """``settings [--user U] get|put|delete|list|reset NAMESPACE ...``:
    Android's system, secure and global settings. A put or delete is judged
    by the policy's android lists (a special permission, a protection, or
    any other setting)."""
    names = frozenset({"settings"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        user = None
        while args and (args[0].known or "").startswith("-") and args[0].known not in _HELP:
            if args[0].known == "--user" and len(args) > 1:
                user, args = args[1], args[2:]
                continue
            return unmodeled_options(call, [args[0].known or "?"])
        if not args or (args[0].known or "") in _HELP:
            return information(call)
        verb, rest = args[0].known, args[1:]
        if verb is None:
            return _result(call, _change("setting", "setting", None, user=user, reach=Reach.POSSIBLE))
        if verb not in ("get", "put", "delete", "list", "reset"):
            return unmodeled_options(call, [f"settings {verb}"])
        if not rest:
            return broken(call, "no namespace given")
        space = rest[0].known
        if space is not None and space not in _NAMESPACES:
            return broken(call, f"invalid namespace {space}")
        namespace = space if space is not None else rest[0].describe()
        if verb == "list":
            return _result(call, _read("settings", namespace=namespace, user=user))
        if verb == "reset":
            mode = rest[1] if len(rest) > 1 else None
            if mode is None:
                return broken(call, "reset needs a package or a mode")
            return _result(call, _change("change", "settings", mode, namespace=namespace, user=user))
        if len(rest) < 2:
            return broken(call, "no setting given")
        key = rest[1]
        if verb == "get":
            return _result(call, _read("setting", key, namespace=namespace, user=user))
        if verb == "delete":
            return _result(call, _change("setting", "setting", key, namespace=namespace, user=user))
        if len(rest) < 3:
            return broken(call, "no value given")
        return _result(call, _change("setting", "setting", key, value=rest[2], namespace=namespace, user=user))


# appops -----------------------------------------------------------------------------------------

_APPOPS = _spec(("--uid",), ("--user", "--attribution"))
# Modes by name, and by number (MODE_ALLOWED 0, IGNORED 1, ERRORED 2, DEFAULT 3, FOREGROUND 4).
_MODES = frozenset({"allow", "allowed", "ignore", "ignored", "deny", "denied", "errored", "default", "foreground",
                    "0", "1", "2", "3", "4"})


class Appops:
    """``appops set|get|query-op|reset|start|stop|write-settings|read-settings``:
    the app ops, Android's per-app permission switches (special ones too:
    SYSTEM_ALERT_WINDOW, MANAGE_EXTERNAL_STORAGE, REQUEST_INSTALL_PACKAGES)."""
    names = frozenset({"appops"})

    def run(self, call: Invocation) -> CommandResult:
        if not call.args or (call.args[0].known or "") in _HELP:
            return information(call)
        first = call.args[0]
        verb = first.known
        if verb is None:
            return _result(call, _change("change", "app ops", first, reach=Reach.POSSIBLE))
        if verb in ("write-settings", "read-settings"):
            return _result(call, _change("change", "app ops", Text.literal(verb)))
        if verb not in ("set", "get", "query-op", "reset", "start", "stop"):
            return unmodeled_options(call, [f"appops {verb}"])
        parsed = parse(call.args[1:], _APPOPS)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        operands, user = parsed.operands, parsed.value("--user")
        if verb == "reset":
            app = operands[0] if operands else None
            return _result(call, _change("permission", "app ops" if app is not None else "app ops of every app",
                                         app=app, value=Text.literal("default"), user=user))
        if verb == "query-op":
            return _result(call, _read("app ops", operands[0] if operands else None, user=user))
        if not operands:
            return broken(call, "no package given")
        app = operands[0]
        if verb == "get":
            return _result(call, _read("app ops", operands[1] if len(operands) > 1 else None, app=app, user=user))
        if len(operands) < 2:
            return broken(call, "no operation given")
        op = operands[1]
        if verb in ("start", "stop"):
            return _result(call, _change("change", "app op use", op, app=app, user=user))
        if len(operands) < 3:
            return broken(call, "no mode given")
        mode = operands[2].known
        mode = mode.casefold() if mode is not None else None
        if mode is not None and mode not in _MODES:
            return broken(call, f"invalid mode {operands[2].known}")
        return _result(call, _change("permission", "app op", op, app=app, value=operands[2], user=user))


# dumpsys ----------------------------------------------------------------------------------------

_DUMPSYS = _spec(("-l", "--help", "-h", "--pid", "--thread", "--proto", "--dump", "--clients", "--stability"),
                 ("-t", "-T", "--priority", "--skip"))
# Services whose dump reports whatever its arguments: they only select what to print.
_DUMPSYS_READS = frozenset({
    "activity", "package", "meminfo", "cpuinfo", "window", "input", "display", "power", "alarm", "jobscheduler",
    "location", "account", "usagestats", "wifi", "connectivity", "netstats", "notification", "telephony.registry",
    "audio", "media.audio_flinger", "media.audio_policy", "media.camera", "appops", "statusbar", "user",
    "diskstats", "thermalservice", "sensorservice", "bluetooth_manager", "dropbox", "uimode", "mount", "storaged",
    "iphonesubinfo", "phone", "isub", "carrier_config", "role", "permission", "device_policy", "vibrator_manager",
    "batteryproperties", "netpolicy", "network_management", "input_method", "accessibility", "clipboard",
    "media_session", "media_router", "overlay", "content", "settings", "webviewupdate", "shortcut", "backup",
    "devicestoragemonitor", "fingerprint", "face", "biometric", "trust", "lock_settings", "keystore", "gpu",
    "graphicsstats", "power_stats", "hardware_properties", "activity_task", "dbinfo", "wallpaper",
    "SurfaceFlinger",
})
_BATTERY_CHANGES = frozenset({"set", "unplug", "reset", "suspend_input"})
_DEVICEIDLE_READS = frozenset({"get", "help", "-h"})
_STATS_CHANGES = {"batterystats": frozenset({"--reset", "--reset-all", "--write", "--enable", "--disable",
                                             "--new-daily"}),
                  "procstats": frozenset({"--reset", "--clear", "--write", "--start-testing", "--stop-testing"})}
_STATS_READS = {"batterystats": frozenset({"--checkin", "-c", "--proto", "--history", "--history-start",
                                           "--charged", "--daily", "-h", "--help"}),
                "procstats": frozenset({"--checkin", "-c", "--csv", "--csv-screen", "--csv-proc", "--csv-mem",
                                        "--details", "--full-details", "--current", "--hours", "--last", "--active",
                                        "-a", "-h", "--help"})}


_STATS_SUBJECTS = {"batterystats": "battery statistics", "procstats": "process statistics"}


def _exemption(arg: Arg) -> Effect:
    """``deviceidle whitelist +PKG|-PKG``: adds or removes an app's
    exemption from battery optimization."""
    word = arg.known
    if word is not None and word[:1] in "+-" and len(word) > 1:
        return _change("change", "battery optimization exemption " + ("added" if word[0] == "+" else "removed"),
                       app=Text.literal(word[1:]))
    return _change("change", "battery optimization exemption", app=arg)


class Dumpsys:
    """``dumpsys [OPTIONS] [SERVICE [ARGS...]]``: prints the state of the
    device's system services (every one without SERVICE; ``-l`` lists
    them): android.settings-read. A service dump takes its own arguments,
    and a few change state: ``battery set|unplug|reset`` (fakes the battery
    state), ``deviceidle`` (forces Doze, edits the battery-optimization
    allow list), ``batterystats``/``procstats --reset|--write|--enable...``,
    ``gfxinfo PKG reset``, ``SurfaceFlinger --latency-clear``. Arguments of
    a service the model does not know are an unknown option."""
    names = frozenset({"dumpsys"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, OptionSpec(_DUMPSYS.flags, _DUMPSYS.valued, True, frozenset(), False))
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help"):
            return information(call)
        if parsed.has("-l") or not parsed.operands:
            return _result(call, _read("system services" if parsed.has("-l") else "every system service"))
        service, args = parsed.operands[0], parsed.operands[1:]
        name = service.known
        if name is None:
            return _result(call, _read("system service", service),
                           *([_change("change", "system service state", service, reach=Reach.POSSIBLE)]
                             if args else []))
        words = [a.known for a in args]
        reading = _result(call, _read("system service", service))
        if not args:
            return reading
        if name == "battery":
            verb = words[0]
            if verb in _BATTERY_CHANGES:
                detail = args[1] if verb == "set" and len(args) > 1 else args[0]
                return _result(call, _change("change", "battery state", detail,
                                             value=args[2] if verb == "set" and len(args) > 2 else None))
            if verb in ("-h", "--help", "-a"):
                return reading
        elif name == "deviceidle":
            verb = words[0]
            if verb in _DEVICEIDLE_READS or (verb in ("whitelist", "tempwhitelist", "except-idle-whitelist",
                                                      "sys-whitelist") and len(args) == 1):
                return reading
            if verb in ("whitelist", "except-idle-whitelist", "sys-whitelist", "tempwhitelist"):
                return _result(call, *(_exemption(a) for a in args[1:]))
            if verb is not None:
                return _result(call, _change("change", "device idle (Doze) state", args[0]))
        elif name in _STATS_CHANGES:
            changes = [a for a, w in zip(args, words) if w in _STATS_CHANGES[name]]
            unknown = [w for w in words if w is not None and w.startswith("-") and
                       w not in _STATS_CHANGES[name] | _STATS_READS[name]]
            if unknown:
                return unmodeled_options(call, [f"dumpsys {name} {w}" for w in unknown])
            if changes:
                return _result(call, *(_change("change", _STATS_SUBJECTS[name], a) for a in changes))
            return reading
        elif name == "gfxinfo":
            if "reset" in words:
                return _result(call, _change("change", "graphics statistics", Text.literal("reset"),
                                             app=args[0] if words[0] != "reset" else None))
            return reading
        elif name == "SurfaceFlinger" and "--latency-clear" in words:
            return _result(call, _change("change", "graphics statistics", Text.literal("--latency-clear")))
        elif name in _DUMPSYS_READS:
            return reading
        return unmodeled_options(call, [f"dumpsys {name} {words[0] if words[0] is not None else '?'}"])


# getprop, setprop -------------------------------------------------------------------------------

class Getprop:
    """``getprop [-T|-Z] [NAME [DEFAULT]]``: prints system properties."""
    names = frozenset({"getprop"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _spec(("-T", "-Z", "-h", "--help")))
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help"):
            return information(call)
        if not parsed.operands:
            return _result(call, _read("system properties"))
        return _result(call, _read("system property", parsed.operands[0]))


_CONTROL_PROPERTIES = {"ctl.start": "starts", "ctl.stop": "stops", "ctl.restart": "restarts"}


class Setprop:
    """``setprop NAME VALUE``: sets a system property, judged like a
    setting by the policy's android lists (``service.adb.tcp.port`` turns on
    wireless debugging). ``ctl.start|stop|restart SERVICE`` controls an init
    service instead (system.service-change)."""
    names = frozenset({"setprop"})

    def run(self, call: Invocation) -> CommandResult:
        if any(a.known in ("-h", "--help") for a in call.args):
            return information(call)
        if len(call.args) != 2:
            return broken(call, "usage: setprop NAME VALUE")
        name, value = call.args
        if name.known in _CONTROL_PROPERTIES:
            return _result(call, Effect(Action.CONFIGURE, SystemTarget("init service", value.text, "service")))
        return _result(call, _change("setting", "system property", name, value=value))


# logcat -----------------------------------------------------------------------------------------

_LOGCAT = OptionSpec(
    frozenset({"-s", "-D", "--dividers", "-c", "--clear", "-d", "-g", "-L", "--last", "-B", "--binary", "-S",
               "--statistics", "-p", "--print", "--wrap", "-h", "--help", "-q", "--uid"}),
    frozenset({"-f", "--file", "-r", "--rotate-kbytes", "-n", "--rotate-count", "-v", "--format", "-e", "--regex",
               "-m", "--max-count", "-t", "-T", "-G", "-b", "--buffer", "-P", "--pid", "--id"}),
    False, frozenset({"--buffer-size", "--prune"}), False)


class Logcat:
    """``logcat [OPTIONS] [TAG:PRIORITY...]``: prints the device logs
    (system.read); ``-c`` clears them (system.event-log-clear, as ``adb
    logcat -c``); ``-f FILE`` writes them to FILE; ``-G SIZE`` and ``-P
    LIST`` change the log buffers."""
    names = frozenset({"logcat"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _LOGCAT)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help"):
            return information(call)
        if parsed.has("-c", "--clear"):
            return _result(call, Effect(Action.CONFIGURE, SystemTarget("logs", None, "eventlog")))
        effects = [Effect(Action.READ, SystemTarget("logs"))]
        for name in ("-f", "--file"):
            for value in parsed.options.get(name, []):
                if value is not None:
                    effects.append(Effect(Action.WRITE, call.paths.target(value.text),
                                          Value.opaque(TextKind.ANY, "device logs")))
        size = parsed.value("-G", "--buffer-size")
        prune = parsed.value("-P", "--prune")
        if size is not None or prune is not None:
            effects.append(Effect(Action.CONFIGURE, SystemTarget(
                "logs", Text.literal("buffer size" if size is not None else "prune list"))))
        return _result(call, *effects)


# cmd --------------------------------------------------------------------------------------------

_WIFI_READS = frozenset({"status", "list-networks", "list-scan-results", "list-suggestions", "get-country-code",
                         "is-verbose-logging", "network-requests", "list-requests", "get-softap-supported-features",
                         "get-ipreach-disconnect", "get-overlay-config-values"})
_WIFI_CHANGES = {"set-wifi-enabled": "wifi", "connect-network": "wifi network", "add-network": "saved wifi networks",
                 "forget-network": "saved wifi networks", "add-suggestion": "wifi suggestions",
                 "remove-suggestion": "wifi suggestions", "remove-all-suggestions": "wifi suggestions",
                 "start-scan": "wifi scan", "set-scan-always-available": "wifi scanning",
                 "start-softap": "wifi hotspot", "stop-softap": "wifi hotspot", "set-verbose-logging": "wifi logging",
                 "force-country-code": "wifi country code", "set-country-code": "wifi country code",
                 "disconnect": "wifi network", "reconnect": "wifi network", "set-connected-score": "wifi network"}
_BLUETOOTH = {"enable": "bluetooth", "disable": "bluetooth"}


# am, monkey -------------------------------------------------------------------------------------

# Intent options: those with one value, and the extras with a key and a value.
_INTENT_ONE = {"-a", "-d", "-t", "-c", "-n", "-f", "-p", "-i", "--esn", "--user", "-P", "-R", "--start-profiler",
               "--sampling", "--attach-agent", "--attach-agent-bind", "--receiver-permission", "--display",
               "--windowingMode", "--activityType", "--task", "--selector", "--abi"}
_INTENT_TWO = {"-e", "--es", "--ez", "--ei", "--el", "--ef", "--ed", "--eu", "--ecn", "--eia", "--eial", "--ela",
               "--elal", "--efa", "--efal", "--eda", "--edal", "--esa", "--esal", "--ezl"}
_INTENT_FLAGS = {"-W", "-S", "-D", "-N", "-r", "-w", "-m", "--streaming", "--track-allocation", "--no-window-animation",
                 "--no-hidden-api-checks", "--no-test-api-access", "--no-isolated-storage", "--no-restart",
                 "--grant-read-uri-permission", "--grant-write-uri-permission", "--grant-persistable-uri-permission",
                 "--grant-prefix-uri-permission", "--debug-log-resolution", "--exclude-stopped-packages",
                 "--include-stopped-packages", "--activity-brought-to-front", "--activity-clear-top",
                 "--activity-clear-when-task-reset", "--activity-exclude-from-recents", "--activity-launched-from-history",
                 "--activity-multiple-task", "--activity-no-animation", "--activity-no-history",
                 "--activity-no-user-action", "--activity-previous-is-top", "--activity-reorder-to-front",
                 "--activity-reset-task-if-needed", "--activity-single-top", "--activity-clear-task",
                 "--activity-task-on-home", "--activity-match-external", "--receiver-registered-only",
                 "--receiver-replace-pending", "--receiver-foreground", "--receiver-no-abort",
                 "--receiver-include-background", "--async", "--allow-background-activity-starts", "--wait",
                 "--suspend", "--dismiss-keyguard", "--lock-task"}
_AM_START = {"start": "app", "start-activity": "app", "startservice": "service of", "start-service": "service of",
             "start-foreground-service": "service of", "startforegroundservice": "service of",
             "broadcast": "broadcast to", "instrument": "instrumentation of"}
_AM_STOP = {"force-stop": "app", "stop-app": "app", "kill": "background processes of", "stopservice": "service of",
            "stop-service": "service of", "crash": "app (crash)"}
_AM_READS = {"get-config", "get-current-user", "get-standby-bucket", "get-inactive", "get-uid-state", "stack", "task",
             "monitor", "to-uri", "to-intent-uri", "to-app-uri", "package-importance", "get-isolated-pids",
             "get-started-user-state", "dumpheap", "profile", "help", "get-bg-restriction-level",
             "list-bg-exemptions-config", "wait-for-broadcast-idle", "wait-for-broadcast-barrier"}
_AM_CHANGES = {"set-debug-app", "clear-debug-app", "set-watch-heap", "clear-watch-heap", "set-inactive",
               "set-standby-bucket", "make-uid-idle", "switch-user", "start-user", "stop-user", "unlock-user",
               "send-trim-memory", "idle-maintenance", "screen-compat", "compat", "set-stop-user-on-switch",
               "set-bg-restriction-level", "set-foreground-service-delegate", "suppress-resize-config-changes",
               "restart", "kill-all", "hang", "trace-ipc", "set-agent-app", "memory-factor", "fgs-notification-rate-limit",
               "service-restart-backoff", "set-deterministic-uid-idle", "reset-dropbox-rate-limiter"}


def _intent(args: tuple[Arg, ...]) -> tuple[dict[str, Arg], list[Arg], list[str], set[str]]:
    """(one-valued options, operands, unknown options, flags) of an intent."""
    values: dict[str, Arg] = {}
    operands: list[Arg] = []
    unknown: list[str] = []
    flags: set[str] = set()
    index = 0
    while index < len(args):
        word = args[index].known
        index += 1
        if word is None or not word.startswith("-"):
            operands.append(args[index - 1])
        elif word in _INTENT_TWO:
            index += 2
        elif word in _INTENT_ONE:
            if index < len(args):
                values[word] = args[index]
            index += 1
        elif word in _INTENT_FLAGS:
            flags.add(word)
        else:
            unknown.append(word)
    return values, operands, unknown, flags


def _package_of(arg: Arg | None) -> Text | None:
    """The package of a component (``com.x/.Main``: com.x) or a package."""
    if arg is None:
        return None
    known = arg.known
    if known is None:
        return arg.text
    if "/" in known:
        return Text.literal(known.split("/", 1)[0])
    if ":" in known:          # a URI: the app that handles it is chosen on the device
        return None
    return arg.text


class Am:
    """Android ``am`` (and ``cmd activity``): ``start``, ``startservice``,
    ``broadcast`` and ``instrument`` start an app's code (android.app-start;
    ``-S`` force-stops it first); ``force-stop``, ``kill``, ``stopservice``
    and ``crash`` stop it (android.app-stop); ``get-*``, ``stack``,
    ``monitor`` and ``to-uri`` report; debug, standby and user switches
    change settings."""
    names = frozenset({"am"})

    def run(self, call: Invocation) -> CommandResult:
        if not call.args or call.args[0].known in _HELP:
            return information(call)
        verb, rest = call.args[0].known, call.args[1:]
        if verb is None:
            return _result(call, _change("change", "activity manager state", call.args[0], reach=Reach.POSSIBLE))
        if verb in _AM_START or verb in _AM_STOP:
            values, operands, unknown, flags = _intent(rest)
            if unknown:
                return unmodeled_options(call, unknown)
            user = values.get("--user")
            if verb in _AM_STOP:
                if not operands:
                    return broken(call, f"Error: no package specified for am {verb}")
                return _result(call, *[_change("stop", _AM_STOP[verb], _package_of(a) or a.text, user=user)
                                       for a in operands])
            component = values.get("-n") or (operands[-1] if verb == "instrument" and operands else None)
            app = _package_of(component) or (values["-p"].text if "-p" in values else None)
            if app is None and operands and verb != "instrument":
                app = _package_of(operands[-1])
            if verb == "instrument" and app is None:
                return broken(call, "Error: no instrumentation component specified")
            effects = []
            if "-S" in flags:
                effects.append(_change("stop", "app", app or Text.literal("the app for the intent"), user=user))
            if app is None:
                effects.append(_change("start", "an app for the intent", values.get("-a") or values.get("-d"),
                                       user=user))
            else:
                effects.append(_change("start", _AM_START[verb], app, user=user))
            return _result(call, *effects)
        if verb in _AM_READS:
            if verb == "help":
                return information(call)
            return _result(call, _read("activity manager state", Arg(Text.literal(verb))))
        if verb in _AM_CHANGES:
            target = rest[-1] if rest else None
            return _result(call, _change("change", f"activity manager ({verb})", target))
        return unmodeled_options(call, [f"am {verb}"])


_MONKEY_ONE = {"-p", "-c", "-s", "--throttle", "--pct-touch", "--pct-motion", "--pct-trackball", "--pct-nav",
               "--pct-majornav", "--pct-syskeys", "--pct-appswitch", "--pct-flip", "--pct-anyevent", "--pct-pinchzoom",
               "--pct-permission", "--pct-rotation", "-f", "--port", "--pkg-blacklist-file", "--pkg-whitelist-file",
               "--profile-wait", "--device-sleep-time"}
_MONKEY_FLAGS = {"-v", "--hprof", "--ignore-crashes", "--ignore-timeouts", "--ignore-security-exceptions",
                 "--kill-process-after-error", "--monitor-native-crashes", "--wait-dbg", "--dbg-no-events",
                 "--randomize-throttle", "--ignore-native-crashes", "--randomize-script", "--script-log",
                 "--bugreport", "--periodic-bugreport", "--permission-target-system"}


class Monkey:
    """Android ``monkey [-p PKG...] COUNT``: starts the apps (every app
    without ``-p``) and sends them COUNT random events: taps, keys,
    switches (android.app-start)."""
    names = frozenset({"monkey"})

    def run(self, call: Invocation) -> CommandResult:
        packages: list[Arg] = []
        unknown: list[str] = []
        args = call.args
        index = 0
        while index < len(args):
            word = args[index].known
            index += 1
            if word in _MONKEY_ONE:
                if word == "-p" and index < len(args):
                    packages.append(args[index])
                index += 1
            elif word is not None and word.startswith("-") and word not in _MONKEY_FLAGS:
                unknown.append(word)
        if unknown:
            return unmodeled_options(call, unknown)
        if not packages:
            return _result(call, _change("start", "every app (random events)"))
        return _result(call, *[_change("start", "app (random events)", p) for p in packages])


def _as(call: Invocation, name: str, args: tuple[Arg, ...]) -> Invocation:
    """``call`` as ``name ARGS``: ``cmd package list`` is ``pm list``."""
    return replace(call, name=name, args=args)


class Cmd:
    """Android ``cmd [-l] SERVICE COMMAND [ARGS...]``: runs a system
    service's shell command. ``package``, ``settings`` and ``appops`` are
    ``pm``, ``settings`` and ``appops``; ``battery`` and ``deviceidle`` take
    the commands their dumpsys takes; ``wifi`` (status and lists report;
    set-wifi-enabled, connect-network, add-network, forget-network,
    suggestions, the hotspot... change), ``connectivity airplane-mode
    [enable|disable]`` and ``bluetooth_manager enable|disable``. Other
    services are an unknown option."""
    names = frozenset({"cmd"})

    def run(self, call: Invocation) -> CommandResult:
        if not call.args:
            return broken(call, "No service specified; use -l to list all running services.")
        first = call.args[0]
        if first.known in ("-l", "-w"):
            return _result(call, _read("system services"))
        service, args = first.known, call.args[1:]
        if service is None:
            return _result(call, _change("change", "system service state", first, reach=Reach.POSSIBLE))
        verb = args[0].known if args else None
        if args and verb in ("help", "-h", "--help"):
            return information(call)
        if service == "package":
            return Pm().run(_as(call, "pm", args))
        if service == "settings":
            return Settings().run(_as(call, "settings", args))
        if service == "appops":
            return Appops().run(_as(call, "appops", args))
        if service == "activity":
            return Am().run(_as(call, "am", args))
        if not args:
            return information(call)          # a service's usage text
        if service in ("battery", "deviceidle"):
            return Dumpsys().run(_as(call, "dumpsys", call.args))
        if verb is None:
            return _result(call, _change("change", f"{service} state", args[0], reach=Reach.POSSIBLE))
        if service == "wifi":
            if verb in _WIFI_READS:
                return _result(call, _read("wifi state", args[0]))
            if verb in _WIFI_CHANGES:
                detail = args[1] if verb == "set-wifi-enabled" and len(args) > 1 else args[0]
                return _result(call, _change("change", _WIFI_CHANGES[verb], detail))
        elif service == "connectivity" and verb == "airplane-mode":
            if len(args) == 1:
                return _result(call, _read("airplane mode"))
            return _result(call, _change("change", "airplane mode", args[1]))
        elif service == "bluetooth_manager":
            if verb in _BLUETOOTH:
                return _result(call, _change("change", "bluetooth", args[0]))
            if verb == "wait-for-state":
                return _result(call, _read("bluetooth"))
        return unmodeled_options(call, [f"cmd {service} {verb}"])


MODELS = [Pm(), Settings(), Appops(), Dumpsys(), Getprop(), Setprop(), Logcat(), Cmd(), Am(), Monkey()]
