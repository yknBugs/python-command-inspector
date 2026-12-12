"""Android's package, settings and app-ops services, as the device shell runs
them: ``pm``, ``settings`` and ``appops``.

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

from ..core.effects import Action, Effect, Reach
from ..core.state import Status
from ..core.targets import AndroidTarget, SystemTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, broken, information, unmodeled_options
from .options import OptionSpec, parse


def _change(kind: str, subject: str, name: Arg | Text | None = None, *, app: Arg | None = None,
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


MODELS = [Pm(), Settings(), Appops()]
