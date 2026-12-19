"""Programs that run commands on another machine, or as another user:
``ssh``, ``adb`` and Shizuku's ``rish``.

What ``ssh HOST CMD`` and ``adb shell CMD`` run is analyzed as code on that
machine (``CodeRun.remote``): a fresh POSIX process there, with no
evidence, whose findings carry ``remote: true``. The text they send must be
known: code that is not (``ssh prod "$CMD"``) is execution.code-unavailable
here, on this machine, because it is this command that cannot be read.
``rish`` runs its shell code on this device with the privileges of adb's
shell user: a privilege change, and the code runs here (not remote).
"""
from __future__ import annotations

import re

from ..core.effects import Action, Effect, Remote
from ..core.network import Endpoint, url
from ..core.state import Status
from ..core.targets import AccountTarget, AndroidTarget, MachineTarget, SystemTarget, UnknownReason, UnknownTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CodeRun, CommandResult, Invocation, argv_run, broken, information, unmodeled_options
from .network import _Request, _shell_command
from .options import OptionSpec, parse

_LOOPBACK = re.compile(r"(?i)localhost|.*\.localhost|127(\.\d+){3}|::1|\[::1\]")


def _unreadable(call: Invocation, what: str) -> Effect:
    """Code this command sends that cannot be read: judged here (remote: false)."""
    return Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE, f"{call.name}: {what}"))


def _code(words: list[Arg]) -> str | None:
    """The command line ssh and adb send: the words joined with spaces, as
    the remote shell reads them; None when a word is not known."""
    if any(w.known is None for w in words):
        return None
    return " ".join(w.known for w in words)  # type: ignore[misc]


def _sent(call: Invocation, result: CommandResult, words: list[Arg], remote: Remote) -> None:
    """Run the command ``words`` make on ``remote``, in place (its output is
    this command's, its input this command's input). No words: a session,
    whose commands come from the input when it is piped."""
    if words:
        code = _code(words)
        if code is None:
            result.effects.append(_unreadable(call, " ".join(w.describe() for w in words)))
            return
        result.then = CodeRun(code, language="bash", remote=remote)
        return
    if not call.piped:
        # An interactive session: a shell there, reading what is typed (as docker exec -it web sh).
        result.then = CodeRun("sh", language="bash", remote=remote)
        return
    known = call.stdin.single.known if call.stdin.single is not None else None
    if known is None:
        result.effects.append(_unreadable(call, "commands on its input"))
        return
    result.then = CodeRun(known, stdin=Value.literal(""), language="bash", remote=remote)


def _remote_path(call: Invocation, text: Text):  # type: ignore[no-untyped-def]
    """A path on the device (adb push/pull): absolute, or below ``/``."""
    return call.paths.remote_target(text, Text.literal("/"))  # type: ignore[attr-defined]


# ssh --------------------------------------------------------------------------------------------

_SSH = OptionSpec.of("46AaCfGgKkMNnqsTtVvXxYy", "BbcDEeFIiJLlmOoPpQRSWw", gnu=False, posix=True)


def _endpoint(destination: Arg) -> Endpoint:
    known = destination.known
    if known is not None and known.startswith("ssh://"):
        return url(destination.text, default_scheme=None)
    if known is None:
        return Endpoint(None, "ssh")
    user, _, host = known.rpartition("@")
    return Endpoint(host.casefold(), "ssh", None, bool(user), None, known)


def _host(endpoint: Endpoint, destination: Arg) -> str:
    return endpoint.host if endpoint.host is not None else destination.describe()


class Ssh:
    """``ssh [OPTIONS] DESTINATION [COMMAND...]``: contacts DESTINATION and
    runs COMMAND there (``remote: true``), or a session that reads its
    input. ``-N`` runs nothing (port forwarding); ``-G``, ``-V``, ``-Q``
    only print. ``-i`` and ``-F`` read local files; ``ProxyCommand`` and
    ``LocalCommand`` run here. A loopback destination is this machine."""
    names = frozenset({"ssh"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _SSH)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-V", "-G", "-Q"):
            return information(call)
        result = CommandResult(stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                               stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)
        for name in ("-i", "-F", "-E"):
            for value in parsed.options.get(name, []):
                if value is not None:
                    action = Action.WRITE if name == "-E" else Action.READ
                    result.effects.append(Effect(action, call.paths.target(value.text),
                                                 Value.opaque(TextKind.ANY, "ssh log") if name == "-E" else None))
        remote_command = None
        for value in parsed.options.get("-o", []):
            if value is None or value.known is None:
                continue
            parts = re.split(r"\s*[=\s]\s*", value.known.strip(), maxsplit=1)
            key, setting = parts[0].casefold(), (parts[1] if len(parts) > 1 else "")
            if key in ("proxycommand", "localcommand") and setting:
                _shell_command(call, Arg(Text.literal(setting)), result)
            elif key == "remotecommand" and setting:
                remote_command = setting
        if not parsed.operands:
            return broken(call, "no destination given", Status.FAILURE)
        destination, words = parsed.operands[0], list(parsed.operands[1:])
        endpoint = _endpoint(destination)
        if parsed.has("-O"):
            return result                     # a control command for a running master connection
        request = _Request()
        if not parsed.has("-N") and not parsed.has("-n"):
            request.stdin(call)           # -N runs nothing remotely, -n reads /dev/null: the input is not sent
        result.effects.extend(request.effects(call, destination.text, endpoint))
        if parsed.has("-N"):
            return result
        if parsed.has("-s"):
            result.effects.append(_unreadable(call, f"the subsystem {' '.join(w.describe() for w in words)}"))
            return result
        if not words and remote_command is not None:
            words = [Arg(Text.literal(remote_command))]
        host = _host(endpoint, destination)
        if endpoint.host is not None and _LOOPBACK.fullmatch(endpoint.host):
            # This machine, through a login: the command runs here.
            code = _code(words) if words else None
            if words and code is None:
                result.effects.append(_unreadable(call, " ".join(w.describe() for w in words)))
            elif code is not None:
                result.then = CodeRun(code, language="bash")
            return result
        _sent(call, result, words, Remote("ssh", host))
        return result


class WindowsSsh(Ssh):
    """ssh.exe of Windows' OpenSSH."""
    platform = "windows"


# adb --------------------------------------------------------------------------------------------

_ADB_GLOBAL = OptionSpec.of("adeh", "sHPLt", long_flags=("--exit-on-write-error",), long_valued=("--one-device",),
                            gnu=False, posix=True)
_ADB_INSTALL = OptionSpec.of("lrtsdgkDS", "p", long_flags=(
    "--instant", "--no-streaming", "--streaming", "--fastdeploy", "--no-fastdeploy", "--force-agent",
    "--date-check-agent", "--version-check-agent", "--no-incremental", "--incremental", "--wait",
    "--enable-rollback", "--staged", "--force-non-staged", "--multi-package", "--restrict-permissions",
    "--bypass-low-target-sdk-block", "--skip-verification"),
    long_valued=("--user", "--local-agent", "--abi", "--install-reason"), gnu=False)
_ADB_INFO = {"devices", "get-state", "get-serialno", "get-devpath", "version", "help", "start-server",
             "kill-server", "reconnect", "host-features", "features", "mdns", "attach", "detach"}
_ADB_SECURITY = {"root": "adbd as root", "unroot": "adbd as root", "remount": "writable system partitions",
                 "disable-verity": "verified boot", "enable-verity": "verified boot",
                 "tcpip": "adb over the network"}


def _device(parsed) -> Remote:
    serial = parsed.value("-s", "--one-device", "-t")
    if serial is not None:
        return Remote("android", serial.describe())
    if parsed.has("-e"):
        return Remote("android", "emulator")
    if parsed.has("-d"):
        return Remote("android", "USB device")
    return Remote("android")


class Adb:
    """``adb [-s SERIAL|-d|-e] COMMAND``: Android Debug Bridge. ``shell`` and
    ``exec-out`` run their command on the device (``remote: true``);
    ``install``, ``uninstall``, ``push``, ``pull``, ``reboot``, ``root``,
    ``remount``, ``logcat``... act on it; ``connect`` and ``pair``
    contact a host."""
    names = frozenset({"adb"})

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        index = 0
        # Global options come before the command.
        while index < len(words) and (words[index].known or "").startswith("-"):
            index += 2 if words[index].known in ("-s", "-H", "-P", "-L", "-t", "--one-device") else 1
        parsed = parse(tuple(words[:index]), _ADB_GLOBAL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h"):
            return information(call)
        rest = words[index:]
        if not rest:
            return information(call)
        sub, args = rest[0].known, rest[1:]
        device = _device(parsed)
        result = CommandResult(stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                               stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)

        def on_device(effect: Effect) -> Effect:
            from dataclasses import replace
            return replace(effect, remote=device)

        if sub is None:
            result.effects.append(_unreadable(call, f"the command {rest[0].describe()}"))
            return result
        if sub in _ADB_INFO or sub.startswith("wait-for-"):
            return result
        if sub in ("shell", "exec-out"):
            options = 0
            while options < len(args) and (args[options].known or "") in ("-n", "-T", "-t", "-tt", "-x", "-e"):
                options += 2 if args[options].known == "-e" else 1
            _sent(call, result, list(args[options:]), device)
            return result
        if sub in ("install", "install-multiple", "install-multi-package"):
            install = parse(tuple(args), _ADB_INSTALL)
            if install.unknown:
                return unmodeled_options(call, install.unknown)
            if not install.operands:
                return broken(call, "no APK given")
            for apk in install.operands:
                result.effects.append(Effect(Action.READ, call.paths.target(apk.text)))
            user = install.value("--user")
            result.effects.append(on_device(Effect(Action.CONFIGURE, AndroidTarget(
                "install", "app from", install.operands[0].text, user=user.text if user else None))))
            if install.has("-g"):
                result.effects.append(on_device(Effect(Action.CONFIGURE, AndroidTarget(
                    "permission", "all runtime permissions", app=install.operands[0].text,
                    value=Text.literal("granted")))))
            return result
        if sub == "uninstall":
            keep = any(a.known == "-k" for a in args)
            packages = [a for a in args if not (a.known or "").startswith("-")]
            if not packages:
                return broken(call, "no package given")
            for package in packages:
                result.effects.append(on_device(Effect(Action.CONFIGURE, AndroidTarget(
                    "uninstall", "app", package.text, value=Text.literal("-k") if keep else None))))
            return result
        if sub in ("push", "pull"):
            paths = [a for a in args if not (a.known or "").startswith("-")]
            if len(paths) < 2:
                return broken(call, f"{sub} needs a source and a destination")
            *sources, destination = paths
            for source in sources:
                if sub == "push":
                    result.effects.append(Effect(Action.READ, call.paths.target(source.text), recursive=None))
                else:
                    result.effects.append(on_device(Effect(Action.READ, _remote_path(call, source.text), recursive=None)))
            content = Value.opaque(TextKind.ANY, "files from the device" if sub == "pull" else "pushed files")
            target = call.paths.target(destination.text) if sub == "pull" else _remote_path(call, destination.text)
            effect = Effect(Action.WRITE, target, content, recursive=None)
            result.effects.append(effect if sub == "pull" else on_device(effect))
            return result
        if sub == "reboot":
            mode = args[0].known if args else None
            result.effects.append(on_device(Effect(Action.POWER, MachineTarget("reboot"))))
            if mode in ("sideload", "sideload-auto-reboot"):
                result.effects.append(on_device(Effect(Action.CONFIGURE, AndroidTarget(
                    "install", "system update (sideload)"))))
            return result
        if sub in _ADB_SECURITY:
            port = args[0].text if sub == "tcpip" and args else None
            result.effects.append(on_device(Effect(Action.CONFIGURE, AndroidTarget(
                "security", f"{_ADB_SECURITY[sub]} (adb {sub})", port))))
            return result
        if sub == "usb":
            result.effects.append(on_device(Effect(Action.CONFIGURE, AndroidTarget("change", "adb over USB"))))
            return result
        if sub == "sideload":
            if not args:
                return broken(call, "no package given")
            result.effects.append(Effect(Action.READ, call.paths.target(args[-1].text)))
            result.effects.append(on_device(Effect(Action.CONFIGURE, AndroidTarget(
                "install", "system update from", args[-1].text))))
            return result
        if sub in ("logcat", "bugreport", "jdwp"):
            if sub == "logcat" and any((a.known or "") in ("-c", "--clear") for a in args):
                result.effects.append(on_device(Effect(Action.CONFIGURE, SystemTarget("logs", None, "eventlog"))))
                return result
            result.effects.append(on_device(Effect(Action.READ, SystemTarget("logs"))))
            if sub == "bugreport":
                where = args[0].text if args else Text.literal(".")
                result.effects.append(Effect(Action.WRITE, call.paths.target(where),
                                             Value.opaque(TextKind.ANY, "a bug report"), recursive=None))
            return result
        if sub == "backup":
            output = next((args[i + 1] for i, a in enumerate(args[:-1]) if a.known == "-f"), None)
            result.effects.append(on_device(Effect(Action.READ, AndroidTarget("read", "app data"))))
            result.effects.append(Effect(Action.WRITE, call.paths.target(
                output.text if output is not None else Text.literal("backup.ab")),
                Value.opaque(TextKind.ANY, "an app backup")))
            return result
        if sub == "restore":
            if not args:
                return broken(call, "no backup given")
            result.effects.append(Effect(Action.READ, call.paths.target(args[0].text)))
            result.effects.append(on_device(Effect(Action.CONFIGURE, AndroidTarget("clear", "data of apps in",
                                                                                   args[0].text))))
            return result
        if sub in ("connect", "disconnect", "pair"):
            if not args:
                return result if sub == "disconnect" else broken(call, "no host given")
            host = args[0]
            endpoint = Endpoint(host.known.rsplit(":", 1)[0].casefold() if host.known else None, "adb", None,
                                False, None, host.known)
            request = _Request()
            if sub == "pair" and len(args) > 1:
                request.credentials.append("the pairing code")
                request.visible.append("the pairing code")
            result.effects.extend(request.effects(call, host.text, endpoint))
            return result
        if sub in ("forward", "reverse"):
            if args and args[0].known in ("--list",):
                return result
            result.effects.append(Effect(Action.CONFIGURE, SystemTarget("adb port forwards",
                                                                        Text.literal(sub), "setting")))
            return result
        return unmodeled_options(call, [f"adb {sub}"])


class WindowsAdb(Adb):
    """adb.exe."""
    platform = "windows"


# rish -------------------------------------------------------------------------------------------

class Rish:
    """Shizuku's ``rish [SH ARGS]``: runs ``sh`` with these arguments on this
    device as adb's shell user, which may do what apps may not (grant
    permissions, change settings). The code runs here: not remote."""
    names = frozenset({"rish"})

    def run(self, call: Invocation) -> CommandResult:
        result = CommandResult(effects=[Effect(Action.ELEVATE, AccountTarget(call.name, Text.literal("shell")))],
                               status=Status.UNKNOWN)
        result.then = argv_run((Arg(Text.literal("sh")), *call.args))
        return result


MODELS = [Ssh(), WindowsSsh(), Adb(), WindowsAdb(), Rish()]
