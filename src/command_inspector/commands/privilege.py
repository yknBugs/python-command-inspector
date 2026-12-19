"""Programs that run a command as another user: ``sudo``, ``su``,
``runuser``, ``doas``, ``pkexec``, ``run0``, and on Windows ``runas`` and
``sudo``.

Each records an ELEVATE effect (the account it switches to) and hands the
command it runs back to the interpreter (``CommandResult.then``), which
analyzes it as if it ran directly: ``sudo rm -rf /etc`` deletes /etc. The
command runs as a child process, so ``sudo cd /x`` does not move the shell.

``sudo -S`` reads the password from its input: when that input is written
in the command (``echo pw | sudo -S ...``) an AUTHENTICATE effect says so.
The password itself is never recorded; the rest of the input goes to the
command.
"""
from __future__ import annotations

import re

from ..core.effects import Action, Effect
from ..core.state import Status
from ..core.targets import AccountTarget, CredentialTarget, UnknownReason, UnknownTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CodeRun, CommandResult, Invocation, argv_run, broken, information, unmodeled_options
from .options import OptionSpec, Parsed, parse

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash"}

_SUDO = OptionSpec.of(
    "AbBEeHiKklNnPSsVv", "CDghpRrTtUu", posix=True, gnu=False,
    long_flags=("--askpass", "--background", "--bell", "--preserve-env", "--edit", "--set-home", "--login",
                "--remove-timestamp", "--reset-timestamp", "--list", "--no-update", "--non-interactive",
                "--preserve-groups", "--stdin", "--shell", "--version", "--validate", "--help"),
    long_valued=("--close-from", "--chdir", "--group", "--host", "--prompt", "--chroot", "--role",
                 "--command-timeout", "--type", "--other-user", "--user"),
    long_optional=("--preserve-env",))


_ROOT = Arg(Text.literal("root"))


def _elevated(call: Invocation, user: Arg | None, group: Arg | None = None, *, default: Arg | None = _ROOT) -> Effect:
    """``user`` None: the default account (root on POSIX; an administrator on Windows)."""
    user = user if user is not None or group is not None else default
    return Effect(Action.ELEVATE, AccountTarget(call.name, user.text if user is not None else None,
                                                group.text if group is not None else None))


def _assignments(words: list[Arg]) -> tuple[tuple[tuple[str, Value], ...], list[Arg]]:
    """Leading ``NAME=VALUE`` words: variables for the command."""
    env = []
    while words and isinstance(first := (words[0].text.segments or ("",))[0], str) and _NAME.match(first):
        name, _, rest = first.partition("=")
        env.append((name, Value.of(Text(((rest,) if rest else ()) + tuple(words[0].text.segments[1:])))))
        words = words[1:]
    return tuple(env), words


def _password_line(stdin: Value, limits) -> tuple[bool, Value]:  # type: ignore[no-untyped-def]
    """Whether the first line of the input (the password) is written out in
    the command, and the input after that line."""
    visible = False
    rest: list[Text] = []
    for text in stdin:
        lines = text.split("\n")
        if lines is None:
            # Where the first line ends is known only if the known start holds it.
            prefix = "".join(text.iter_known_prefix())
            visible = visible or "\n" in prefix and bool(prefix.split("\n", 1)[0].rstrip("\r"))
            rest.append(Text.opaque(TextKind.ANY, "rest of input"))
            continue
        first = lines[0].known
        visible = visible or bool(first and first.rstrip("\r"))
        segments: list = []
        for index, line in enumerate(lines[1:]):
            if index:
                segments.append("\n")
            segments.extend(line.segments)
        rest.append(Text(tuple(segments)))
    return visible, Value(rest, limits)


def _home(user: Arg | None) -> Text:
    """The home directory of the account a login switches to."""
    if user is None or user.known == "root":
        return Text.literal("/root")
    return Text.opaque(TextKind.NONEMPTY, f"home of {user.describe()}")


def _shell_input(call: Invocation, result: CommandResult) -> CommandResult:
    """A shell with no command reads its commands from the input: from a
    pipe it runs them; from the caller's terminal it is interactive."""
    if call.piped:
        known = [t.known for t in call.stdin]
        if all(k is not None for k in known) and len(known) == 1:
            result.then = CodeRun(known[0] or "", Value.literal(""), language="bash")
        else:
            result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.CODE_UNAVAILABLE, f"{call.name}: a shell reading its input")))
    return result


class Sudo:
    """``sudo [OPTIONS] [NAME=VALUE...] COMMAND [ARGS]``: run COMMAND as
    root, or as ``-u USER``. ``-s`` and ``-i`` run it through the user's
    shell (``-i`` a login shell, from the user's home); without a command
    they start that shell. ``-e`` edits files as root. ``-l``, ``-k``,
    ``-K``, ``-V`` and ``-h`` run nothing; ``-v`` only authenticates (and
    lets later sudo calls run without a password)."""
    names = frozenset({"sudo"})

    def run(self, call: Invocation) -> CommandResult:
        if [a.known for a in call.args] in (["-h"], ["--help"], ["-V"], ["--version"]):
            return information(call)
        parsed = parse(call.args, _SUDO)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-R", "--chroot"):
            return unmodeled_options(call, ["--chroot"])
        env, words = _assignments(list(parsed.operands))
        if parsed.has("-l", "--list", "-V", "--version", "--help") or (
                parsed.has("-k", "-K", "--reset-timestamp", "--remove-timestamp") and not words):
            return information(call)
        user, group = parsed.value("-u", "--user"), parsed.value("-g", "--group")
        result = CommandResult(effects=[_elevated(call, user, group)], status=Status.UNKNOWN)
        stdin: Value | None = None
        if parsed.has("-S", "--stdin") and not parsed.has("-n", "--non-interactive", "-A", "--askpass"):
            visible, stdin = _password_line(call.stdin, call.limits)
            if visible and call.piped:
                result.effects.append(Effect(Action.AUTHENTICATE, CredentialTarget("sudo", "stdin", True)))
        if parsed.has("-e", "--edit"):
            if not words:
                return broken(call, "usage: sudo -e file ...")
            for word in words:
                result.effects.append(Effect(Action.WRITE, call.paths.target(word.text),
                                             Value.opaque(TextKind.ANY, f"text edited in {word.describe()}")))
            return result
        if parsed.has("-v", "--validate") and not words:
            # Only refreshes the cached credentials: nothing runs with more rights (a later sudo
            # command is judged itself). A password given on stdin is still exposed.
            result.effects = [e for e in result.effects if e.action is not Action.ELEVATE]
            return result
        login = parsed.has("-i", "--login")
        directory = parsed.value("-D", "--chdir")
        if not words:
            if login or parsed.has("-s", "--shell"):
                return _shell_input(call, result)
            return broken(call, "usage: sudo [-u user] command [arg ...]")
        result.then = argv_run(tuple(words), stdin=stdin, env=env,
                               directory=directory.text if directory is not None else _home(user) if login else None)
        return result


_SU = OptionSpec.of(
    "flmpPhV", "cCsgGwu",
    long_flags=("--fast", "--login", "--preserve-environment", "--pty", "--no-pty"),
    long_valued=("--command", "--session-command", "--shell", "--group", "--supp-group", "--whitelist-environment",
                 "--user"))


class Su:
    """util-linux ``su [OPTIONS] [-] [USER [ARGS...]]`` and ``runuser``:
    become USER (root by default) and run ``-c CODE`` with their shell, or
    the shell with ARGS, or an interactive shell. ``-`` and ``-l`` start a
    login shell, from the user's home."""
    names = frozenset({"su", "runuser"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _SU)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help", "-V", "--version"):
            return information(call)
        operands = list(parsed.operands)
        if parsed.has("-u", "--user"):
            # runuser -u USER [--] COMMAND: the command itself, without a shell.
            if call.name != "runuser":
                return unmodeled_options(call, ["-u"])
            result = CommandResult(effects=[_elevated(call, parsed.value("-u", "--user"))], status=Status.UNKNOWN)
            if not operands:
                return broken(call, "no command was specified")
            result.then = argv_run(tuple(operands))
            return result
        login = parsed.has("-l", "--login")
        if operands and operands[0].known == "-":
            login = True
            operands.pop(0)
        user = operands.pop(0) if operands else None
        result = CommandResult(effects=[_elevated(call, user)],
                               status=Status.UNKNOWN)
        shell = parsed.value("-s", "--shell")
        code = parsed.value("-c", "--command", "-C", "--session-command")
        if code is None and not operands:
            return result                  # an interactive shell: it reads the terminal
        if shell is not None and (shell.known is None or shell.known.rsplit("/", 1)[-1] not in _SHELLS):
            result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.CODE_UNAVAILABLE, f"{call.name}: code for the shell {shell.describe()}")))
            return result
        prefix = ""
        if login:
            home = _home(user).known
            prefix = f"cd -- {home}\n" if home is not None else ""
        if code is None:
            # su USER ARGS: the shell runs with ARGS (a script and its arguments).
            result.then = argv_run((Arg(Text.literal("sh")), *operands))
            return result
        if code.known is None:
            result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.CODE_UNAVAILABLE, f"{call.name} -c {code.describe()}")))
            return result
        # Words after the user are $0, $1... of the code.
        values = tuple(Value.of(a.text) for a in operands[1:])
        result.then = CodeRun(prefix + code.known, language="bash", positional=values)
        return result


_DOAS = OptionSpec.of("Lns", "Cu", posix=True, gnu=False)


class Doas:
    """OpenBSD ``doas [-Lns] [-C CONFIG] [-u USER] COMMAND [ARGS]``: run
    COMMAND as root or USER; ``-s`` starts a shell. ``-L`` forgets the
    authentication; ``-C`` only checks the configuration."""
    names = frozenset({"doas"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _DOAS)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        config = parsed.value("-C")
        if config is not None:
            return CommandResult(effects=[Effect(Action.READ, call.paths.target(config.text))],
                                 stdout=Value.opaque(TextKind.ANY, "doas verdict"), status=Status.UNKNOWN)
        if parsed.has("-L"):
            return CommandResult(status=Status.UNKNOWN)
        result = CommandResult(effects=[_elevated(call, parsed.value("-u"))], status=Status.UNKNOWN)
        if not parsed.operands:
            if parsed.has("-s"):
                return _shell_input(call, result)
            return broken(call, "usage: doas [-Lns] [-C config] [-u user] command [args]")
        result.then = argv_run(tuple(parsed.operands))
        return result


_PKEXEC = OptionSpec.of("", "", posix=True, long_flags=("--disable-internal-agent", "--keep-cwd"),
                        long_valued=("--user",))


class Pkexec:
    """polkit ``pkexec [--user USER] [--keep-cwd] [PROGRAM [ARGS]]``: run
    PROGRAM (a root shell by default) as root or USER, from the user's home
    unless ``--keep-cwd``."""
    names = frozenset({"pkexec"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _PKEXEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version"):
            return information(call)
        user = parsed.value("--user")
        result = CommandResult(effects=[_elevated(call, user)], status=Status.UNKNOWN)
        if not parsed.operands:
            return result                  # an interactive root shell
        result.then = argv_run(tuple(parsed.operands),
                               directory=None if parsed.has("--keep-cwd") else _home(user))
        return result


_RUN0 = OptionSpec.of("h", "ugD", posix=True, long_flags=("--no-ask-password", "--slice-inherit", "--version",
                                                           "--help", "--pty", "--pipe"),
                      long_valued=("--user", "--group", "--chdir", "--nice", "--setenv", "--unit", "--property",
                                   "--description", "--slice", "--machine", "--background", "--shell-prompt-prefix"))


class Run0:
    """systemd ``run0 [OPTIONS] [COMMAND [ARGS]]``: run COMMAND (a shell by
    default) as root or ``--user``. ``--chdir`` sets its directory; for
    another user it starts in their home."""
    names = frozenset({"run0"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _RUN0)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help", "--version"):
            return information(call)
        user = parsed.value("-u", "--user")
        result = CommandResult(effects=[_elevated(call, user, parsed.value("-g", "--group"))], status=Status.UNKNOWN)
        if not parsed.operands:
            return result
        directory = parsed.value("-D", "--chdir")
        env = tuple((v.known.partition("=")[0], Value.literal(v.known.partition("=")[2]))
                    for v in parsed.options.get("--setenv", []) if v is not None and v.known and "=" in v.known)
        result.then = argv_run(tuple(parsed.operands), env=env, directory=directory.text if directory is not None
                               else None if user is None or user.known == "root" else _home(user))
        return result


class Runas:
    """Windows ``runas [/noprofile | /profile] [/env] [/netonly | /savecred |
    /smartcard] /user:ACCOUNT PROGRAM``: start PROGRAM (a command line) as
    ACCOUNT, in a new window. ``/trustlevel:LEVEL`` without ``/user`` runs it
    with fewer rights, which is not a privilege change."""
    names = frozenset({"runas"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        user: Arg | None = None
        program: Arg | None = None
        trust = False
        for arg in call.args:
            word = arg.known
            lowered = word.casefold() if word is not None else None
            if lowered is not None and lowered[:1] == "/":
                if lowered in ("/?", "/showtrustlevels"):
                    return information(call)
                if lowered.startswith("/user:"):
                    user = Arg(Text.literal(word[6:]))   # type: ignore[index]
                elif lowered.startswith("/trustlevel:"):
                    trust = True
                elif lowered not in ("/noprofile", "/profile", "/env", "/netonly", "/savecred", "/smartcard"):
                    return unmodeled_options(call, [word])  # type: ignore[list-item]
                continue
            if word is None and arg.text.segments and isinstance(arg.text.segments[0], str) \
                    and arg.text.segments[0].casefold().startswith("/user:"):
                user = Arg(Text((arg.text.segments[0][6:], *arg.text.segments[1:])))
                continue
            if program is not None:
                return broken(call, "RUNAS USAGE")
            program = arg
        if program is None or (user is None and not trust):
            return broken(call, "RUNAS USAGE")
        result = CommandResult(effects=[_elevated(call, user, default=None)] if user is not None else [],
                               status=Status.UNKNOWN)
        if program.known is None:
            result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.CODE_UNAVAILABLE, f"runas {program.describe()}")))
        else:
            # A new window: its output does not come back.
            result.runs.append(CodeRun(program.known, language="cmd"))
        return result


_GSUDO_FLAGS = {"-n", "--new", "-w", "--wait", "-s", "--system", "--ti", "-d", "--direct", "--loadprofile",
                "--copyns", "--copyev", "--debug", "--keepshell", "--keepwindow", "--close", "-b", "--background"}
_GSUDO_VALUED = {"-i", "--integrity", "-u", "--user", "--chdir"}


class Gsudo:
    """``gsudo [OPTIONS] [COMMAND...]``, a sudo for Windows: run COMMAND
    elevated (``-s`` as SYSTEM, ``--ti`` as TrustedInstaller, ``-u USER``),
    through cmd; without one, an elevated shell. ``-i Medium`` or lower is
    not elevated. ``gsudo config``, ``status``, ``cache`` and ``-k`` manage
    gsudo itself; ``gsudo !!`` runs the previous command again."""
    names = frozenset({"gsudo"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        user: Arg | None = None
        elevated = True
        directory = False
        while words and words[0].known is not None and words[0].known.startswith("-"):
            word = words.pop(0).known.casefold()   # type: ignore[union-attr]
            name, equals, attached = word.partition("=")
            if word == "--":
                break
            if word in ("-h", "--help", "-v", "--version", "/?"):
                return information(call)
            if word in ("-k", "--reset-timestamp"):
                return CommandResult(status=Status.UNKNOWN)
            if name in _GSUDO_VALUED:
                value = Arg(Text.literal(attached)) if equals else (words.pop(0) if words else None)
                if value is None:
                    return broken(call, f"gsudo: {name} needs a value")
                if name in ("-u", "--user"):
                    user = value
                elif name == "--chdir":
                    directory = True
                elif value.known is not None and value.known.casefold() in ("untrusted", "low", "medium"):
                    elevated = False
            elif word not in _GSUDO_FLAGS:
                return unmodeled_options(call, [word])
        result = CommandResult(effects=[_elevated(call, user, default=None)] if elevated else [],
                               status=Status.UNKNOWN)
        first = words[0].known.casefold() if words and words[0].known is not None else None
        if first in ("config", "status", "cache"):
            return CommandResult(status=Status.UNKNOWN)
        if not words:
            return result                    # an elevated shell, in a new window or this console
        texts = [w.known for w in words]
        if directory or first == "!!" or any(t is None for t in texts):
            result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.CODE_UNAVAILABLE, "gsudo " + " ".join(w.describe() for w in words))))
            return result
        from ..cmd.arguments import windows_command_line
        result.then = CodeRun(windows_command_line(texts), language="cmd")   # type: ignore[arg-type]
        return result


_WINDOWS_SUDO_FLAGS = {"-e", "--preserve-env", "-n", "--new-window", "--disable-input", "--inline"}


class WindowsSudo:
    """Windows 11 ``sudo [-E] [-N | --inline | --disable-input] [-D DIR]
    COMMANDLINE``: run the command line as an administrator. ``sudo
    config`` changes how sudo itself runs."""
    names = frozenset({"sudo"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        directory: Arg | None = None
        while words and words[0].known is not None and words[0].known.startswith("-"):
            word = words.pop(0).known.casefold()   # type: ignore[union-attr]
            if word == "--":
                break
            if word in ("-h", "--help", "-v", "--version", "/?"):
                return information(call)
            if word in ("-d", "--chdir") and words:
                directory = words.pop(0)
            elif word not in _WINDOWS_SUDO_FLAGS:
                return unmodeled_options(call, [word])
        if not words:
            return broken(call, "Usage: sudo [OPTIONS] [COMMANDLINE...]")
        result = CommandResult(effects=[_elevated(call, None, default=None)], status=Status.UNKNOWN)
        if words[0].known is not None and words[0].known.casefold() == "config":
            return result
        texts = [w.known for w in words]
        if directory is not None or any(t is None for t in texts):
            result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.CODE_UNAVAILABLE, "sudo " + " ".join(w.describe() for w in words))))
            return result
        from ..cmd.arguments import windows_command_line
        result.then = CodeRun(windows_command_line(texts), language="cmd")   # type: ignore[arg-type]
        return result
