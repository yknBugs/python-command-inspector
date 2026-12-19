"""Programs that report on the system, and the few that change a setting no
file path names.

A READ of a :class:`~..core.targets.SystemTarget` is reading system
information (system.read); a CONFIGURE is changing a setting
(system.settings-change). Path arguments are ordinary file effects, judged
by the file rules: ``du /etc`` lists /etc, ``sysctl -p /etc/x.conf`` reads
it. A program that only reports writes text nobody can predict.
"""
from __future__ import annotations

import re

from ..core.effects import Action, Effect
from ..core.state import Status
from ..core.targets import SystemTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, broken, information, unmodeled_options
from .cat import listed_names
from .options import OptionSpec, parse


def _report(call: Invocation, subject: str, *, status: Status = Status.SUCCESS,
            effects: list[Effect] | None = None) -> CommandResult:
    return CommandResult(effects=[Effect(Action.READ, SystemTarget(subject)), *(effects or [])],
                         stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"), status=status)


def _configure(subject: str, detail: Text | None = None) -> Effect:
    return Effect(Action.CONFIGURE, SystemTarget(subject, detail))


class Report:
    """A program that only reports one part of the system, whatever its
    options: ``ps``, ``uname``, ``free``... A ``spec`` makes options it does
    not know an unknown option; without one every argument is accepted
    (``ps`` has three option syntaxes, and none of them writes)."""

    def __init__(self, names: tuple[str, ...], subject: str, spec: OptionSpec | None = None, *,
                 platform: str = "posix", status: Status = Status.SUCCESS):
        self.names = frozenset(names)
        self.subject, self.spec, self.platform, self.status = subject, spec, platform, status

    def run(self, call: Invocation) -> CommandResult:
        if self.spec is not None:
            parsed = parse(call.args, self.spec)
            if parsed.unknown:
                return unmodeled_options(call, parsed.unknown)
            if parsed.has("--help", "--version"):
                return information(call)
        elif any(a.known in ("--help", "--version", "/?") for a in call.args):
            return information(call)
        return _report(call, self.subject, status=self.status)


UNAME = OptionSpec.of("asnrvmpio", long_flags=("--all", "--kernel-name", "--nodename", "--kernel-release",
                                               "--kernel-version", "--machine", "--processor",
                                               "--hardware-platform", "--operating-system"))
FREE = OptionSpec.of("bhkmgwtlvV", "sc", long_flags=("--bytes", "--kibi", "--mebi", "--gibi", "--tebi", "--pebi",
                                                    "--kilo", "--mega", "--giga", "--tera", "--peta", "--human",
                                                    "--wide", "--total", "--lohi", "--committed", "--si",
                                                    "--line"),
                     long_valued=("--seconds", "--count"))
TOP = OptionSpec.of("bcEeHiSs1V", "dnpuUoOw", gnu=False, long_flags=("--help", "--version"))
WHICH = OptionSpec.of("aisV", long_flags=("--all", "--read-alias", "--skip-alias", "--read-functions",
                                          "--skip-functions", "--skip-dot", "--skip-tilde", "--show-dot",
                                          "--show-tilde", "--tty-only"))
NETSTAT = OptionSpec.of("atunlpersioxcgMNvwWZ46F", "A", long_flags=(
    "--all", "--tcp", "--udp", "--unix", "--listening", "--numeric", "--programs", "--program", "--extend",
    "--route", "--statistics", "--interfaces", "--timers", "--continuous", "--groups", "--masquerade",
    "--verbose", "--wide", "--numeric-hosts", "--numeric-ports", "--numeric-users", "--raw", "--inet"))


def report_models() -> list:  # type: ignore[type-arg]
    return [
        Report(("uname",), "kernel", UNAME), Report(("arch",), "hardware", OptionSpec.of("")),
        Report(("nproc",), "hardware", OptionSpec.of("", long_flags=("--all",), long_valued=("--ignore",))),
        Report(("lscpu", "lsblk", "lspci", "lsusb", "lshw"), "hardware"),
        Report(("ps",), "processes"), Report(("top",), "processes", TOP), Report(("pgrep", "pidof"), "processes",
                                                                                 status=Status.UNKNOWN),
        Report(("uptime",), "kernel"), Report(("free",), "memory", FREE), Report(("vmstat",), "memory"),
        Report(("netstat",), "network", NETSTAT), Report(("ip", "ifconfig"), "network"),
        Report(("whoami", "id", "groups", "who", "w", "last", "users"), "identity"),
        Report(("which",), "programs", WHICH, status=Status.UNKNOWN),
        Report(("lsof",), "processes"),
        # Windows programs.
        Report(("tasklist",), "processes", platform="windows"), Report(("systeminfo",), "kernel", platform="windows"),
        Report(("whoami",), "identity", platform="windows"), Report(("hostname",), "hostname", platform="windows"),
        Report(("netstat",), "network", platform="windows"),
    ]


_SS = OptionSpec.of("hVHnralLmpiKsEZzNb0tSuwx46OeoTMk", "fADF", long_flags=(
    "--numeric", "--resolve", "--all", "--listening", "--memory", "--processes", "--info", "--tos", "--cgroup",
    "--tipcinfo", "--kill", "--summary", "--events", "--context", "--contexts", "--bpf", "--tcp", "--udp",
    "--dccp", "--raw", "--unix", "--sctp", "--vsock", "--xdp", "--mptcp", "--inet-sockets", "--packet",
    "--ipv4", "--ipv6", "--no-header", "--oneline", "--options", "--extended", "--threads", "--bpf-maps",
    "--bpf-map-id", "--no-queues"),
    long_valued=("--family", "--query", "--socket", "--diag", "--filter", "--net"))


class Ss:
    """iproute2 ``ss [OPTIONS] [FILTER]``: list sockets. ``-K``/``--kill``
    closes the sockets it lists; ``-D FILE`` dumps raw socket data to FILE,
    ``-F FILE`` reads the filter from FILE."""
    names = frozenset({"ss"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _SS)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "-V", "--help", "--version"):
            return information(call)
        effects = []
        if parsed.has("-K", "--kill"):
            effects.append(_configure("network", Text.literal("closes the sockets it lists")))
        for value in parsed.options.get("-D", []) + parsed.options.get("--diag", []):
            if value is not None:
                effects.append(Effect(Action.WRITE, call.paths.target(value.text),
                                      Value.opaque(TextKind.ANY, "socket data")))
        for value in parsed.options.get("-F", []) + parsed.options.get("--filter", []):
            if value is not None:
                effects.append(Effect(Action.READ, call.paths.target(value.text)))
        return _report(call, "network", effects=effects)


_DF = OptionSpec.of("ahHiklPTvx", "Bt", long_flags=("--all", "--human-readable", "--si", "--inodes", "--local",
                                                    "--no-sync", "--sync", "--portability", "--print-type",
                                                    "--total"),
                    long_valued=("--block-size", "--type", "--exclude-type"), long_optional=("--output",))


class Df:
    """``df [OPTIONS] [FILE...]``: space on the mounted filesystems, or on
    the ones holding FILE: it reads no file content."""
    names = frozenset({"df"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _DF)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version"):
            return information(call)
        return _report(call, "filesystems")


_DU = OptionSpec.of("0abcDhHkLlmPSsxv", "BdtX", long_flags=(
    "--null", "--all", "--apparent-size", "--bytes", "--total", "--dereference-args", "--human-readable",
    "--inodes", "--dereference", "--count-links", "--no-dereference", "--separate-dirs", "--si", "--summarize",
    "--one-file-system"),
    long_valued=("--block-size", "--max-depth", "--threshold", "--exclude-from", "--exclude", "--files0-from",
                 "--time-style"), long_optional=("--time",))


class Du:
    """``du [OPTIONS] [FILE...]``: disk usage of FILE (``.`` by default) and
    everything under it: a listing of those directories."""
    names = frozenset({"du"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _DU)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version"):
            return information(call)
        effects = [Effect(Action.READ, call.paths.target(v.text)) for name in ("-X", "--exclude-from")
                   for v in parsed.options.get(name, []) if v is not None and v.known != "-"]
        result = CommandResult(effects=effects, stdout=Value.opaque(TextKind.ANY, "disk usage"), status=Status.UNKNOWN)
        operands = [a.text for a in parsed.operands] or [Text.literal(".")]
        if parsed.has("--files0-from"):
            # The names come from the file (or standard input).
            operands = [name for v in parsed.options.get("--files0-from", []) if v is not None
                        for name in listed_names(call, v, result, call.limits.arguments)]
        result.effects += [Effect(Action.LIST, call.paths.target(text)) for text in operands]
        return result


_HOSTNAME = OptionSpec.of("aAbdfiIsyVh", "F", long_flags=(
    "--alias", "--all-fqdns", "--boot", "--domain", "--fqdn", "--long", "--ip-address", "--all-ip-addresses",
    "--short", "--yp", "--nis"), long_valued=("--file",))


class Hostname:
    """``hostname [OPTIONS] [NAME]``: print the host's name; with NAME (or
    ``-F FILE``) set it."""
    names = frozenset({"hostname"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _HOSTNAME)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "-V", "--help", "--version"):
            return information(call)
        source = parsed.value("-F", "--file")
        if source is not None:
            return CommandResult(effects=[Effect(Action.READ, call.paths.target(source.text)),
                                          _configure("hostname")], status=Status.UNKNOWN)
        if parsed.operands:
            return CommandResult(effects=[_configure("hostname", parsed.operands[0].text)], status=Status.UNKNOWN)
        return _report(call, "hostname")


_SYSCTL = OptionSpec.of("abeNnqowxAXhV", "rp", long_flags=(
    "--all", "--binary", "--ignore", "--names", "--values", "--quiet", "--write", "--deprecated", "--dry-run",
    "--load", "--system", "--pattern"), long_optional=("--load",), short_optional="p")


class Sysctl:
    """``sysctl [OPTIONS] [KEY | KEY=VALUE ...]``: read kernel parameters,
    or set them (``-w``, ``KEY=VALUE``); ``-p [FILE]`` and ``--system``
    load settings from files."""
    names = frozenset({"sysctl"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _SYSCTL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "-V", "--help", "--version"):
            return information(call)
        if parsed.has("--dry-run"):
            return _report(call, "kernel")
        effects: list[Effect] = []
        if parsed.has("-p", "--load"):
            # sysctl -p FILE...: the operands are the files to load.
            for operand in parsed.operands:
                effects.append(Effect(Action.READ, call.paths.target(operand.text)))
            parsed.operands.clear()
        for name in ("-p", "--load"):
            for value in parsed.options.get(name, []):
                # -p alone loads /etc/sysctl.conf: a file no argument names, so no file effect.
                if value is not None:
                    effects.append(Effect(Action.READ, call.paths.target(value.text)))
                effects.append(_configure("kernel", Text.literal("settings loaded from a file")))
        if parsed.has("--system"):
            effects.append(_configure("kernel", Text.literal("settings from every sysctl.d file")))
        writes = parsed.has("-w", "--write")
        for operand in parsed.operands:
            first = operand.text.segments[0] if operand.text.segments else ""
            if "=" in (first if isinstance(first, str) else "") or (writes and operand.known is None):
                key = Text.literal(first.split("=", 1)[0]) if isinstance(first, str) and "=" in first else operand.text
                effects.append(_configure("kernel", key))
        if effects:
            return CommandResult(effects=effects, stdout=Value.opaque(TextKind.ANY, "sysctl output"),
                                 status=Status.UNKNOWN)
        return _report(call, "kernel")


_DATE = OptionSpec.of("IRuh", "dfrs", long_flags=("--debug", "--rfc-email", "--utc", "--universal",
                                                  "--resolution"),
                      long_valued=("--date", "--file", "--reference", "--set"),
                      long_optional=("--iso-8601", "--rfc-3339"), short_optional="I")
_CLOCK = re.compile(r"\d{8}(?:\d{2}){0,2}(?:\.\d{2})?")


class Date:
    """``date [OPTIONS] [+FORMAT]``: print the time; ``-s``/``--set`` or a
    ``MMDDhhmm[[CC]YY][.ss]`` operand sets the clock. ``-r FILE`` shows
    FILE's time, ``-f FILE`` reads dates from FILE."""
    names = frozenset({"date"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _DATE)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version"):
            return information(call)
        effects = [Effect(Action.LIST, call.paths.target(v.text)) for v in
                   parsed.options.get("-r", []) + parsed.options.get("--reference", []) if v is not None]
        effects += [Effect(Action.READ, call.paths.target(v.text)) for v in
                    parsed.options.get("-f", []) + parsed.options.get("--file", []) if v is not None and v.known != "-"]
        setting = parsed.value("-s", "--set")
        for operand in parsed.operands:
            if operand.known is not None and operand.known.startswith("+"):
                continue
            if operand.known is not None and not _CLOCK.fullmatch(operand.known):
                return broken(call, f"invalid date '{operand.known}'")
            setting = operand
        if setting is not None:
            effects.append(_configure("clock", setting.text))
        return CommandResult(effects=effects, stdout=Value.opaque(TextKind.ANY, "the date"),
                             status=Status.UNKNOWN if setting is not None else Status.SUCCESS)


_IPCONFIG_CHANGES = {"/release", "/release6", "/renew", "/renew6", "/flushdns", "/registerdns", "/setclassid",
                     "/setclassid6"}
_IPCONFIG_READS = {"/all", "/displaydns", "/showclassid", "/showclassid6", "/allcompartments"}


class Ipconfig:
    """Windows ``ipconfig [/all | /release | /renew | /flushdns | ...]``:
    show the network configuration; ``/release``, ``/renew``, ``/flushdns``,
    ``/registerdns`` and ``/setclassid`` change it."""
    names = frozenset({"ipconfig"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = [a.known for a in call.args]
        switches = [w.casefold().replace("-", "/", 1) for w in words if w is not None and w[:1] in "/-"]
        if "/?" in switches:
            return information(call)
        unknown = [s for s in switches if s not in _IPCONFIG_CHANGES | _IPCONFIG_READS]
        if unknown:
            return unmodeled_options(call, unknown)
        changes = [s for s in switches if s in _IPCONFIG_CHANGES]
        if changes:
            return CommandResult(effects=[_configure("network", Text.literal(" ".join(changes)))],
                                 stdout=Value.opaque(TextKind.ANY, "ipconfig output"), status=Status.UNKNOWN)
        return _report(call, "network")


_WHERE_FLAGS = {"/q", "/f", "/t"}


class Where:
    """Windows ``where [/r DIR] [/q] [/f] [/t] PATTERN...``: find programs on
    the PATH, or files under DIR (``/r``), which is a search of DIR."""
    names = frozenset({"where"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        root: Arg | None = None
        patterns: list[Arg] = []
        while words:
            arg = words.pop(0)
            word = (arg.known or "").casefold()
            if word == "/?":
                return information(call)
            if word == "/r":
                if not words:
                    return broken(call, "ERROR: Invalid syntax. Value expected for '/r'.")
                root = words.pop(0)
            elif word in _WHERE_FLAGS:
                continue
            elif word.startswith("/"):
                return unmodeled_options(call, [arg.known or ""])
            else:
                patterns.append(arg)
        if not patterns:
            return broken(call, "ERROR: A search pattern must be specified.")
        if root is not None:
            return CommandResult(effects=[Effect(Action.SEARCH, call.paths.target(root.text))],
                                 stdout=Value.opaque(TextKind.ANY, "files found"), status=Status.UNKNOWN)
        return _report(call, "programs", status=Status.UNKNOWN)


class Sleep:
    """``sleep NUMBER[SUFFIX]...``: wait; nothing else."""
    names = frozenset({"sleep"})

    def run(self, call: Invocation) -> CommandResult:
        if any(a.known in ("--help", "--version") for a in call.args):
            return information(call)
        if not call.args:
            return broken(call, "missing operand")
        return CommandResult(status=Status.UNKNOWN if any(a.known is None for a in call.args) else Status.SUCCESS)


class WindowsTimeout:
    """Windows ``timeout /t SECONDS [/nobreak]``: wait."""
    names = frozenset({"timeout"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = [(a.known or "").casefold() for a in call.args]
        if "/?" in words:
            return information(call)
        if "/t" not in words:
            return broken(call, "ERROR: Invalid syntax. Default option is not allowed more than '1' time(s).")
        unknown = [w for w in words if w.startswith("/") and w not in ("/t", "/nobreak")]
        if unknown:
            return unmodeled_options(call, unknown)
        return CommandResult(status=Status.UNKNOWN)

