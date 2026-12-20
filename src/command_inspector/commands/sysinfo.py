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

from ..core.effects import Action, Effect, Reach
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



# More programs that report: hardware, kernel modules, IPC, sessions, macOS. -------------------------

def _tool_spec(flags: str = "", valued: str = "", long_flags: str = "", long_valued: str = "", *,
               long_optional: str = "", gnu: bool = True) -> OptionSpec:
    return OptionSpec.of(flags, valued, long_flags=tuple(long_flags.split()), long_valued=tuple(long_valued.split()),
                         long_optional=tuple(long_optional.split()), gnu=gnu)


def _report_tools():  # type: ignore[no-untyped-def]
    from .filters import ARGS, NONE, Tool
    return (
        Tool(("dmidecode",), _tool_spec("quh", "stH", "--quiet --dump --no-sysfs --no-quirks",
                                        "--string --type --handle --dump-bin --from-dump --oem-string"),
             NONE, writes=("--dump-bin",), reads=("--from-dump",), report="hardware"),
        Tool(("lsmem",), _tool_spec("abJnPrh", "oS", "--all --bytes --json --noheadings --pairs --raw",
                                    "--output --split --sysroot", long_optional="--summary"), NONE, report="memory"),
        Tool(("lsmod",), _tool_spec(), NONE, report="kernel modules"),
        Tool(("lsipc",), _tool_spec("mqsgbcJlnrtPyeh", "io", "--shmems --queues --semaphores --global --bytes "
                                    "--creator --json --list --noheadings --raw --time --notruncate --numeric-perms "
                                    "--export --shell", "--id --output --time-format"), NONE, report="processes"),
        Tool(("ipcs",), _tool_spec("mqsatpclubh", "i", "--queues --shmems --semaphores --all --time --pid "
                                   "--creator --limits --summary --human --bytes", "--id"), NONE, report="processes"),
        Tool(("lslocks",), _tool_spec("bJinruH", "po", "--bytes --json --noinaccessible --noheadings --raw "
                                      "--notruncate --list-columns", "--pid --output"), NONE, report="processes"),
        Tool(("lsns",), _tool_spec("JlnruTWh", "pto", "--json --list --noheadings --raw --notruncate --nowrap "
                                   "--tree", "--task --type --output"), ARGS, report="processes"),
        Tool(("findmnt",), _tool_spec("AabcDefiJklmnrsuUvxRP", "FNOoSTtwd", "--all --ascii --bytes --canonicalize "
                                      "--df --evaluate --first-only --invert --json --list --kernel --mtab "
                                      "--noheadings --raw --fstab --submounts --notruncate --nofsroot --uniq "
                                      "--verify --verbose --real --pseudo --pairs --shadowed --tree --output-all",
                                      "--tab-file --task --options --output --source --target --types --timeout "
                                      "--direction --mountpoint", long_optional="--poll"),
             ARGS, reads=("-F", "--tab-file"), report="filesystems"),
        Tool(("pstree",), _tool_spec("aAcGhlnpgsStTuUZ", "HN", "--arguments --ascii --compact-not --vt100 "
                                     "--highlight-all --long --numeric-sort --show-pids --show-pgids "
                                     "--show-parents --thread-names --hide-threads --uid-changes --unicode "
                                     "--security-context", "--highlight-pid --ns-sort --color"),
             ARGS, report="processes"),
        Tool(("upower",), _tool_spec("edmvwh", "i", "--enumerate --dump --monitor --monitor-detail --wakeups "
                                     "--help --version", "--show-info", gnu=False), NONE, report="hardware"),
        Tool(("acpi",), _tool_spec("batcVspfkihv", "", "--battery --ac-adapter --thermal --cooling --everything "
                                   "--show-empty --fahrenheit --kelvin --details --help --version", gnu=False),
             NONE, report="hardware"),
        Tool(("mpstat",), _tool_spec("AHnTuV", "IPNo", "", "--dec"), ARGS, report="processors"),
        Tool(("iostat",), _tool_spec("cdhkmNtVxyzsH", "jpog", "--human --compact --pretty", "--dec"),
             ARGS, report="disks"),
        Tool(("glxinfo", "eglinfo"), OptionSpec(frozenset({"-B", "-i", "-l", "-s", "-t", "-v", "-h"}),
                                                frozenset({"-display"}), abbreviations=False), NONE,
             report="hardware"),
        Tool(("fastfetch",), _tool_spec("hv", "ls", "--help --version --version-raw --pipe --list-modules "
                                        "--list-logos --print-logos --show-errors",
                                        "--logo --structure --format --logo-type", gnu=False),
             NONE, report="hardware"),
        Tool(("neofetch",), OptionSpec(frozenset({"--stdout", "--off", "--help", "--version", "-v", "-vv"}),
                                       frozenset({"--ascii_distro", "--backend", "--disable", "--color_blocks"}),
                                       abbreviations=False), NONE, report="hardware"),
        Tool(("lastlog",), _tool_spec("h", "btu", "--help", "--before --time --user", gnu=False),
             NONE, report="identity"),
        # macOS.
        Tool(("sw_vers",), OptionSpec(frozenset({"-productName", "-productVersion", "-buildVersion",
                                                 "-productVersionExtra", "--productName", "--productVersion",
                                                 "--buildVersion", "--productVersionExtra"}),
                                      abbreviations=False), NONE, report="kernel"),
        Tool(("system_profiler",), OptionSpec(frozenset({"-listDataTypes", "-xml", "-json", "-nospinner",
                                                         "-usage"}), frozenset({"-detailLevel", "-timeout"}),
                                              abbreviations=False), ARGS, report="hardware"),
        Tool(("ioreg",), _tool_spec("abfilrtxSTAZ", "cdknpw", gnu=False), NONE, report="hardware"),
        Tool(("vm_stat",), _tool_spec("", "c", gnu=False), ARGS, report="memory"),
    )


_DMESG = _tool_spec("CcDdEeHkPrSTtuwWxh", "Fflns", "--clear --read-clear --console-off --show-delta --console-on "
                    "--reltime --human --kernel --nopager --raw --syslog --ctime --notime --userspace --follow "
                    "--follow-new --decode --noescape --json --force-prefix",
                    "--file --facility --level --console-level --buffer-size --time-format --since --until",
                    long_optional="--color")


class Dmesg:
    """``dmesg [OPTIONS]``: print the kernel log; ``-F FILE`` prints FILE
    instead. ``-C`` clears the log and ``-c`` clears it after printing
    (system.event-log-clear); ``-n LEVEL``, ``-D`` and ``-E`` change which
    messages reach the console."""
    names = frozenset({"dmesg"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _DMESG)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help", "--version"):
            return information(call)
        if parsed.operands:
            return broken(call, "bad usage")
        source = parsed.value("-F", "--file")
        effects = [Effect(Action.READ, call.paths.target(source.text))] if source is not None else []
        if parsed.has("-C", "--clear"):
            return CommandResult(effects=[Effect(Action.CONFIGURE, SystemTarget("kernel log", None, "eventlog"))],
                                 status=Status.UNKNOWN)
        if source is None:
            effects.append(Effect(Action.READ, SystemTarget("kernel log")))
        if parsed.has("-c", "--read-clear"):
            effects.append(Effect(Action.CONFIGURE, SystemTarget("kernel log", None, "eventlog")))
        level = parsed.value("-n", "--console-level")
        if level is not None or parsed.has("-D", "--console-off", "-E", "--console-on"):
            effects.append(_configure("kernel log", Text.literal("console level ") + level.text
                                      if level is not None else Text.literal("console messages")))
        return CommandResult(effects=effects, stdout=Value.opaque(TextKind.ANY, "kernel log"), status=Status.UNKNOWN)


_SENSORS = _tool_spec("sAujfhv", "c", "--set --no-adapter --fahrenheit --bus-list", "--config-file", gnu=False)


class Sensors:
    """lm-sensors ``sensors [CHIP...]``: temperatures, fans, voltages;
    ``-s`` sets the limits from the configuration (``-c FILE``, read)."""
    names = frozenset({"sensors"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _SENSORS)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "-v"):
            return information(call)
        effects = [Effect(Action.READ, call.paths.target(v.text)) for name in ("-c", "--config-file")
                   for v in parsed.options.get(name, []) if v is not None]
        if parsed.has("-s", "--set"):
            effects.append(_configure("hardware", Text.literal("sensor limits")))
        return _report(call, "hardware", status=Status.UNKNOWN, effects=effects)


_BLKID = _tool_spec("dghiklpV", "cosStLUnuO", "--garbage-collect --list-one --list-filesystems --probe --info "
                    "--no-encoding --lowprobe", "--cache-file --output --match-tag --match-token --label --uuid "
                    "--match-types --usages --offset --size")


class Blkid:
    """``blkid [DEVICE...]``: the filesystem type, label and UUID of block
    devices; a DEVICE named is read (its superblock). ``-c FILE`` is its
    cache, not a file it reports on."""
    names = frozenset({"blkid"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _BLKID)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "-V", "--help", "--version"):
            return information(call)
        if parsed.has("-k", "--list-filesystems"):
            return information(call)
        if not parsed.operands:
            return _report(call, "block devices", status=Status.UNKNOWN)
        return CommandResult(effects=[Effect(Action.READ, call.paths.target(o.text)) for o in parsed.operands],
                             stdout=Value.opaque(TextKind.ANY, "block device attributes"), status=Status.UNKNOWN)


class Sar:
    """sysstat ``sar [OPTIONS] [INTERVAL [COUNT]]``: activity counters;
    ``-o FILE`` also saves them to FILE, ``-f FILE`` reads saved ones."""
    names = frozenset({"sar"})

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        if any(a.known in ("-h", "--help", "-V") for a in words):
            return information(call)
        effects: list[Effect] = []
        for index, arg in enumerate(words):
            if arg.known in ("-o", "-f") and index + 1 < len(words):
                value = words[index + 1]
                if (value.known or "").startswith("-") or (value.known or "x").isdigit():
                    continue      # -o alone: the default daily file
                if arg.known == "-o":
                    effects.append(Effect(Action.WRITE, call.paths.target(value.text),
                                          Value.opaque(TextKind.ANY, "activity counters")))
                else:
                    effects.append(Effect(Action.READ, call.paths.target(value.text)))
        return _report(call, "processes", status=Status.UNKNOWN, effects=effects)


_MODINFO = _tool_spec("0adlnpVh", "Fkb", "--null --author --description --license --filename --parameters",
                      "--field --set-version --basedir")
_MODULE_FILE = re.compile(r".*\.ko(\.(xz|gz|zst))?")


class Modinfo:
    """``modinfo MODULE|FILE...``: what a kernel module is; a module given
    by path (``./m.ko``) is a file read."""
    names = frozenset({"modinfo"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _MODINFO)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "-V", "--help", "--version"):
            return information(call)
        if not parsed.operands:
            return broken(call, "missing module or filename")
        effects = []
        for operand in parsed.operands:
            first = operand.text.segments[0] if operand.text.segments else ""
            path = "/" in (first if isinstance(first, str) else "") or \
                (operand.known is not None and _MODULE_FILE.fullmatch(operand.known))
            if path:
                effects.append(Effect(Action.READ, call.paths.target(operand.text)))
        return _report(call, "kernel modules", status=Status.UNKNOWN, effects=effects)


_ROCM_CHANGES = ("--set", "--reset", "--load", "--ras")


class RocmSmi:
    """``rocm-smi``: reports the AMD GPUs; ``--set*``, ``--reset*``,
    ``-r``, ``--load FILE`` and the ``--ras*`` options change them;
    ``--save FILE`` writes their settings to FILE."""
    names = frozenset({"rocm-smi"})

    def run(self, call: Invocation) -> CommandResult:
        words = [a.known for a in call.args]
        if any(w in ("-h", "--help", "--version") for w in words):
            return information(call)
        effects = []
        for index, word in enumerate(words):
            name = (word or "").split("=", 1)[0]
            if name.startswith(_ROCM_CHANGES) or name in ("-r", "--gpureset"):
                effects.append(_configure("GPU", Text.literal(name)))
            if name in ("--save", "--load") and index + 1 < len(call.args):
                file = call.paths.target(call.args[index + 1].text)
                effects.append(Effect(Action.WRITE, file, Value.opaque(TextKind.ANY, "GPU settings"))
                               if name == "--save" else Effect(Action.READ, file))
        if not any(e.action is Action.CONFIGURE for e in effects):
            effects.append(Effect(Action.READ, SystemTarget("hardware")))
        return CommandResult(effects=effects, stdout=Value.opaque(TextKind.ANY, "GPU report"), status=Status.UNKNOWN)


_SCUTIL_READS = {"--dns", "--proxy", "--nwi", "-r"}


class Scutil:
    """macOS ``scutil --get NAME`` reports a host name, ``--set NAME
    VALUE`` sets it (ComputerName, LocalHostName, HostName); ``--dns``,
    ``--proxy``, ``--nwi`` and ``-r`` report the network. Without
    arguments it reads commands from standard input: not modeled."""
    names = frozenset({"scutil"})

    def run(self, call: Invocation) -> CommandResult:
        words = [a.known for a in call.args]
        if not words:
            return unmodeled_options(call, ["scutil (commands from standard input)"])
        first = words[0]
        if first in ("-h", "--help"):
            return information(call)
        if first == "--get":
            return _report(call, "hostname", status=Status.UNKNOWN)
        if first == "--set":
            if len(call.args) < 2:
                return broken(call, "missing name")
            return CommandResult(effects=[_configure("hostname", call.args[1].text)], status=Status.UNKNOWN)
        if first in _SCUTIL_READS:
            return _report(call, "network", status=Status.UNKNOWN)
        return unmodeled_options(call, [f"scutil {first}" if first is not None else "scutil"])


def more_report_models() -> list:  # type: ignore[type-arg]
    from .filters import ToolModel
    return [*(ToolModel(t) for t in _report_tools()), Dmesg(), Sensors(), Blkid(), Sar(), Modinfo(), RocmSmi(),
            Scutil(), Powercfg(), Tzutil(), W32tm()]


# Windows: power, time zone, clock. --------------------------------------------------------------

def _switch_words(call: Invocation) -> list[str | None]:
    """Each argument, with a leading ``-`` written as ``/``, case-folded."""
    words = []
    for arg in call.args:
        word = arg.known
        words.append(None if word is None else ("/" + word[1:] if word.startswith("-") else word).casefold())
    return words


_POWERCFG_READS = {"/l", "/list", "/q", "/query", "/aliases", "/aliasesh", "/qh", "/getactivescheme", "/a",
                   "/availablesleepstates", "/devicequery", "/lastwake", "/requests", "/waketimers",
                   "/getsecuritydescriptor"}
_POWERCFG_REPORTS = {"/batteryreport": "battery-report.html", "/energy": "energy-report.html",
                     "/sleepstudy": "sleepstudy-report.html",
                     "/systemsleepdiagnostics": "system-sleep-diagnostics.html", "/srumutil": "srumutil.csv"}
_POWERCFG_CHANGES = {"/s", "/setactive", "/x", "/change", "/h", "/hibernate", "/setacvalueindex",
                     "/setdcvalueindex", "/duplicatescheme", "/d", "/delete", "/deletesetting", "/changename",
                     "/import", "/deviceenablewake", "/devicedisablewake", "/requestsoverride",
                     "/restoredefaultschemes", "/attributes"}


class Powercfg:
    """Windows ``powercfg /COMMAND``: ``/list``, ``/query``,
    ``/getactivescheme``, ``/a``, ``/lastwake``, ``/requests`` report;
    ``/batteryreport``, ``/energy``, ``/sleepstudy``,
    ``/systemsleepdiagnostics`` and ``/srumutil`` write a report into the
    current directory (or ``/output FILE``); ``/setactive``, ``/change``,
    ``/hibernate``, ``/set*valueindex``, ``/delete``, ``/import`` ... change
    the power settings; ``/export FILE`` writes a scheme;
    ``/setsecuritydescriptor`` changes who may change them."""
    names = frozenset({"powercfg"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = _switch_words(call)
        if not words or words[0] in ("/?", "/help"):
            return information(call)
        command = words[0]
        if command is None:
            return CommandResult(effects=[Effect(Action.CONFIGURE, SystemTarget("power settings", call.args[0].text),
                                                 reach=Reach.POSSIBLE)], status=Status.UNKNOWN)
        if command in _POWERCFG_READS:
            return _report(call, "power settings", status=Status.UNKNOWN)
        if command in _POWERCFG_REPORTS:
            output = next((call.args[i + 1] for i, w in enumerate(words[:-1]) if w in ("/output", "/o")), None)
            file = output.text if output is not None else Text.literal(_POWERCFG_REPORTS[command])
            return _report(call, "power settings", status=Status.UNKNOWN, effects=[
                Effect(Action.WRITE, call.paths.target(file), Value.opaque(TextKind.ANY, "a power report"))])
        if command == "/export":
            if len(call.args) < 2:
                return broken(call, "Invalid Parameters -- try \"/?\" for help")
            return _report(call, "power settings", status=Status.UNKNOWN, effects=[
                Effect(Action.WRITE, call.paths.target(call.args[1].text), Value.opaque(TextKind.ANY, "a power scheme"))])
        if command in _POWERCFG_CHANGES:
            effects = []
            if command == "/import" and len(call.args) > 1:
                effects.append(Effect(Action.READ, call.paths.target(call.args[1].text)))
            detail = " ".join(a.known if a.known is not None else "?" for a in call.args[:3])
            effects.append(_configure("power settings", Text.literal(detail)))
            return CommandResult(effects=effects, status=Status.UNKNOWN)
        if command == "/setsecuritydescriptor":
            return CommandResult(effects=[Effect(Action.CONFIGURE, SystemTarget(
                "power settings", Text.literal("who may change them"), "security"))], status=Status.UNKNOWN)
        return unmodeled_options(call, [call.args[0].known or ""])


class Tzutil:
    """Windows ``tzutil /g`` reports the time zone, ``/l`` lists them,
    ``/s ZONE`` sets it."""
    names = frozenset({"tzutil"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = _switch_words(call)
        if not words or words[0] == "/?":
            return information(call)
        if words[0] in ("/g", "/l"):
            return _report(call, "time zone")
        if words[0] == "/s":
            if len(call.args) < 2:
                return broken(call, "Invalid syntax.")
            return CommandResult(effects=[_configure("time zone", call.args[1].text)], status=Status.UNKNOWN)
        return unmodeled_options(call, [call.args[0].known or "?"])


class W32tm:
    """Windows ``w32tm /query ...`` and ``/tz`` report the clock and its
    synchronization; ``/resync`` and ``/config`` change it; ``/register``
    and ``/unregister`` install or remove the time service."""
    names = frozenset({"w32tm"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = _switch_words(call)
        if not words or words[0] == "/?":
            return information(call)
        command = words[0]
        if command in ("/query", "/tz"):
            return _report(call, "clock", status=Status.UNKNOWN)
        if command in ("/resync", "/config"):
            return CommandResult(effects=[_configure("clock synchronization", Text.literal(command))],
                                 status=Status.UNKNOWN)
        if command in ("/register", "/unregister"):
            return CommandResult(effects=[Effect(Action.CONFIGURE, SystemTarget(
                "service", Text.literal("w32time"), "service"))], status=Status.UNKNOWN)
        return unmodeled_options(call, [call.args[0].known or "?"])
