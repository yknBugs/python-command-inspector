"""``kill``, ``pkill``, ``killall`` (procps-ng, psmisc, the bash builtin) and
Windows ``taskkill``: send a signal to processes.

Each model says which processes it selects and how (a
:class:`~..core.targets.ProcessTarget` per selection) and with which
signal. Whether a selection includes the command's own processes is decided
when the effect is recorded (:mod:`..core.processes`). Signals that do
nothing by default (``0``, ``CONT``, ``CHLD``, ``URG``, ``WINCH``) send
nothing to judge; ``STOP`` and the other stopping signals are recorded:
a stopped wrapper never finishes.

None of them writes anything to standard output that the analysis needs;
whether a process matched is not known, so the status is unknown.
"""
from __future__ import annotations

import re

from ..core.effects import Action, Effect
from ..core.processes import HARMLESS, signal_name
from ..core.state import Status
from ..core.targets import ProcessTarget, Selection
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, broken, information, unmodeled_options
from .options import OptionSpec, Parsed, parse

PKILL = OptionSpec.of(
    "cefinovxAHVL", "gGPstuUFrOq",
    long_flags=("--echo", "--count", "--full", "--ignore-case", "--newest", "--oldest", "--inverse", "--exact",
                "--ignore-ancestors", "--require-handler", "--logpidfile"),
    long_valued=("--signal", "--pgroup", "--group", "--parent", "--session", "--terminal", "--euid", "--uid",
                 "--pidfile", "--runstates", "--older", "--queue", "--ns", "--nslist", "--cgroup", "--env"))
KILLALL = OptionSpec.of(
    "eIgilqrvwV", "sunoyZ",
    long_flags=("--exact", "--ignore-case", "--process-group", "--interactive", "--list", "--quiet", "--regexp",
                "--verbose", "--wait"),
    long_valued=("--signal", "--user", "--ns", "--older-than", "--younger-than", "--context"))


def _signalled(call: Invocation, targets: list[ProcessTarget], *, status: Status = Status.UNKNOWN) -> CommandResult:
    return CommandResult(effects=[Effect(Action.SIGNAL, t) for t in targets],
                         stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=status)


def _leading_signal(words: list[Arg]) -> tuple[str | None, list[Arg]]:
    """``-9``, ``-KILL``, ``-SIGKILL`` as the first word (pkill, killall):
    the signal and the other words; (None, words) when there is none."""
    if words and words[0].known is not None and words[0].known.startswith("-") and len(words[0].known) > 2:
        name = signal_name(words[0].known[1:])
        if name is not None:
            return name, words[1:]
    if words and words[0].known == "-9":
        return "KILL", words[1:]
    return None, words


def _signal_value(arg: Arg | None) -> str | None:
    """A signal given as a value (``-s KILL``); UNKNOWN when it is not known."""
    if arg is None:
        return None
    if arg.known is None:
        return "UNKNOWN"
    return signal_name(arg.known)


class Kill:
    """``kill [-s SIG | -n NUM | -SIG] PID|%JOB...`` (the bash builtin; procps
    ``kill`` takes the same forms). ``0`` is the own process group, ``-1``
    every process, ``-N`` (after the signal) the process group N."""
    names = frozenset({"kill"})

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        signal, given = "TERM", False
        while words:
            word = words[0].known
            if word is None:
                # A signal from a variable (kill -$SIG pid), or a PID: either way, possibly.
                first = words[0].text.segments[0] if words[0].text.segments else ""
                if isinstance(first, str) and first.startswith("-") and len(words) > 1:
                    signal = "UNKNOWN"
                    words.pop(0)
                break
            if word == "--":
                words.pop(0)
                break
            if word in ("-l", "-L", "--list", "--table", "-V", "--version", "--help"):
                return information(call)
            if word in ("-s", "-n", "--signal") or word.startswith("--signal="):
                words.pop(0)
                if word.startswith("--signal="):
                    value: Arg | None = Arg(Text.literal(word.partition("=")[2]))
                elif words:
                    value = words.pop(0)
                else:
                    return broken(call, f"{word}: option requires an argument")
                signal, given = _signal_value(value) or "", True
                if not signal:
                    return broken(call, f"{value.describe() if value else ''}: invalid signal specification")
                continue
            if word in ("-p", "--pid", "-q", "--queue", "--timeout", "--verbose"):
                return unmodeled_options(call, [word])
            if word.startswith("-") and len(word) > 1 and not given:
                name = signal_name(word[1:])
                if name is None:
                    return broken(call, f"{word}: invalid signal specification")
                signal, given = name, True
                words.pop(0)
                continue
            break
        if not words:
            return broken(call, "usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ...")
        if signal in HARMLESS:
            return CommandResult(status=Status.UNKNOWN)
        targets = []
        for arg in words:
            known, text = arg.known, arg.text
            first = text.segments[0] if text.segments else ""
            if known is not None and known.startswith("%"):
                by = Selection.JOB
            elif known == "0":
                by = Selection.GROUP
            elif known == "-1":
                by = Selection.ALL
            elif isinstance(first, str) and first.startswith("-"):
                # -PGID: the process group PGID (kill -- -$$: the own group).
                by, text = Selection.GROUP, Text((first[1:], *text.segments[1:]) if first[1:]
                                                 else text.segments[1:])
            else:
                by = Selection.PID
            targets.append(ProcessTarget(text, by, signal))
        return _signalled(call, targets)


class Pkill:
    """procps-ng ``pkill [-SIG] [options] [PATTERN]``: PATTERN is an extended
    regular expression searched in the process name, or with ``-f`` in the
    whole command line. Options select by user, group, parent, session...;
    with ``-v`` every process that does not match."""
    names = frozenset({"pkill"})

    def run(self, call: Invocation) -> CommandResult:
        signal, words = _leading_signal(list(call.args))
        parsed = parse(tuple(words), PKILL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-V", "--help", "--version"):
            return information(call)
        signal = signal or _signal_value(parsed.value("--signal")) or "TERM"
        if signal in HARMLESS:
            return CommandResult(status=Status.UNKNOWN)
        if len(parsed.operands) > 1:
            return broken(call, "only one pattern can be provided")
        options = dict(ignore_case=parsed.has("-i", "--ignore-case"), exact=parsed.has("-x", "--exact"),
                       inverse=parsed.has("-v", "--inverse"), spares_ancestors=parsed.has("-A", "--ignore-ancestors"))
        criteria = _criteria(parsed)
        targets: list[ProcessTarget] = []
        if parsed.operands:
            by = Selection.COMMAND_LINE if parsed.has("-f", "--full") else Selection.PATTERN
            targets.append(ProcessTarget(parsed.operands[0].text, by, signal, **options))
        elif not criteria:
            return broken(call, "no matching criteria specified")
        else:
            targets += [ProcessTarget(text, by, signal, inverse=options["inverse"],
                                      spares_ancestors=options["spares_ancestors"]) for by, text in criteria]
        result = _signalled(call, targets)
        for pidfile in (parsed.value("-F", "--pidfile"),):
            if pidfile is not None:
                result.effects.insert(0, Effect(Action.READ, call.paths.target(pidfile.text)))
        return result


def _criteria(parsed: Parsed) -> list[tuple[Selection, Text]]:
    """pkill's selections other than the pattern: each one a ProcessTarget."""
    found = []
    for names, by in ((("-u", "--euid", "-U", "--uid"), Selection.USER), (("-g", "--pgroup"), Selection.GROUP),
                      (("-s", "--session"), Selection.SESSION), (("-P", "--parent"), Selection.CHILDREN),
                      (("-G", "--group", "-t", "--terminal", "-F", "--pidfile", "--ns", "--cgroup", "--env",
                        "-r", "--runstates", "-O", "--older"), Selection.OTHER)):
        for name in names:
            for value in parsed.options.get(name, []):
                if value is None:
                    continue
                for part in _comma_list(value.text):
                    found.append((by, part))
    if parsed.has("-n", "--newest", "-o", "--oldest") and not found:
        found.append((Selection.OTHER, Text.literal("the newest or oldest process")))
    return found


def _comma_list(text: Text) -> list[Text]:
    """``-u alice,bob``: one selector per name."""
    parts = text.split(",")
    return [p for p in parts if p.segments] if parts is not None else [text]


class Killall:
    """psmisc ``killall [-SIG] [options] NAME...``: processes whose name is
    NAME exactly (``-r``: an extended regular expression; ``-I``: in any
    case; a NAME with ``/`` is the program file). ``-u USER`` alone selects
    every process of the user."""
    names = frozenset({"killall"})

    def run(self, call: Invocation) -> CommandResult:
        signal, words = _leading_signal(list(call.args))
        parsed = parse(tuple(words), KILLALL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-V", "--help", "--version", "-l", "--list"):
            return information(call)
        signal = signal or _signal_value(parsed.value("-s", "--signal")) or "TERM"
        if signal in HARMLESS:
            return CommandResult(status=Status.UNKNOWN)
        users = [part for value in parsed.options.get("-u", []) + parsed.options.get("--user", [])
                 if value is not None for part in _comma_list(value.text)]
        regex = parsed.has("-r", "--regexp")
        ignore_case = parsed.has("-I", "--ignore-case")
        if not parsed.operands:
            if not users:
                return broken(call, "no process name specified")
            return _signalled(call, [ProcessTarget(user, Selection.USER, signal) for user in users])
        targets = [ProcessTarget(arg.text, Selection.PATTERN if regex else Selection.NAME, signal,
                                 ignore_case=ignore_case) for arg in parsed.operands]
        return _signalled(call, targets)


_TASKKILL_VALUED = {"/s", "/u", "/p", "/fi", "/pid", "/im"}
_TASKKILL_FLAGS = {"/t", "/f"}
_FILTER = re.compile(r"\s*(imagename|pid)\s+eq\s+(.+?)\s*$", re.IGNORECASE)


class Taskkill:
    """Windows ``taskkill [/s SYSTEM [/u USER [/p PASSWORD]]] {/pid ID | /im
    IMAGE | /fi FILTER}... [/t] [/f]``. Without ``/f`` it asks the process to
    close (TERM); with ``/f`` it ends it (KILL). ``/im`` takes ``*``
    wildcards; ``/s`` ends processes on another computer."""
    names = frozenset({"taskkill"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        given: dict[str, list[Arg]] = {}
        flags: set[str] = set()
        while words:
            arg = words.pop(0)
            word = arg.known
            if word is None:
                return unmodeled_options(call, [arg.describe()])
            switch = "/" + word[1:].casefold() if word[:1] in "/-" else None
            if switch == "/?":
                return information(call)
            if switch in _TASKKILL_FLAGS:
                flags.add(switch)
            elif switch in _TASKKILL_VALUED:
                if not words:
                    return broken(call, f"Missing value for '{word}' option.")
                given.setdefault(switch, []).append(words.pop(0))
            else:
                return unmodeled_options(call, [word])
        signal = "KILL" if "/f" in flags else "TERM"
        remote = "/s" in given
        targets = [ProcessTarget(a.text, Selection.PID, signal, remote=remote) for a in given.get("/pid", [])]
        targets += [ProcessTarget(a.text, Selection.NAME, signal, wildcard=True, remote=remote)
                    for a in given.get("/im", [])]
        for value in given.get("/fi", []):
            match = _FILTER.match(value.known or "")
            if match is None:
                targets.append(ProcessTarget(value.text, Selection.OTHER, signal, remote=remote))
            elif match.group(1).casefold() == "pid":
                targets.append(ProcessTarget(Text.literal(match.group(2)), Selection.PID, signal, remote=remote))
            else:
                targets.append(ProcessTarget(Text.literal(match.group(2)), Selection.NAME, signal, wildcard=True,
                                             remote=remote))
        if not targets:
            return broken(call, "The search filter cannot be recognized.")
        return _signalled(call, targets)
