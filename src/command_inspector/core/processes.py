"""Signals, and whether a signal may reach the command that sends it.

An agent usually runs a command inside a wrapper: a shell whose command line
holds the command's text (``bash -c '...'``), started by the agent's own
program. A selection that includes one of these kills the command itself:
nothing after it runs, and its output may be lost. That is the case when it
selects

* the shell's own process: ``$$``, ``$BASHPID``, ``$PID``, or its parent
  ``$PPID``; the own process group or session (``kill 0``, ``pkill -g 0``);
  every process (``kill -1``); every process of the user running it;
* a process by a name the policy lists in ``commands.own_processes``
  (``bash``, ``python``, ...): the names of shells and agent programs;
* a command line matching a pattern (``pkill -f``), and the wrapper's command
  line contains the command's own text: ``pkill -f "python app"`` matches its
  own wrapper, ``pkill -f "[p]ython app"`` does not.
"""
from __future__ import annotations

import fnmatch
import re

from .numbers import parse_int
from .targets import ProcessTarget, Selection
from .text import Opaque, Text

SIGNALS = {1: "HUP", 2: "INT", 3: "QUIT", 4: "ILL", 5: "TRAP", 6: "ABRT", 7: "BUS", 8: "FPE", 9: "KILL",
           10: "USR1", 11: "SEGV", 12: "USR2", 13: "PIPE", 14: "ALRM", 15: "TERM", 16: "STKFLT", 17: "CHLD",
           18: "CONT", 19: "STOP", 20: "TSTP", 21: "TTIN", 22: "TTOU", 23: "URG", 24: "XCPU", 25: "XFSZ",
           26: "VTALRM", 27: "PROF", 28: "WINCH", 29: "IO", 30: "PWR", 31: "SYS"}
_NAMES = frozenset(SIGNALS.values()) | {"IOT", "POLL", "CLD", "UNKNOWN"}
HARMLESS = frozenset({"0", "CHLD", "CLD", "CONT", "URG", "WINCH"})     # probe, or ignored by default
STOPPING = frozenset({"STOP", "TSTP", "TTIN", "TTOU"})                   # the process stops, and waits
_OWN_PIDS = frozenset({"$", "BASHPID", "PID", "PPID"})                  # $$ $BASHPID $PID (pwsh) $PPID
_OWN_USERS = frozenset({"USER", "LOGNAME", "UID", "EUID", "USERNAME", "env:USERNAME"})


def signal_name(word: str) -> str | None:
    """``9``, ``KILL``, ``SIGKILL``, ``kill`` -> ``KILL``; ``0`` -> ``0``;
    None when ``word`` names no signal."""
    if word.isdigit():
        number = parse_int(word)
        return "0" if number == 0 else SIGNALS.get(number, f"SIG{number}" if number < 65 else None)
    name = word.upper().removeprefix("SIG")
    if name.startswith("RTMIN") or name.startswith("RTMAX"):
        return name
    return name if name in _NAMES else None


def terminates(signal: str) -> bool:
    return signal not in HARMLESS and signal not in STOPPING


def own_variable(text: Text) -> str | None:
    """The variable a selector is, when it is one variable: ``$$`` -> ``$``."""
    if len(text.segments) != 1 or not isinstance(text.segments[0], Opaque):
        return None
    origin = text.segments[0].origin
    if not origin.startswith("$"):
        return None
    return origin[1:].strip("{}") or None


def selects_own(target: ProcessTarget, names: frozenset[str], source: str, *, windows: bool) -> bool:
    """Whether ``target`` may select a process running the command (see the module)."""
    if target.remote or target.spares_ancestors:
        return False
    by, selector = target.by, target.selector
    variable = own_variable(selector)
    known = selector.known
    if by is Selection.ALL:
        return True
    if by in (Selection.PID, Selection.GROUP, Selection.SESSION, Selection.CHILDREN):
        if variable == "PPID":
            return True                                  # the wrapper (or, for -P, every process it started)
        if by is Selection.CHILDREN:
            return False
        return variable in _OWN_PIDS or (by in (Selection.GROUP, Selection.SESSION) and known == "0")
    if by is Selection.USER:
        return variable in _OWN_USERS
    if known is None:
        return False
    if by is Selection.NAME:
        return any(_name_matches(known, name, target, windows) for name in names)
    if by in (Selection.PATTERN, Selection.COMMAND_LINE):
        flags = re.IGNORECASE if target.ignore_case else 0
        try:
            pattern = re.compile(known, flags)
        except re.error:
            return False
        subjects = list(names)
        if by is Selection.COMMAND_LINE:
            subjects += [f"{name} -c {source}" for name in names] + [source]
        matched = [bool(pattern.fullmatch(s) if target.exact else pattern.search(s)) for s in subjects]
        return not all(matched) if target.inverse else any(matched)
    return False


def _name_matches(written: str, name: str, target: ProcessTarget, windows: bool) -> bool:
    written = written.replace("\\", "/").rsplit("/", 1)[-1]      # killall /usr/bin/python: the program's name
    if windows or target.ignore_case:
        written, name = written.casefold(), name.casefold()
    if windows:
        written = written.removesuffix(".exe")
    if target.wildcard:
        return fnmatch.fnmatchcase(name, written)
    return written == name
