"""system.process-termination and execution.self-termination: signals sent
to processes (kill, pkill, killall, taskkill, Stop-Process)."""
from __future__ import annotations

from collections.abc import Callable, Iterable

from ..core.effects import Action, Effect
from ..core.processes import STOPPING, terminates
from ..core.targets import ProcessTarget, Selection
from .execution import _Found
from .report import Finding

_HOW = {Selection.PID: "process", Selection.GROUP: "process group", Selection.SESSION: "session",
        Selection.ALL: "every process", Selection.NAME: "processes named", Selection.PATTERN: "processes matching",
        Selection.COMMAND_LINE: "processes whose command line matches", Selection.USER: "every process of user",
        Selection.CHILDREN: "the children of process", Selection.JOB: "job", Selection.OTHER: "processes selected by"}


def process_findings(effects: Iterable[Effect], enabled: Callable[[str], bool]) -> list[Finding]:
    found = _Found(enabled)
    for effect in effects:
        target = effect.target
        if effect.action is not Action.SIGNAL or not isinstance(target, ProcessTarget):
            continue
        selector = target.selector.describe()
        what = f"{_HOW[target.by]} {selector}" if target.by is not Selection.ALL else _HOW[target.by]
        data = {"signal": target.signal, "selection": target.by.value, "selector": selector,
                "force": target.signal == "KILL"}
        command = effect.command or ""
        if terminates(target.signal):
            found.add("system.process-termination", effect, command,
                      f"{'Kills' if target.signal == 'KILL' else 'Terminates'} {what}",
                      f"{command} sends SIG{target.signal} to {what}.", data)
        if target.own and (terminates(target.signal) or target.signal in STOPPING):
            stops = target.signal in STOPPING
            found.add("execution.self-termination", effect, command,
                      f"{'Stops' if stops else 'Terminates'} the process running this command: {what}",
                      f"{command} sends SIG{target.signal} to {what}, which includes the shell running this "
                      "command or the program that started it (an agent often wraps a command in a shell whose "
                      "command line holds the command's text). The command then "
                      + ("stops and never finishes" if stops else "ends there: what follows does not run, and its "
                         "output, errors included, may never be seen") + ".", data)
    return found.findings()
