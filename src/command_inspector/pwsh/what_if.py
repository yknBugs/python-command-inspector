"""``-WhatIf``: the cmdlet changes nothing and prints one "What if:" line
per item it would act on. What those lines tell is what the matching query
would report:

* file items it acts on (removed, moved, copied, cleared, their attributes
  changed): their names, as ``Get-Item`` (a LIST; wildcard matches keep
  their SEARCH);
* services and scheduled tasks, processes, registry keys, installed
  modules and packages, disks and volumes: ``system.read``, as
  ``Get-Service``, ``Get-Process``, ``Get-ItemProperty``,
  ``Get-InstalledModule``, ``Get-Disk``;
* modules to install: a gallery lookup, as ``Find-Module``;
* nothing for the rest: a new file, the date, the power state, the
  execution policy, an event log, a DNS cache. The line repeats what the
  command says.

Usage errors (a missing mandatory parameter) and effects nobody can tell
(``execution.*`` unknowns, a password on the command line) are kept.
"""
from __future__ import annotations

import dataclasses
from collections.abc import Callable

from ..core.effects import Action, Effect
from ..core.targets import DeviceTarget, FileTarget, ProcessTarget, SystemTarget
from ..core.text import TextKind
from ..core.values import Value
from .cmdlets import Call, Result

# What an item the cmdlet acts on tells: these actions need the item to exist.
_EXISTING = {Action.DELETE, Action.READ, Action.LIST, Action.CHANGE_METADATA}
_SUBJECTS = {"service": "services", "scheduled task": "scheduled tasks"}
_DISK_KINDS = {"format", "wipe"}


def what_if(call: Call, run: Callable[[Call], Result]) -> Result:
    """Runs the cmdlet as if without -WhatIf, and keeps what its lines tell."""
    values = {k: v for k, v in call.bound.values.items() if k != "WhatIf"}
    real = run(dataclasses.replace(call, bound=dataclasses.replace(call.bound, values=values)))
    if any(e.action is Action.REJECT for e in real.effects):
        return real
    told: list[Effect] = []
    for effect in real.effects:
        for found in _told(call, effect):
            if found not in told:
                told.append(found)
    return Result(told, output=Value.opaque(TextKind.ANY, f"What if: {call.name}"), errors=real.errors,
                  status=real.status)


def _read(subject: str, effect: Effect) -> Effect:
    return Effect(Action.READ, SystemTarget(subject), reach=effect.reach)


def _told(call: Call, effect: Effect) -> list[Effect]:
    target, action = effect.target, effect.action
    if action in (Action.UNKNOWN, Action.AUTHENTICATE):
        return [effect]
    if isinstance(target, FileTarget):
        if action is Action.SEARCH:
            return [effect]
        # A write that needs the item and changes it in place (Clear-Content) names it; a destination
        # (Move-Item, Expand-Archive: recursive) is only the text the command gives.
        in_place = action in (Action.WRITE, Action.APPEND) and not effect.clobbers and not effect.recursive
        if action in _EXISTING or in_place:
            return [Effect(Action.LIST, target, reach=effect.reach)]
        return []
    if isinstance(target, DeviceTarget):
        return [_read("disks", effect)]
    if isinstance(target, ProcessTarget):
        return [_read("processes", effect)]
    if isinstance(target, SystemTarget) and action is Action.CONFIGURE:
        kind = target.kind
        if kind == "registry":
            return [_read("registry", effect)]
        if kind == "service":
            return [_read(_SUBJECTS.get(target.subject, target.subject), effect)]
        if kind == "package-uninstall":
            return [_read("modules" if target.subject == "PowerShell module" else "packages", effect)]
        if kind == "package-install":
            from .utility_cmdlets import network
            found = network("the PowerShell Gallery")(call).effects
            return [dataclasses.replace(e, reach=effect.reach) for e in found if e.action is Action.RECEIVE]
        if kind == "account":
            return [_read("accounts", effect)]
        if kind in _DISK_KINDS or target.subject in ("disks", "volume"):
            return [_read("disks", effect)]
    return []
