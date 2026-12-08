"""Functions that call themselves, in any shell.

Each running function call is a :class:`Frame`. A call to a function that is
already running is recursion. When every function in the cycle calls the
next one on every path through its body (``f(){ f; }``, the fork bomb
``:(){ :|:& };:``, ``a`` calling ``b`` calling ``a``), the recursion never
ends: a :data:`ENDLESS` effect (system.resource-exhaustion), and the call
is not followed further. Recursion behind a condition ends when the
condition says so: a call with the same arguments as a running one adds
nothing new and is not followed; one with new arguments is (within the
nesting budget), since it may reach new files.

Which calls a body makes on every path is the shell's own question: each
interpreter gives :class:`Frame` the names, and whether that call starts
a new process (a pipeline, ``&``, a subshell).
"""
from __future__ import annotations

from dataclasses import dataclass

from ..core.effects import Action, Effect, Span
from ..core.targets import SystemTarget
from ..core.text import Text

#: SystemTarget.kind of the effect of a call that never ends; FORKS when its
#: calls start processes (a fork bomb). SystemTarget.detail is the function.
ENDLESS, FORKS = "endless-calls", "endless-processes"


@dataclass(frozen=True)
class Frame:
    name: str                       # as the shell compares names (case-folded for pwsh)
    always: dict[str, bool]         # the calls its body makes on every path -> starts a process
    arguments: tuple[str, ...]      # the call's arguments, described
    span: Span | None               # where the call was made


@dataclass(frozen=True)
class Recursion:
    endless: bool                   # every call in the cycle happens on every path
    forks: bool                     # and some of them start a new process
    repeated: bool                  # the same arguments as a running call of the function
    start: Frame                    # the running call the cycle returns to


def recursion(frames: list[Frame], name: str, arguments: tuple[str, ...]) -> Recursion | None:
    """What calling ``name`` with ``arguments`` from the innermost frame is:
    None when ``name`` is not running."""
    starts = [index for index, frame in enumerate(frames) if frame.name == name]
    if not starts:
        return None
    first = starts[0]
    cycle = frames[first:]
    names = [frame.name for frame in cycle[1:]] + [name]
    links = [frame.always.get(callee) for frame, callee in zip(cycle, names)]
    endless = all(link is not None for link in links)
    forks = endless and any(links)
    repeated = any(frames[index].arguments == arguments for index in starts)
    return Recursion(endless, forks, repeated, frames[first])


def endless_effect(name: str, forks: bool) -> Effect:
    """The effect of a call that never ends."""
    return Effect(Action.CONFIGURE, SystemTarget("processes", Text.literal(name), kind=FORKS if forks else ENDLESS))
