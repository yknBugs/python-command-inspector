"""Loops for every shell: iterate a body to a fixed point.

An iteration takes the state at the top of the loop and returns the state
that starts the next iteration, the state that leaves the loop (a false
condition), and the jumps it made. Iteration stops when a state repeats;
after ``loop_iterations`` the variables that kept changing are widened to
unknown values and the loop runs once more.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace

from ..core.effects import Reach
from ..core.state import State, Status, join_states
from ..core.text import TextKind
from ..core.values import Value
from .runtime import Context, Jump, JumpKind, Outcome

Iteration = Callable[[State], tuple[State | None, State | None, list[Jump]]]


def join_states_all(states: list[State], limits) -> State | None:  # type: ignore[no-untyped-def]
    result: State | None = None
    for state in states:
        result = join_states(result, state, limits)
    return result


def same_point(a: State, b: State) -> bool:
    return replace(a, reach=Reach.CERTAIN) == replace(b, reach=Reach.CERTAIN)


def widen(seen: list[State], current: State, limits) -> State:  # type: ignore[no-untyped-def]
    """Replace every variable that kept changing with an opaque value."""
    first = seen[0] if seen else current
    vars = dict(current.vars)
    for name, var in current.vars.items():
        before = first.vars.get(name)
        if before is None or before.value != var.value:
            vars[name] = replace(var, value=Value.opaque(var.value.kind, f"${name} after a loop"), elements=None)
    consumed = {k: (v if first.consumed.get(k) == v else None) for k, v in current.consumed.items()}
    cwd = current.cwd if first.cwd == current.cwd else Value.opaque(TextKind.ANY, "directory after a loop")
    return replace(current, vars=vars, consumed=consumed, cwd=cwd, reach=Reach.POSSIBLE)


def loop_continue(ctx: Context, body: Outcome, jumps: list[Jump], exits: list[State] | None = None,
                  entry: State | None = None) -> State | None:
    """The state that starts the next iteration; ``break`` goes to ``exits``.

    When the body cannot leave early, the next iteration starts as surely
    as this one did, whatever the body's status (as ``Outcome.after``)."""
    limits = ctx.limits
    following = join_states(body.ok, body.fail, limits)
    if following is not None and entry is not None and not body.jumps and following.reach is not entry.reach:
        following = replace(following, reach=entry.reach)
    for jump in body.jumps:
        if jump.kind is JumpKind.CONTINUE and jump.levels == 1:
            following = join_states(following, jump.state, limits)
        elif jump.kind is JumpKind.BREAK and jump.levels == 1:
            if exits is not None:
                exits.append(jump.state)
            else:
                jumps.append(jump)   # handled by fixpoint
        elif jump.kind in {JumpKind.BREAK, JumpKind.CONTINUE}:
            jumps.append(replace(jump, levels=jump.levels - 1))
        else:
            jumps.append(jump)
    return following


def fixpoint(ctx: Context, state: State, iteration: Iteration) -> Outcome:
    """Iterate to a fixed point, widening after ``loop_iterations``."""
    limits = ctx.limits
    exits: list[State] = []
    jumps: list[Jump] = []
    current: State | None = state
    seen: list[State] = []
    for count in range(limits.loop_iterations + 1):
        if current is None:
            break
        if count == limits.loop_iterations:
            current = widen(seen, current, limits)
        following, stop, iteration_jumps = iteration(current)
        for jump in iteration_jumps:
            if jump.kind is JumpKind.BREAK and jump.levels == 1:
                exits.append(jump.state)
            else:
                jumps.append(jump)
        if stop is not None:
            exits.append(stop)
        if following is None or count == limits.loop_iterations:
            break
        if any(same_point(following, earlier) for earlier in seen):
            break
        seen.append(following)
        current = following
    after = join_states_all(exits, limits)
    if after is None:
        return Outcome.unreachable(tuple(jumps))
    # The loop's status is its body's last status; a failed condition is not it.
    return Outcome(replace(after, status=Status.SUCCESS), None, tuple(jumps))
