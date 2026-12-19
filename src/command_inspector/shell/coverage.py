"""Syntax a shell interpreter did not process (execution.unresolved-syntax).

The shells' syntax trees (bash's :mod:`.ast`, PowerShell's and cmd's own) are
frozen dataclasses. Each interpreter marks the nodes it runs, expands or
opens on ``ctx.coverage`` (:mod:`..core.coverage`) and the ones it finds
cannot run (a branch never taken, what follows ``exit``). Every tree parsed
for the analysis is registered with :func:`register`; once the analysis is
over, :func:`report` lists the outermost relevant nodes of each that are
neither, as diagnostics, one per kind of node. A function's body is left out
when the function never ran: code nothing calls does not run.
"""
from __future__ import annotations

import dataclasses
from typing import Any

from ..core.coverage import describe, grouped
from ..core.targets import UnknownReason


@dataclasses.dataclass(frozen=True)
class Tree:
    """One parsed source: its root, the span its diagnostics go to (the
    command running nested code), which node classes the interpreter must
    process, and which fields hold a body that runs only when called."""
    language: str
    root: Any
    anchor: Any
    relevant: tuple[type, ...]
    bodies: dict[type, tuple[str, ...]]
    # What the parser left out of the tree: (grammar node type, how many, the first one's span).
    unparsed: tuple[tuple[str, int, Any], ...] = ()


def register(ctx, tree: Tree) -> None:  # type: ignore[no-untyped-def]
    ctx.coverage.roots.append(tree)


def report(ctx) -> None:  # type: ignore[no-untyped-def]
    """Diagnostics for the syntax nothing processed; none when a budget
    stopped the analysis (budget_exceeded says the rest was not looked at)."""
    from .runtime import Diagnostic
    coverage = ctx.coverage
    if coverage.stopped or any(d.reason is UnknownReason.BUDGET_EXCEEDED for d in ctx.diagnostics):
        return
    for tree in coverage.roots:
        for kind, count, own_span in tree.unparsed:
            ctx.diagnostics.append(Diagnostic(
                UnknownReason.UNRESOLVED_SYNTAX, describe(f"{tree.language} grammar node {kind}", "", count),
                tree.anchor if tree.anchor is not None else own_span))
        gaps = coverage.gaps(tree.root, lambda node: _children(node, coverage, tree.bodies),
                             lambda node: isinstance(node, tree.relevant))
        for what, nodes in grouped(gaps, lambda node: type(node).__name__):
            span = tree.anchor if tree.anchor is not None else getattr(nodes[0], "span", None)
            ctx.diagnostics.append(Diagnostic(UnknownReason.UNRESOLVED_SYNTAX,
                                              describe(f"{tree.language} {what}", "", len(nodes)), span))


def _children(node: Any, coverage, bodies: dict[type, tuple[str, ...]]) -> list:  # type: ignore[no-untyped-def]
    if not dataclasses.is_dataclass(node) or isinstance(node, type):
        return []
    left_out = bodies.get(type(node), ())
    found: list = []
    for field in dataclasses.fields(node):
        value = getattr(node, field.name)
        if field.name in left_out and not _ran(value, coverage):
            continue                                 # a body that never ran: not called
        _collect(value, found)
    return found


def _ran(value: Any, coverage) -> bool:  # type: ignore[no-untyped-def]
    """Whether a body (a node, or a tuple holding nodes) was run."""
    found: list = []
    _collect(value, found)
    return any(coverage.visited(node) for node in found)


def _collect(value: Any, found: list) -> None:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        found.append(value)
    elif isinstance(value, (tuple, list)):
        for item in value:
            _collect(item, found)
