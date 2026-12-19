"""Which syntax nodes an analysis processed (execution.unresolved-syntax).

Each front end marks the nodes it handles (:meth:`Coverage.visit`) and the
ones it decides cannot run (:meth:`Coverage.skip`: the dead branch of
``if False``, what follows a ``return``, the right side of ``false && x``).
Afterwards, a node under processed ones that is neither is syntax nothing
looked at: a gap in the analysis, where a fail-open hides. Gaps are reported
(LOW), so what is not modeled is at least seen; the reports are a profile of
what to model next. A function nothing calls is not a gap: its body does not
run (each front end leaves such bodies out of the walk).

When a budget stopped the analysis (:attr:`Coverage.stopped`) nothing is
reported: budget_exceeded already says the rest was not inspected.
"""
from __future__ import annotations

from collections.abc import Callable, Hashable, Iterable
from typing import Any


class Coverage:
    """Nodes visited and skipped, by a key that stays the same for one node
    (``id`` for Python objects the tree keeps alive, ``node.id`` for
    tree-sitter nodes, whose Python wrappers are made anew on each access)."""

    __slots__ = ("key", "seen", "skipped", "stopped", "roots")

    def __init__(self, key: Callable[[Any], Hashable] = id) -> None:
        self.key = key
        self.seen: set = set()
        self.skipped: set = set()
        self.stopped = False
        self.roots: list = []        # trees to check, kept alive so that their keys stay unique

    def visit(self, node: Any) -> None:
        if node is not None:
            self.seen.add(self.key(node))

    def skip(self, nodes: Iterable[Any]) -> None:
        """Nodes the analysis decided do not run: they and all below them."""
        for node in nodes:
            if node is not None:
                self.skipped.add(self.key(node))

    def visited(self, node: Any) -> bool:
        return self.key(node) in self.seen

    def gaps(self, root: Any, children: Callable[[Any], Iterable[Any]],
             relevant: Callable[[Any], bool]) -> list:
        """The outermost relevant nodes under ``root`` neither visited nor
        skipped, in source order. Below a gap nothing more is listed: one
        construct not processed is one gap."""
        found = []
        stack = [root]
        while stack:
            node = stack.pop()
            key = self.key(node)
            if key in self.skipped:
                continue
            if key not in self.seen and relevant(node):
                found.append(node)
                continue
            stack.extend(reversed(list(children(node))))
        return found


def grouped(gaps: list, label: Callable[[Any], str]) -> list[tuple[str, list]]:
    """Gaps by construct, in the order each first appears: one finding per
    construct, not per node (a file with many of one kind is one finding)."""
    groups: dict[str, list] = {}
    for node in gaps:
        groups.setdefault(label(node), []).append(node)
    return list(groups.items())


def describe(what: str, where: str, count: int) -> str:
    """``Python Subscript at line 4 (and 2 more)``."""
    more = f" (and {count - 1} more)" if count > 1 else ""
    return f"{what} {where}{more}" if where else f"{what}{more}"
