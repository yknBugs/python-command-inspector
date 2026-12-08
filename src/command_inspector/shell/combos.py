"""Alternatives together with the variable values that produced them.

All three shells run a command once per combination of the values of the
variables it uses, and narrow the state of each run to those values (see
``State.narrow``). Bash keeps the bindings on its expansion chunks; the
PowerShell and CMD interpreters use these helpers.
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import TypeVar

from ..core.limits import Limits
from ..core.state import State
from ..core.text import Text
from ..core.values import Value, split_empty

T = TypeVar("T")
Bindings = tuple[tuple[str, Text], ...]
NO_BINDINGS: Bindings = ()


def merge(a: Bindings, b: Bindings) -> Bindings | None:
    """Both sets of bindings at once; None when one variable would hold two values."""
    if not a:
        return b
    if not b:
        return a
    chosen = dict(a)
    for name, text in b:
        if chosen.setdefault(name, text) != text:
            return None
    return tuple(sorted(chosen.items(), key=lambda pair: pair[0]))


def product(lists: Sequence[Sequence[tuple[T, Bindings]]], limit: int) -> list[tuple[list[T], Bindings]] | None:
    """Every consistent combination, one item from each list; None when
    there would be more than ``limit``."""
    combos: list[tuple[list[T], Bindings]] = [([], NO_BINDINGS)]
    for options in lists:
        if len(options) == 1 and not options[0][1]:
            # One unbound item: extended in place (each list is owned here), not copied.
            for items, _ in combos:
                items.append(options[0][0])
            continue
        grown = []
        for items, bindings in combos:
            for item, more in options:
                merged = merge(bindings, more)
                if merged is not None:
                    grown.append(([*items, item], merged))
        if len(grown) > limit:
            return None
        combos = grown
    return combos


def narrow(state: State, bindings: Bindings) -> State:
    for name, text in bindings:
        state = state.narrow(name, text)
    return state


def variable_alternatives(key: str, value: Value, limits: Limits, *, may_be_empty: bool = True
                          ) -> list[tuple[Text, Bindings]]:
    """A variable's possible values, each bound to the variable when there
    are several. An unknown piece that may be empty becomes two values,
    empty and non-empty, unless ``may_be_empty`` is false."""
    options = split_empty(value, limits) if may_be_empty else value
    texts = list(options)
    if len(texts) == 1:
        return [(texts[0], NO_BINDINGS)]
    return [(text, ((key, text),)) for text in texts]

