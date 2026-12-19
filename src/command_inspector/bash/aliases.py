"""Bash aliases.

An alias replaces the first word of a simple command when that word is
written plainly: ``\\ls``, ``"ls"`` and ``l""s`` are never expanded. The
replacement is parsed with the rest of the command (``alias e='rm -rf'; e /``
runs ``rm -rf /``; ``alias e='cd /;'; e x`` runs ``cd /`` and then ``x``),
and its own commands may be aliases in turn, except the ones being expanded
(``alias ls='ls -l'`` ends). A value that ends in a blank makes the next word
an alias too (``alias sudo='sudo '``).

Expansion needs ``shopt -s expand_aliases``; ``sh``, ``bash --posix`` and
``bash -i`` set it. An alias is expanded when a line is parsed, so it applies
to the lines read after the one that defined it, and a function body keeps
the aliases there were where the function was defined (State.aliases).
Another shell (``bash -c``, a script) starts with none.

Here the replacement is parsed as the alias text followed by a placeholder
word, which the command's other words then take the place of: the text
decides where they go (an argument list, a new command after ``;``, the
right side of ``|``).
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, fields, is_dataclass, replace
from typing import Any, Callable

from ..core.effects import Span
from ..core.state import Aliases, State
from ..core.values import Value
from ..shell import ast

# Bash refuses / $ ` = and the shell's metacharacters and quotes in an alias name.
_NAME = re.compile(r"[^\s/$`=|&;()<>'\"\\]+")
_PLACEHOLDER = "__command_inspector_alias_rest"


@dataclass(frozen=True, slots=True)
class AliasedBody:
    """A function body read where aliases applied (State.functions): it
    runs with those."""
    body: ast.Node
    active: Mapping[str, tuple[Value, bool]]
    enabled: bool | None


def with_active_aliases(state: State, aliases: Aliases) -> State:
    """``state``, back on the line ``aliases`` were read with: what was
    defined since applies from the next line."""
    current = state.aliases
    if current.active is aliases.active and current.active_enabled == aliases.active_enabled:
        return state
    return replace(state, aliases=Aliases(current.defined, aliases.active, current.enabled, aliases.active_enabled))


def alias_name(word: ast.Word) -> str | None:
    """The name a plainly written word may be an alias of."""
    if len(word.parts) != 1:
        return None
    part = word.parts[0]
    if not isinstance(part, ast.Lit) or part.quoted:
        return None
    return part.text if _NAME.fullmatch(part.text) else None


def blocked(word: ast.Word) -> ast.Word:
    """The word, never an alias (as if written ``\\name``)."""
    part = word.parts[0]
    assert isinstance(part, ast.Lit)
    return replace(word, parts=(ast.Lit(part.text, True),))


def parse_value(text: str, parse: Callable[[str], Any]) -> ast.Node | None:
    """The alias text, parsed with a placeholder for the rest of the command;
    None: it does not parse (unbalanced quotes, ``if`` alone)."""
    parsed = parse(text + " " + _PLACEHOLDER)
    if parsed.errors or _find_placeholder(parsed.root) != 1:
        return None
    return parsed.root


def splice(root: ast.Node, node: ast.SimpleCommand, rest: tuple[ast.Word, ...],
           names: frozenset[str]) -> ast.Node | None:
    """``node`` with its first word replaced by the parsed alias ``root``:
    its assignments go to the first command, ``rest`` and its redirections
    take the placeholder's place. Commands named in ``names`` (the aliases
    being expanded) are not expanded again. None: the command cannot be
    written so (``X=1`` before a value that starts with ``(``)."""
    anchor = node.words[0].span
    if node.assignments and not isinstance(_leftmost(root), ast.SimpleCommand):
        return None

    def transform(item: Any, leftmost: bool) -> Any:
        if isinstance(item, Span):
            return anchor
        if isinstance(item, tuple):
            return tuple(transform(x, leftmost and index == 0) for index, x in enumerate(item))
        if isinstance(item, ast.SimpleCommand):
            words = []
            for word in item.words:
                if _is_placeholder(word):
                    words.extend(rest)
                else:
                    words.append(transform(word, False))
            if words and (name := alias_name(words[0])) is not None and name in names:
                words[0] = blocked(words[0])
            redirects = tuple(transform(r, False) for r in item.redirects)
            if any(_is_placeholder(w) for w in item.words):
                redirects += node.redirects
            assignments = tuple(transform(a, False) for a in item.assignments)
            if leftmost:
                assignments = node.assignments + assignments
            return ast.SimpleCommand(assignments, tuple(words), redirects, anchor)
        if isinstance(item, ast.Sequence):
            kept = [(transform(child, leftmost and index == 0), background, line)
                    for index, (child, background, line) in
                    enumerate(zip(item.items, item.background, item.lines or (False,) * len(item.items)))]
            # "alias e='cd /;'" alone: the placeholder's command is left with nothing to run.
            kept = [entry for entry in kept if not _empty(entry[0])] or kept[:1]
            if len(kept) == 1 and not kept[0][1]:
                return kept[0][0]
            return ast.Sequence(tuple(k[0] for k in kept), tuple(k[1] for k in kept), anchor,
                                tuple(k[2] for k in kept))
        if is_dataclass(item) and not isinstance(item, type):
            first = _first_field(item)
            return replace(item, **{f.name: transform(getattr(item, f.name), leftmost and f.name == first)
                                    for f in fields(item)})
        return item

    return transform(root, True)


def _empty(node: ast.Node) -> bool:
    return isinstance(node, ast.SimpleCommand) and not (node.assignments or node.words or node.redirects)


def _first_field(node: Any) -> str | None:
    """The field that holds the node's leftmost command."""
    if isinstance(node, (ast.AndOr,)):
        return "left"
    if isinstance(node, ast.Pipeline):
        return fields(node)[0].name
    return None


def _leftmost(node: ast.Node) -> ast.Node:
    while True:
        if isinstance(node, ast.Sequence) and node.items:
            node = node.items[0]
        elif isinstance(node, ast.AndOr):
            node = node.left
        elif isinstance(node, ast.Pipeline):
            node = getattr(node, fields(node)[0].name)[0]
        else:
            return node


def _is_placeholder(word: Any) -> bool:
    return isinstance(word, ast.Word) and len(word.parts) == 1 and isinstance(word.parts[0], ast.Lit) \
        and word.parts[0].text == _PLACEHOLDER and not word.parts[0].quoted


def _find_placeholder(item: Any) -> int:
    """How many words of simple commands are the placeholder."""
    if isinstance(item, tuple):
        return sum(_find_placeholder(x) for x in item)
    if isinstance(item, ast.SimpleCommand):
        return sum(1 for w in item.words if _is_placeholder(w))
    if isinstance(item, ast.Word):
        return 0
    if is_dataclass(item) and not isinstance(item, type):
        return sum(_find_placeholder(getattr(item, f.name)) for f in fields(item))
    return 0
