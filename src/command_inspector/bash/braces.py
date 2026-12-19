"""Brace expansion, as bash does it before any other expansion:
``a{b,c}d`` is ``abd acd``, ``{1..3}`` is ``1 2 3``, ``{01..10..3}`` pads,
``{a..e..2}`` steps through characters.

It works on a word's parts: an unquoted literal character may be brace
syntax; quoted text (``"a,b"``, ``\\,``) and expansions (``$x``, ``$(c)``) are
opaque atoms that braces only carry along. A ``{`` with no top-level comma
and no valid sequence is literal, and the search goes on after it
(``{a}{b,c}`` is ``{a}b {a}c``). An alternative that is empty leaves no
word (``{a,}`` is ``a``), as in bash. As bash expands braces on the raw
text, letters an expansion brings after a bare ``$NAME`` join the name
(``$X{c,d}`` reads ``$Xc $Xd``).

Every word it gives is an argument, so the expansion is bounded: in words
(``cap``), in characters, and in nesting. Past a bound, the words made so
far are kept and one word that is not known stands for the rest; the
analysis reports what it could not cover. The work is linear in the word
and in what is produced: braces are matched in one pass."""
from __future__ import annotations

import bisect
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace

from ..core.numbers import parse_int
from ..shell import ast

# An atom: one unquoted character (str) or an opaque part.
Atom = str | ast.Part

_INTEGER = r"-?[0-9]+"
_SEQUENCE = re.compile(rf"({_INTEGER})\.\.({_INTEGER})(?:\.\.({_INTEGER}))?|([A-Za-z])\.\.([A-Za-z])(?:\.\.({_INTEGER}))?")
_SEQUENCE_LONGEST = 64          # longer text between braces is never a sequence
_NAME_CHAR = re.compile(r"[A-Za-z0-9_]")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
PAST_BUDGET = "brace expansion past the argument budget"


def has_braces(word: ast.Word) -> bool:
    return any(isinstance(p, ast.Lit) and not p.quoted and "{" in p.text for p in word.parts)


def expand_braces(word: ast.Word, cap: int, size: int = 65536, nesting: int = 50) -> tuple[list[ast.Word], bool]:
    """The words ``word`` expands to: at most ``cap``, at most about
    ``size`` characters made or pieces joined in all (never less than twice
    the word), and braces
    nested at most ``nesting`` deep. The flag says some were left out; then
    the last word is one that is not known."""
    if not has_braces(word):
        return [word], False
    atoms: list[Atom] = []
    for part in word.parts:
        if isinstance(part, ast.Lit) and not part.quoted:
            atoms.extend(part.text)
        else:
            atoms.append(part)
    expander = _Expander(atoms, cap, max(size, 2 * len(atoms)), nesting)
    results: list[list[Atom]] = []
    over = False
    try:
        for result in expander.combine(0, len(atoms), 0):
            results.append(result)
            if len(results) > cap:
                break
    except _Over:
        over = True
    if len(results) > cap:
        results, over = results[:cap], True
    words = [ast.Word(_parts(_join_names(result)), word.span) for result in results if result]
    if over:
        words.append(ast.Word((ast.Unknown(PAST_BUDGET),), word.span))
    return words, over


class _Over(Exception):
    """A bound was reached."""


@dataclass(frozen=True, slots=True)
class _Sequence:
    """A sequence's values, made one at a time: ``{1..1000000000}`` stops
    where the caller stops."""
    start: int
    end: int
    step: int
    width: int                     # zero-padded width; 0 for none
    letters: bool

    def __iter__(self) -> Iterator[str]:
        direction = 1 if self.end >= self.start else -1
        value = self.start
        while (value <= self.end) if direction > 0 else (value >= self.end):
            yield chr(value) if self.letters else f"{value:0{self.width}d}" if self.width else str(value)
            value += direction * self.step


@dataclass(frozen=True, slots=True)
class _Pair:
    close: int
    commas: tuple[int, ...]                 # top-level commas between the braces
    sequence: _Sequence | None = None


class _Expander:
    def __init__(self, atoms: list[Atom], cap: int, size: int, nesting: int):
        self.atoms, self.cap, self.size, self.nesting = atoms, cap, size, nesting
        self.pairs: dict[int, _Pair] = {}
        stack: list[tuple[int, list[int]]] = []
        for index, atom in enumerate(atoms):
            if atom == "{":
                stack.append((index, []))
            elif atom == "," and stack:
                stack[-1][1].append(index)
            elif atom == "}" and stack:
                start, commas = stack.pop()
                if start > 0 and atoms[start - 1] == "$":
                    continue                    # ${...} is no brace expansion
                if commas:
                    self.pairs[start] = _Pair(index, tuple(commas))
                elif index - start - 1 <= _SEQUENCE_LONGEST:
                    sequence = _sequence(atoms[start + 1:index])
                    if sequence is not None:
                        self.pairs[start] = _Pair(index, (), sequence)
        # Opens left on the stack never close: literal. A matched pair with no
        # comma and no sequence is literal too, but braces inside it may expand.
        self.starts = sorted(self.pairs)

    def combine(self, low: int, high: int, depth: int) -> Iterator[list[Atom]]:
        """The expansions of atoms[low:high]: its literal runs and the
        braces in it, combined left to right as an odometer (no recursion
        along the word)."""
        if depth > self.nesting:
            raise _Over
        segments: list[list[list[Atom]]] = []
        position = low
        while True:
            at = bisect.bisect_left(self.starts, position)
            start = self.starts[at] if at < len(self.starts) else high
            if start >= high:
                segments.append([self.atoms[position:high]])
                break
            pair = self.pairs[start]
            segments.append([self.atoms[position:start]])
            segments.append(self._options(start, pair, depth))
            position = pair.close + 1
        indexes = [0] * len(segments)
        while True:
            result: list[Atom] = []
            for segment, index in zip(segments, indexes):
                result.extend(segment[index])
            self._spend(len(result) + len(segments))     # the work, even when the words are empty ({,})
            yield result
            slot = len(segments) - 1
            while slot >= 0:
                indexes[slot] += 1
                if indexes[slot] < len(segments[slot]):
                    break
                indexes[slot] = 0
                slot -= 1
            if slot < 0:
                return

    def _options(self, start: int, pair: _Pair, depth: int) -> list[list[Atom]]:
        """What one ``{...}`` gives, at most one more than ``cap``."""
        options: list[list[Atom]] = []
        if pair.sequence is not None:
            for value in pair.sequence:
                # bash's \ in {Z..a} is an escape that quote removal leaves empty.
                options.append([ast.Lit("", True)] if value == "\\" else list(value))
                self._spend(len(value))
                if len(options) > self.cap:
                    break
            return options
        bounds = (start, *pair.commas, pair.close)
        for low, high in zip(bounds, bounds[1:]):
            for option in self.combine(low + 1, high, depth + 1):
                options.append(option)
                if len(options) > self.cap:
                    return options
        return options

    def _spend(self, count: int) -> None:
        self.size -= count
        if self.size < 0:
            raise _Over


def _sequence(inner: list[Atom]) -> _Sequence | None:
    """``{x..y[..step]}`` over integers or letters; None when it is no sequence."""
    if not all(isinstance(a, str) for a in inner):
        return None
    match = _SEQUENCE.fullmatch("".join(inner))  # type: ignore[arg-type]
    if match is None:
        return None
    if match.group(1) is not None:
        first, last, step = match.group(1), match.group(2), match.group(3)
        width = 0
        if any(re.match(r"-?0[0-9]", text) for text in (first, last)):
            width = max(len(first), len(last))       # {01..10}, {-01..2}: zero-padded to the longest
        return _Sequence(parse_int(first), parse_int(last), _step(step), width, False)
    return _Sequence(ord(match.group(4)), ord(match.group(5)), _step(match.group(6)), 0, True)


def _step(text: str | None) -> int:
    """A step's size: its sign is ignored and 0 is 1, as in bash."""
    return (abs(parse_int(text)) if text else 1) or 1


def _join_names(atoms: list[Atom]) -> list[Atom]:
    """``$X`` followed by name characters an expansion brought: one longer
    name, as bash reads the expanded text."""
    out: list[Atom] = []
    for atom in atoms:
        previous = out[-1] if out else None
        if isinstance(atom, str) and _NAME_CHAR.fullmatch(atom) and isinstance(previous, ast.Param) \
                and previous.bare and _IDENTIFIER.fullmatch(previous.name):
            out[-1] = replace(previous, name=previous.name + atom)
            continue
        out.append(atom)
    return out


def _parts(atoms: list[Atom]) -> tuple[ast.Part, ...]:
    parts: list[ast.Part] = []
    text: list[str] = []
    for atom in atoms:
        if isinstance(atom, str):
            text.append(atom)
            continue
        if text:
            parts.append(ast.Lit("".join(text), False))
            text = []
        parts.append(atom)
    if text:
        parts.append(ast.Lit("".join(text), False))
    return tuple(parts)
