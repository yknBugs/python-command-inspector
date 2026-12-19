"""Phase 1 of the CMD line parser: percent expansion of one physical line.

Rules from dbenham's description (https://stackoverflow.com/a/7970912), with
command extensions enabled:

* Batch mode: ``%%`` is ``%``; ``%0``-``%9``, ``%~mods0`` and ``%*`` are
  arguments; an undefined ``%VAR%`` and a stray ``%`` are removed.
* Command-line mode: no argument expansion and no ``%%``; an undefined
  ``%VAR%`` is left as written, and the scan goes on from the character
  after its ``%`` (so in ``%A%B%`` with A undefined, ``%B%`` may expand).
* ``%VAR:~a,b%`` takes a substring; ``%VAR:s=r%`` replaces every
  case-insensitive ``s`` (``*s`` replaces up to the first one).
  ``%VAR:=x%`` is a fatal syntax error.

Values may be any object: :func:`expand` returns pieces, and a value that is
not a string (for example an unknown value) is passed through. Substrings
and replacements of such a value go through ``derive``.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from enum import Enum
from typing import TypeVar

from ..core.numbers import parse_int

T = TypeVar("T")


class Mode(Enum):
    BATCH = "batch"
    COMMAND_LINE = "command line"


class ExpansionError(ValueError):
    """Invalid substitution syntax. CMD aborts every parsed command, and in
    batch mode the whole script."""


class LineTooLong(ValueError):
    """The expanded line is longer than cmd accepts (LONGEST_LINE): it says
    "The input line is too long." and runs none of it."""


#: The longest command line cmd.exe runs, after expansion.
LONGEST_LINE = 8191


_SUBSTRING = re.compile(r"~([+-]?\d+)?(?:,([+-]?\d+))?%")
_REPLACE = re.compile(r"(\*?)([^=]+)=([^%]*)%")
_ARGUMENT = re.compile(r"~((?:[fdpnxsatz]|\$[^:%]+:)*)([0-9])", re.IGNORECASE)


def substring(value: str, offset: str | None, length: str | None) -> str:
    size = len(value)
    start = parse_int(offset or "0")
    start = max(0, size + start) if start < 0 else min(start, size)
    if length is None:
        return value[start:]
    count = parse_int(length)
    end = size + count if count < 0 else start + count
    return value[start:max(start, min(end, size))]


def replace(value: str, star: bool, search: str, replacement: str) -> str:
    pattern = re.compile(re.escape(search), re.IGNORECASE)
    if star:
        match = pattern.search(value)
        return replacement + value[match.end():] if match else value
    return pattern.sub(lambda _: replacement, value)


def expand(line: str, lookup: Callable[[str], str | T | None], *, mode: Mode,
           arguments: Callable[[int, str], str | T | None] | None = None,
           derive: Callable[[T, str], T] | None = None, longest: int | None = None) -> list[str | T]:
    """Expand ``line``. ``lookup(name)`` gives a variable's value or None when
    undefined (names are case-insensitive: fold them in ``lookup``).
    ``arguments(index, modifiers)`` gives batch arguments; index -1 is ``%*``;
    ``modifiers`` is empty for ``%1`` and starts with ``~`` for ``%~dp1``.
    ``derive(value, operation)`` handles ``:~`` and ``:s=r`` on a non-string
    value; without it, such a value is passed through unchanged.
    ``longest``: past this many characters, LineTooLong (checked as values
    are added, so a line that would be huge is never built)."""
    pieces: list[str | T] = []
    text: list[str] = []
    batch = mode is Mode.BATCH
    added = [0]

    def emit(value: str | T | None) -> None:
        if value is None:
            return
        added[0] += len(value) if isinstance(value, str) else 1
        if longest is not None and added[0] > longest:
            raise LineTooLong()
        if isinstance(value, str):
            text.append(value)
            return
        if text:
            pieces.append("".join(text))
            text.clear()
        pieces.append(value)

    i, size = 0, len(line)
    while i < size:
        c = line[i]
        if c == "\n":
            break
        if c != "%":
            text.append(c)
            i += 1
            continue
        following = line[i + 1:i + 2]
        if batch:
            if following == "%":
                text.append("%")
                i += 2
                continue
            if following == "*":
                emit(arguments(-1, "") if arguments else None)
                i += 2
                continue
            if following.isdigit():
                emit(arguments(parse_int(following), "") if arguments else None)
                i += 2
                continue
            if following == "~":
                match = _ARGUMENT.match(line, i + 1)
                if match is None:
                    raise ExpansionError(f"invalid argument modifier at {line[i:i + 8]!r}")
                emit(arguments(parse_int(match[2]), "~" + match[1].lower()) if arguments else None)
                i = match.end()
                continue
        end = i + 1
        while end < size and line[end] not in "%:":
            end += 1
        name = line[i + 1:end]
        if end < size and line[end] == ":" and line[end + 1:end + 2] == "%":
            name += ":"
            end += 1
        if end < size and line[end] == "%":
            value = lookup(name) if name else None
            if value is not None:
                emit(value)
                i = end + 1
                continue
            if batch and name:
                i = end + 1
                continue
        elif end < size and line[end] == ":":
            value = lookup(name) if name else None
            rest = line[end + 1:]
            if value is None:
                if batch and name:
                    i = end + 1
                    continue
            elif rest.startswith(("=", "*=")):
                raise ExpansionError(f"invalid search and replace in {line[i:end + 3]!r}")
            elif match := _SUBSTRING.match(rest):
                emit(substring(value, match[1], match[2]) if isinstance(value, str)
                     else derive(value, match[0]) if derive else value)
                i = end + 1 + match.end()
                continue
            elif match := _REPLACE.match(rest):
                emit(replace(value, bool(match[1]), match[2], match[3]) if isinstance(value, str)
                     else derive(value, match[0]) if derive else value)
                i = end + 1 + match.end()
                continue
        # A "%" that starts nothing.
        if not batch:
            text.append("%")
        i += 1
    if text:
        pieces.append("".join(text))
    if longest is not None and sum(len(p) if isinstance(p, str) else 1 for p in pieces) > longest:
        raise LineTooLong()
    return pieces


def expand_text(line: str, variables: dict[str, str], *, mode: Mode,
                arguments: Sequence[str] = ()) -> str:
    """Plain-string expansion with known values (for tests and simple use)."""
    folded = {k.casefold(): v for k, v in variables.items()}

    def argument(index: int, modifiers: str) -> str | None:
        if index < 0:
            return " ".join(arguments[1:])
        return arguments[index] if index < len(arguments) else ""

    pieces = expand(line, lambda name: folded.get(name.casefold()), mode=mode, arguments=argument)
    return "".join(p for p in pieces if isinstance(p, str))
