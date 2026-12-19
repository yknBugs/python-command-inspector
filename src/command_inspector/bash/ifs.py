"""Field splitting by ``IFS``, as bash does it.

* IFS whitespace (the space, tab and newline IFS holds): a run of it ends a
  field; at the start or end of the text it is dropped.
* Any other IFS character ends a field even when that field is empty
  (``a,,b`` is three fields), taking the IFS whitespace around it along; at
  the end it adds no empty field (``a,`` is one field).
* ``IFS=`` splits nothing; IFS unset is the default, space, tab, newline.

bash ignores an ``IFS`` it inherits: only a value the command sets counts
(a child bash starts with the default, see ``api._initial_state``).
"""
from __future__ import annotations

from collections.abc import Iterator

from ..core.state import State

DEFAULT = " \t\n"


def ifs_of(state: State) -> str | None:
    """The IFS in effect; None when it is not known (set to an unknown
    value, or set on some paths only)."""
    var = state.vars.get("IFS")
    if var is None or var.is_set is False:
        return DEFAULT
    text = var.value.single
    if var.is_set is not True or text is None or text.known is None:
        return None
    return text.known


def join_character(ifs: str | None) -> str | None:
    """What ``"$*"`` and ``"${a[*]}"`` put between elements: the first IFS
    character (none for ``IFS=``); None when IFS is not known."""
    if ifs is None:
        return None
    return ifs[:1]


def runs(text: str, ifs: str) -> Iterator[tuple[str, int]]:
    """``text`` as pieces: ``(chars, -1)`` for text, ``("", hard)`` for a
    run of IFS characters holding ``hard`` non-whitespace ones."""
    i, n = 0, len(text)
    while i < n:
        if text[i] in ifs:
            j, hard = i, 0
            while j < n and text[j] in ifs:
                hard += text[j] not in DEFAULT
                j += 1
            yield "", hard
            i = j
        else:
            j = i
            while j < n and text[j] not in ifs:
                j += 1
            yield text[i:j], -1
            i = j


def read_fields(line: str, count: int, ifs: str) -> list[str]:
    """``read A B ...`` (``count`` names) of one line: each name but the
    last takes one field; the last takes the rest of the line, IFS
    whitespace stripped at both ends, or just its first field when only IFS
    whitespace and at most one other IFS character follow that."""
    if ifs == "":
        return [line] + [""] * (count - 1)
    white = "".join(c for c in DEFAULT if c in ifs)
    rest = line.lstrip(white)
    fields: list[str] = []
    while len(fields) < count - 1 and rest:
        end = 0
        while end < len(rest) and rest[end] not in ifs:
            end += 1
        fields.append(rest[:end])
        rest = rest[end:]
        # The delimiter: IFS whitespace, at most one other IFS character, IFS whitespace.
        rest = rest.lstrip(white)
        if rest and rest[0] in ifs and rest[0] not in white:
            rest = rest[1:].lstrip(white)
    if len(fields) < count:
        end = 0
        while end < len(rest) and rest[end] not in ifs:
            end += 1
        after = rest[end:]
        hard = [c for c in after if c not in white]
        if all(c in ifs for c in after) and len(hard) <= 1:
            fields.append(rest[:end])
        else:
            fields.append(rest.rstrip(white))
    return fields + [""] * (count - len(fields))
