"""Bounded sets of possible texts.

A :class:`Value` lists the texts that something may hold at one program point:
a variable, the working directory or a stream. The alternatives are mutually
exclusive; exactly one of them is the real one at run time.

Growth is bounded by :class:`~.limits.Limits`. A value with more alternatives
than ``possible_values``, or a literal longer than ``value_bytes``, is
*widened*: precision is lost, never correctness. Every operation that can
produce more than one alternative takes the limits explicitly.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

from .limits import Limits
from .text import EMPTY, Opaque, Tag, Text, TextKind, join_kind, tags_of


@dataclass(frozen=True, slots=True, init=False)
class Value:
    options: tuple[Text, ...]

    def __init__(self, options: Iterable[Text], limits: Limits | None = None, origin: str = "several values"):
        unique: list[Text] = []
        for option in options:
            if option not in unique:
                unique.append(option)
        if not unique:
            raise ValueError("a Value needs at least one alternative")
        if limits is None:
            if len(unique) > 1:
                raise ValueError("a Value with several alternatives needs explicit limits")
        else:
            unique = [_bounded(option, limits, origin) for option in unique]
            unique = list(dict.fromkeys(unique))
            if len(unique) > limits.possible_values:
                unique = [widen(unique, origin)]
        object.__setattr__(self, "options", tuple(unique))

    @staticmethod
    def literal(text: str) -> Value:
        return Value((Text.literal(text),))

    @staticmethod
    def of(text: Text) -> Value:
        return Value((text,))

    @staticmethod
    def opaque(kind: TextKind, origin: str, source: str | None = None, *, variable: str | None = None,
               tags: frozenset[Tag] = frozenset()) -> Value:
        return Value((Text.opaque(kind, origin, source, variable=variable, tags=tags),))

    def __iter__(self) -> Iterator[Text]:
        return iter(self.options)

    def __len__(self) -> int:
        return len(self.options)

    @property
    def single(self) -> Text | None:
        return self.options[0] if len(self.options) == 1 else None

    @property
    def known(self) -> tuple[str, ...] | None:
        """Every alternative as a string, when all are fully known."""
        values = tuple(option.known for option in self.options)
        return values if all(v is not None for v in values) else None  # type: ignore[return-value]

    @property
    def kind(self) -> TextKind:
        return join_kind(self.options)

    def join(self, other: Value, limits: Limits) -> Value:
        return Value((*self.options, *other.options), limits)

    def map(self, function: Callable[[Text], Text], limits: Limits) -> Value:
        return Value((function(option) for option in self.options), limits)

    def concat(self, other: Value, limits: Limits) -> Value:
        return Value((a + b for a in self.options for b in other.options), limits)

    @property
    def tags(self) -> frozenset[Tag]:
        """What the unknown parts of any alternative may hold."""
        return tags_of(self.options)

    def tagged(self, tags: frozenset[Tag]) -> Value:
        if not tags or all(not o.opaques for o in self.options):
            return self
        tagged = Value.__new__(Value)
        object.__setattr__(tagged, "options", tuple(o.tagged(tags) for o in self.options))
        return tagged

    def describe(self) -> str:
        if len(self.options) == 1:
            return self.options[0].describe()
        return "{" + " | ".join(o.describe() for o in self.options) + "}"


def join_values(values: Iterable[Value], limits: Limits) -> Value:
    return Value((option for value in values for option in value.options), limits)


def _bounded(text: Text, limits: Limits, origin: str) -> Text:
    length = sum(len(s) for s in text.segments if isinstance(s, str))
    return text if length <= limits.value_bytes else widen((text,), origin, keep=min(256, limits.value_bytes))


def concat(texts: Iterable[Text], limit: int, origin: str) -> Text:
    """The texts one after another, joined once (adding them one by one is
    quadratic). Past ``limit`` characters of known text the rest is not
    built: the result widens, with the tags of every part."""
    segments: list = []
    length = 0
    rest: list[Text] = []
    for text in texts:
        if length > limit:
            rest.append(text)
            continue
        segments.extend(text.segments)
        length += sum(len(s) for s in text.segments if isinstance(s, str))
    joined = Text(segments)
    if length <= limit:
        return joined
    tags = tags_of(rest)
    tail = Text.opaque(TextKind.ANY, origin, tags=tags) if tags else EMPTY
    return widen((joined,), origin, keep=min(256, limit)) + tail


def widen(texts: Iterable[Text], origin: str, keep: int | None = None) -> Text:
    """One text that covers every given text.

    The known prefix shared by all alternatives is kept (up to ``keep``
    characters), so 17 possible directories under ``/work/`` still widen to
    ``/work/<...>``.
    """
    texts = tuple(texts)
    prefixes = ["".join(t.iter_known_prefix()) for t in texts]
    common = prefixes[0]
    for prefix in prefixes[1:]:
        while not prefix.startswith(common):
            common = common[:-1]
    if keep is not None:
        common = common[:keep]
    remainders = [_drop_prefix(t, len(common)) for t in texts]
    # Every alternative as known text, through earlier widenings too.
    expanded: list[str] = []
    for text in texts:
        known = text.known
        options = (known,) if known is not None else text.candidates()
        if not options:
            expanded = []
            break
        expanded.extend(o[len(common):] for o in options)
    candidates = tuple(dict.fromkeys(expanded))
    if len(candidates) > _CANDIDATES:
        candidates = ()
    return Text((common,)) + Text((Opaque(join_kind(remainders), origin, None, candidates,  # type: ignore[arg-type]
                                          tags=tags_of(texts)),))


#: Widened values remember at most this many alternatives, for explanations
#: and for rules that only need the possible names (a command name).
_CANDIDATES = 256


def _drop_prefix(text: Text, count: int) -> Text:
    segments = list(text.segments)
    while count and segments:
        head = segments[0]
        assert isinstance(head, str)
        if len(head) <= count:
            count -= len(head)
            segments.pop(0)
        else:
            segments[0] = head[count:]
            count = 0
    return Text(segments)


EMPTY_VALUE = Value((EMPTY,))


def split_empty(value: Value, limits: Limits) -> Value:
    """Each piece that may be empty (``ANY``) becomes two alternatives: empty,
    and non-empty. ``rm -rf $a/$b`` with unknown ``a`` and ``b`` may then be
    seen to be ``rm -rf /``.

    Each such piece doubles the alternatives, so when they would exceed
    ``limits.possible_values`` the value is kept as it is: the split would be
    widened back into one text anyway, after exponential work."""
    total = 0
    for option in value:
        pieces = sum(1 for s in option.segments if isinstance(s, Opaque) and s.kind is TextKind.ANY)
        total += 1 << min(pieces, 62)
        if total > limits.possible_values:
            return value
    options: list[Text] = []
    for option in value:
        variants: list[list] = [[]]
        for segment in option.segments:
            if isinstance(segment, Opaque) and segment.kind is TextKind.ANY:
                filled = Opaque(TextKind.NONEMPTY, segment.origin, segment.source,
                                tuple(c for c in segment.candidates if c), segment.variable, segment.tags)
                variants = [v for base in variants for v in (base, [*base, filled])]
            else:
                variants = [[*base, segment] for base in variants]
        options.extend(Text(v) for v in variants)
    return value if len(options) == len(value.options) else Value(options, limits, "a value that may be empty")
