"""Text whose content may be only partly known.

A :class:`Text` is a sequence of segments:

* ``str``: known literal text.
* :class:`Glob`: an unquoted pattern piece such as ``*`` or ``[ab]``. It is
  kept apart from literal text so that a quoted ``"*"`` never becomes a pattern.
* :class:`Opaque`: text that cannot be known statically. Its :class:`TextKind`
  states what it may contain:

  - ``SAFE``: non-empty, only ``[A-Za-z0-9._+-]``, and never ``.`` or ``..``.
    Hashes, numbers and generated names have this shape. A safe piece can be a
    single path component, but it can never change which directory a path
    points into.
  - ``ANY``: anything, including empty text, separators, whitespace and ``..``.

Values never borrow anything from the host: unknown is always explicit.

An unknown piece may carry :class:`Tag` s: what it may hold, whatever it
turned into (a file's secret through ``base64``, a download through
``tee``). Known text carries none: it is judged by what it is. Tags only
spread: no command removes them, only known content or dropped output.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from enum import Enum

SAFE_CHARACTERS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+-")


def is_safe_literal(text: str) -> bool:
    """Whether known text has the ``SAFE`` shape."""
    return bool(text) and text not in {".", ".."} and all(c in SAFE_CHARACTERS for c in text)


class TextKind(Enum):
    """What unknown text may be.

    * ``SAFE``: non-empty, only ``SAFE_CHARACTERS``, never ``.`` or ``..``.
    * ``NONEMPTY``: any characters, but never empty.
    * ``ANY``: anything, including the empty string. A variable the command
      never assigned (and the policy does not list as non-empty) is ``ANY``.
    """
    SAFE = "safe"
    NONEMPTY = "nonempty"
    ANY = "any"

    def join(self, other: TextKind) -> TextKind:
        if self is other:
            return self
        return TextKind.ANY if TextKind.ANY in (self, other) else TextKind.NONEMPTY


SECRET = "secret"            # may contain secrets: origin, the file they came from
DOWNLOADED = "downloaded"    # may contain downloaded content: origin, the destination


@dataclass(frozen=True, slots=True, order=True)
class Tag:
    """What an unknown piece may hold. ``site`` identifies the request a
    download came from (0: none), so the rules can tie its use back to it."""
    kind: str
    origin: str
    site: int = 0

    def describe(self) -> str:
        what = "may contain secrets" if self.kind == SECRET else "may contain downloaded content"
        return f"{what} ({self.origin})"


def tags_of(texts: Iterable[Text]) -> frozenset[Tag]:
    return frozenset(tag for text in texts for opaque in text.opaques for tag in opaque.tags)


@dataclass(frozen=True, slots=True)
class Opaque:
    """Unknown text.

    ``variable`` names the environment variable of the caller this text is
    the value of, when the command reads one it never assigned
    (credentials.environment-value-output).
    ``origin`` says where it came from, for explanations (``$HOME``,
    ``$(sha256sum f)``, ``stdin``). ``source`` is the absolute path of a file
    when the text is that file's content, so that later consumers can ask the
    evidence provider for it. ``candidates`` lists the texts it stands for
    when it was widened from known alternatives (empty when not known).
    ``tags`` say what it may hold (:class:`Tag`).
    """
    kind: TextKind
    origin: str
    source: str | None = None
    candidates: tuple[str, ...] = ()
    variable: str | None = None      # the caller's environment variable this is the value of
    tags: frozenset[Tag] = frozenset()

    def may_contain(self, character: str) -> bool:
        return self.kind is not TextKind.SAFE or character in SAFE_CHARACTERS


@dataclass(frozen=True, slots=True)
class Glob:
    """Unquoted pattern characters: ``*``, ``?`` or a bracket expression.
    ``dots``: whether a wildcard matches a name starting with a dot. Bash:
    never (False, without ``dotglob``). PowerShell and cmd match one, but
    skip hidden items: True when they are not skipped (``-Force``), None
    when they are and whether a name is hidden is not known (a Windows
    attribute; Git for Windows hides ``.git``)."""
    pattern: str
    dots: bool | None = False


Segment = str | Opaque | Glob


def bare_star(segments: tuple[Segment, ...]) -> bool:
    """A path part that is only ``*`` (every entry of a folder), in any shell."""
    return len(segments) == 1 and isinstance(segments[0], Glob) and segments[0].pattern == "*"

_SPACE = re.compile(r"\s")
_GLOB_PIECE = re.compile(r"\*|\?|\[(?:!|\^)?\]?[^\]]*\]")


@dataclass(frozen=True, slots=True, init=False)
class Text:
    segments: tuple[Segment, ...]

    def __init__(self, segments: Iterable[Segment] = ()):
        # Adjacent strings are joined once per run: adding them one by one
        # copies the run each time (quadratic for many pieces).
        merged: list[Segment] = []
        run: list[str] = []
        for segment in segments:
            if isinstance(segment, str):
                if segment:
                    run.append(segment)
                continue
            if run:
                merged.append(run[0] if len(run) == 1 else "".join(run))
                run = []
            merged.append(segment)
        if run:
            merged.append(run[0] if len(run) == 1 else "".join(run))
        object.__setattr__(self, "segments", tuple(merged))

    def candidates(self) -> tuple[str, ...]:
        """Every text this may be, when it is known text around one widened
        piece that remembers its alternatives; otherwise empty."""
        prefix, suffix, pieces = "", "", []
        for segment in self.segments:
            if isinstance(segment, str):
                if pieces:
                    suffix += segment
                else:
                    prefix += segment
            elif isinstance(segment, Opaque) and segment.candidates and not pieces:
                pieces = list(segment.candidates)
            else:
                return ()
        return tuple(prefix + piece + suffix for piece in pieces)

    # Construction ---------------------------------------------------------
    @staticmethod
    def literal(text: str) -> Text:
        return Text((text,))

    @staticmethod
    def opaque(kind: TextKind, origin: str, source: str | None = None, *, variable: str | None = None,
               tags: frozenset[Tag] = frozenset()) -> Text:
        return Text((Opaque(kind, origin, source, variable=variable, tags=tags),))

    @staticmethod
    def pattern(text: str, *, dots: bool | None = False) -> Text:
        """Split unquoted text into literal and :class:`Glob` segments."""
        segments: list[Segment] = []
        position = 0
        for match in _GLOB_PIECE.finditer(text):
            segments.append(text[position:match.start()])
            segments.append(Glob(match.group(), dots))
            position = match.end()
        segments.append(text[position:])
        return Text(segments)

    def __add__(self, other: Text) -> Text:
        return Text((*self.segments, *other.segments))

    # Queries --------------------------------------------------------------
    @property
    def known(self) -> str | None:
        """The text, when it is entirely known literal text."""
        if all(isinstance(s, str) for s in self.segments):
            return "".join(self.segments)  # type: ignore[arg-type]
        return None

    @property
    def is_known(self) -> bool:
        return self.known is not None

    @property
    def has_glob(self) -> bool:
        return any(isinstance(s, Glob) for s in self.segments)

    @property
    def opaques(self) -> tuple[Opaque, ...]:
        return tuple(s for s in self.segments if isinstance(s, Opaque))

    @property
    def tags(self) -> frozenset[Tag]:
        return tags_of((self,))

    def tagged(self, tags: frozenset[Tag]) -> Text:
        """Every unknown piece also carries ``tags``; known text is left as it is."""
        if not tags or not self.opaques:
            return self
        return Text(replace(s, tags=s.tags | tags) if isinstance(s, Opaque) and not tags <= s.tags else s
                    for s in self.segments)

    @property
    def kind(self) -> TextKind:
        """The narrowest kind that describes this whole text."""
        if self.may_be_empty:
            return TextKind.ANY
        if self.has_glob or any(o.kind is not TextKind.SAFE for o in self.opaques):
            return TextKind.NONEMPTY
        literal = "".join(s for s in self.segments if isinstance(s, str))
        if not self.opaques:
            return TextKind.SAFE if is_safe_literal(literal) else TextKind.NONEMPTY
        # Safe pieces joined with safe characters stay safe. Only "." and ".."
        # need care, and a non-empty safe piece can never produce them alone.
        return TextKind.SAFE if all(c in SAFE_CHARACTERS for c in literal) else TextKind.NONEMPTY

    @property
    def may_be_empty(self) -> bool:
        return all(isinstance(s, Opaque) and s.kind is TextKind.ANY for s in self.segments)

    def may_contain(self, character: str) -> bool:
        for segment in self.segments:
            if isinstance(segment, str) and character in segment:
                return True
            if isinstance(segment, Opaque) and segment.may_contain(character):
                return True
            if isinstance(segment, Glob):
                return True
        return False

    def iter_known_prefix(self) -> Iterator[str]:
        for segment in self.segments:
            if not isinstance(segment, str):
                return
            yield segment

    # Transformations ------------------------------------------------------
    def split(self, separators: str) -> list[Text] | None:
        """Split on any of ``separators``; ``None`` when an opaque piece may
        contain one, because the field boundaries are then unknown.

        Empty fields are kept, as ``cut`` and path splitting need them.
        """
        if any(s.may_contain(c) for s in self.opaques for c in separators):
            return None
        fields: list[list[Segment]] = [[]]
        for segment in self.segments:
            if isinstance(segment, str):
                pieces = re.split("[" + re.escape(separators) + "]", segment)
                fields[-1].append(pieces[0])
                fields.extend([piece] for piece in pieces[1:])
            elif isinstance(segment, Glob) and any(c in segment.pattern for c in separators):
                return None
            else:
                fields[-1].append(segment)
        return [Text(f) for f in fields]

    def strip_trailing(self, characters: str) -> Text:
        """Remove trailing literal ``characters`` (command substitution drops
        trailing newlines). An unknown tail stays as it is."""
        segments = list(self.segments)
        while segments and isinstance(segments[-1], str):
            stripped = segments[-1].rstrip(characters)
            if stripped:
                segments[-1] = stripped
                break
            segments.pop()
        return Text(segments)

    def lines(self) -> list[Text] | None:
        """Lines without terminators, like a reader that iterates lines."""
        parts = self.split("\n")
        if parts is None:
            return None
        if parts and parts[-1].segments == ():
            parts.pop()
        return parts

    def describe(self) -> str:
        """Readable form: ``build/<safe $h>``."""
        out: list[str] = []
        for segment in self.segments:
            if isinstance(segment, str):
                out.append(segment)
            elif isinstance(segment, Glob):
                out.append(segment.pattern)
            else:
                out.append(f"<{segment.kind.value} {segment.origin}>")
        return "".join(out)

    def __repr__(self) -> str:
        return f"Text({self.describe()!r})"


EMPTY = Text()


def join_kind(texts: Iterable[Text]) -> TextKind:
    kind = TextKind.SAFE
    for text in texts:
        kind = kind.join(text.kind)
    return kind


@dataclass(frozen=True, slots=True)
class Arg:
    """One command argument after expansion. ``spread`` marks an unquoted
    unknown expansion that may stand for any number of words, including none."""
    text: Text
    spread: bool = False

    @property
    def known(self) -> str | None:
        return None if self.spread else self.text.known

    def describe(self) -> str:
        text = self.text.describe()
        known = self.text.known
        if known is not None and (not known or _SPACE.search(known)):
            text = repr(known)
        return text + ("..." if self.spread else "")
