"""Path patterns for the policy's path lists, matched against partly known paths.

Pattern syntax:

* ``*`` matches any characters, separators included: ``*/.git/*`` is every
  file in every Git directory, and ``/tmp/*`` everything below ``/tmp``.
* ``?`` matches one character: ``?:/Windows`` is the Windows folder of every
  drive.
* Anything else is literal: ``/`` is exactly the root folder.
* A leading ``~`` is the home directory (``$HOME``, or ``%USERPROFILE%`` for
  Windows paths), and every other user's home folder as well (``/home/NAME``,
  ``/Users/NAME``, ``/root``, ``C:\\Users\\NAME``). Without a known home
  directory, a path under ``$HOME`` has the root ``~`` and matches it.
* For Windows paths, ``\\`` and ``/`` are the same and case is ignored.

A path may be only partly known: a component may be a glob (``*.conf``) or
a safe unknown piece (a digest, a generated name). Matching then answers
:attr:`Match.YES` when every possible path matches, :attr:`Match.NO` when
none does, and :attr:`Match.MAYBE` otherwise.
"""
from __future__ import annotations

import bisect
import functools
import re

from collections.abc import Iterable
from dataclasses import dataclass
from enum import IntEnum

from .paths import FsPath, PathStyle
from .text import SAFE_CHARACTERS, Glob, Opaque, TextKind


class Match(IntEnum):
    NO = 0
    MAYBE = 1
    YES = 2


# A character class is "all", "nonsep" (anything but a separator), "safe"
# (SAFE_CHARACTERS) or one literal character. The "opaque" classes are the
# unknown values of a path (a digest, a generated name): see _intersects.
_ALL, _NONSEP, _SAFE = "\x00all", "\x00nonsep", "\x00safe"
_ENTRY_START = "\x00entry-start"     # a wildcard's first character of a name: not "/" or "."
# Zero-width: the next character is not "." (or "/"). Before a leading star
# ("*git", "*??"), whose name may start with what follows the star but never with a dot.
_NO_DOT = "\x00no-dot"
# Bracket expressions, followed by their members as ranges: each range is two
# characters, its first and last (``[a-z_]`` is "az__"), sorted and disjoint.
# Never one character per member: ``[A-\U0010FFFF]`` has a million.
_SET, _NOT_SET = "\x00set:", "\x00not-set:"
_OPAQUE_SAFE, _OPAQUE_ANY = "\x00opaque-safe", "\x00opaque-any"
_LAST_CODE_POINT = 0x10FFFF


def _set_class(prefix: str, ranges: Iterable[tuple[int, int]]) -> str:
    """A bracket class from ``(first, last)`` code point ranges, merged."""
    merged: list[list[int]] = []
    for low, high in sorted(r for r in ranges if r[0] <= r[1]):
        if merged and low <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], high)
        else:
            merged.append([low, high])
    return prefix + "".join(chr(low) + chr(high) for low, high in merged)


@functools.lru_cache(maxsize=4096)
def _set_ranges(cls: str) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """A bracket class's range starts and ends."""
    body = cls[len(_SET):] if cls.startswith(_SET) else cls[len(_NOT_SET):]
    return tuple(ord(c) for c in body[0::2]), tuple(ord(c) for c in body[1::2])


def _in_set(cls: str, ch: str) -> bool:
    lows, highs = _set_ranges(cls)
    index = bisect.bisect_right(lows, ord(ch)) - 1
    return index >= 0 and ord(ch) <= highs[index]


def _without(cls: str, ch: str) -> str:
    """The class without one character (as a member)."""
    prefix = _SET if cls.startswith(_SET) else _NOT_SET
    point, ranges = ord(ch), []
    for low, high in zip(*_set_ranges(cls)):
        ranges += [(low, min(high, point - 1)), (max(low, point + 1), high)] if low <= point <= high else [(low, high)]
    return _set_class(prefix, ranges)


def _with(cls: str, ch: str) -> str:
    prefix = _SET if cls.startswith(_SET) else _NOT_SET
    return _set_class(prefix, [*zip(*_set_ranges(cls)), (ord(ch), ord(ch))])


def _accepts(cls: str, ch: str) -> bool:
    if cls in (_ALL, _OPAQUE_ANY):
        return True
    if cls == _NONSEP:
        return ch != "/"
    if cls in (_ENTRY_START, _NO_DOT):
        return ch not in "/."
    if cls.startswith(_SET):
        return _in_set(cls, ch)
    if cls.startswith(_NOT_SET):
        return ch != "/" and not _in_set(cls, ch)
    if cls in (_SAFE, _OPAQUE_SAFE):
        return ch in SAFE_CHARACTERS
    return cls == ch


def _opaque(token: _Token) -> bool:
    return token.cls in (_OPAQUE_SAFE, _OPAQUE_ANY)


def _literal_token(token: _Token) -> bool:
    return not token.cls.startswith("\x00")


@dataclass(frozen=True, slots=True)
class _Token:
    cls: str
    repeat: bool          # zero or more (a star); otherwise exactly one


_Tokens = tuple[_Token, ...]


def _squeezed(tokens: Iterable[_Token]) -> _Tokens:
    """The tokens with a run of the same star as one: they match the same,
    and a run makes every matching step visit each of them."""
    out: list[_Token] = []
    for token in tokens:
        if token.repeat and out and out[-1] == token:
            continue
        out.append(token)
    return tuple(out)


def _closure(tokens: _Tokens, states: Iterable[int]) -> frozenset[int]:
    out, pending = set(), list(states)
    while pending:
        state = pending.pop()
        if state in out:
            continue
        out.add(state)
        if state < len(tokens) and tokens[state].repeat:
            pending.append(state + 1)
    return frozenset(out)


def _step(tokens: _Tokens, state: int, ch: str) -> list[int]:
    if state >= len(tokens) or not _accepts(tokens[state].cls, ch):
        return []
    if tokens[state].cls == _NO_DOT:
        # Zero-width: ch is not a dot, and the tokens after it take ch.
        return [n for s in _closure(tokens, [state + 1]) for n in _step(tokens, s, ch)]
    return [state] if tokens[state].repeat else [state + 1]


@functools.lru_cache(maxsize=4096)
def _regex(tokens: _Tokens) -> re.Pattern[str] | None:
    """The token list as a regular expression; None when it holds an unknown value."""
    parts = []
    for token in tokens:
        cls = token.cls
        if not cls.startswith("\x00"):
            part = re.escape(cls)
        elif cls == _ALL:
            part = "."
        elif cls == _NONSEP:
            part = "[^/]"
        elif cls == _ENTRY_START:
            part = "[^/.]"
        elif cls == _NO_DOT:
            parts.append("(?=[^/.])")
            continue
        elif cls == _SAFE:
            part = "[" + "".join(re.escape(c) for c in sorted(SAFE_CHARACTERS)) + "]"
        elif cls.startswith(_SET):
            members = _regex_ranges(cls)
            part = "[" + members + "]" if members else "(?!)"
        elif cls.startswith(_NOT_SET):
            part = "[^/" + _regex_ranges(cls) + "]"
        else:
            return None       # an unknown value
        parts.append(part + ("*" if token.repeat else ""))
    return re.compile("".join(parts), re.DOTALL)


def _regex_ranges(cls: str) -> str:
    return "".join(re.escape(chr(low)) if low == high else f"{re.escape(chr(low))}-{re.escape(chr(high))}"
                   for low, high in zip(*_set_ranges(cls)))


@functools.lru_cache(maxsize=4096)
def _alphabet(classes: frozenset[str]) -> tuple[str, ...]:
    """One character for each set of characters that ``classes`` all treat
    alike: only those choices can change whether two patterns meet, so the
    search never tries the members of a bracket one by one. The candidates
    are the starts of the intervals the classes' edges cut the code points
    into; those every class answers the same for are kept once."""
    points = {0}

    def add(low: int, high: int) -> None:
        points.add(low)
        points.add(high + 1)

    for ch in "/.":
        add(ord(ch), ord(ch))
    for cls in classes:
        if not cls.startswith("\x00"):
            add(ord(cls), ord(cls))
        elif cls.startswith((_SET, _NOT_SET)):
            for low, high in zip(*_set_ranges(cls)):
                add(low, high)
        elif cls in (_SAFE, _OPAQUE_SAFE):
            for ch in SAFE_CHARACTERS:
                add(ord(ch), ord(ch))
    ordered = sorted(classes)
    seen, out = set(), []
    for point in sorted(points):
        if point > _LAST_CODE_POINT:
            break
        ch = chr(point)
        signature = tuple(_accepts(cls, ch) for cls in ordered)
        if signature not in seen:
            seen.add(signature)
            out.append(ch)
    return tuple(out)


def _intersects(a: _Tokens, b: _Tokens) -> bool:
    """Whether some string matches both token lists.

    An unknown value in ``b`` (a digest, a counter, a generated name) may
    meet a wildcard of ``a`` but never stands in for literal text of ``a``:
    ``build/$(sha256sum f)`` is not taken to be ``build/AGENTS.md``. A glob
    is different: it matches whatever exists, so ``/home/*`` may be
    ``/home/u``."""
    # Fast path: a fully literal side is one string; the other side either
    # accepts it or not. (Unknown values have their own rule, below.)
    if all(_literal_token(t) for t in b):
        pattern = _regex(a)
        if pattern is not None:
            return pattern.fullmatch("".join(t.cls for t in b)) is not None
    elif all(_literal_token(t) for t in a) and not any(_opaque(t) for t in b):
        pattern = _regex(b)
        if pattern is not None:
            return pattern.fullmatch("".join(t.cls for t in a)) is not None
    alphabet = _alphabet(frozenset(t.cls for t in a) | frozenset(t.cls for t in b))
    start = [(i, j) for i in _closure(a, [0]) for j in _closure(b, [0])]
    seen, pending = set(start), list(start)
    while pending:
        i, j = pending.pop()
        if i == len(a) and j == len(b):
            return True
        if j < len(b) and _opaque(b[j]) and i < len(a) and _literal_token(a[i]):
            # The unknown value would have to spell the literal: not taken.
            choices: set[str] = set()
        else:
            choices = alphabet
        for ch in choices:
            for ni in _closure(a, _step(a, i, ch)):
                for nj in _closure(b, _step(b, j, ch)):
                    if (ni, nj) not in seen:
                        seen.add((ni, nj))
                        pending.append((ni, nj))
    return False


def _covers(pattern: _Tokens, prefix: str) -> bool:
    """Whether the pattern matches every string that starts with ``prefix``:
    the pattern ends in stars (``_ALL``) and the part before them matches
    some start of ``prefix``. One anchored regex search decides it, at C
    speed: the prefix may be a very long path."""
    tail = len(pattern)
    while tail and pattern[tail - 1].repeat and pattern[tail - 1].cls == _ALL:
        tail -= 1
    if tail == len(pattern):
        return False
    head = _regex(pattern[:tail])
    if head is not None:
        return head.match(prefix) is not None
    states = _closure(pattern, [0])
    for ch in prefix:
        states = _closure(pattern, [n for s in states for n in _step(pattern, s, ch)])
    return any(s < len(pattern) and all(t.repeat and t.cls == _ALL for t in pattern[s:]) for s in states)


def _literal(text: str) -> _Tokens:
    return tuple(_Token(c, False) for c in text)


def normalize(text: str, style: PathStyle) -> str:
    return text.replace("\\", "/").casefold() if style is PathStyle.WINDOWS else text


@dataclass(frozen=True, slots=True)
class PathPattern:
    """One policy pattern, as written."""
    text: str

    def tokens(self, style: PathStyle, home: str | None) -> _Tokens | None:
        return _pattern_tokens(self.text, style, home)

    def anchor(self, style: PathStyle, home: str | None) -> str | None:
        """The folder every match is in: the literal start up to its last
        separator (``~/.ssh`` for ``~/.ssh/*``). None when the pattern starts
        with a wildcard."""
        return _pattern_anchor(self.text, style, home)


@functools.lru_cache(maxsize=4096)
def _pattern_tokens(text: str, style: PathStyle, home: str | None) -> _Tokens | None:
    """A policy pattern's tokens, built once per pattern, style and home."""
    user: tuple[_Token, ...] = ()
    if text.startswith("~") and (len(text) == 1 or text[1] in "/\\"):
        if home is None:
            return None
        if home.startswith(_ANY_USER):
            # Some user's home folder: the prefix, then one folder name.
            prefix = _pattern_tokens(home[len(_ANY_USER):], style, None) or ()
            user = prefix + (_Token(_ENTRY_START, False), _Token(_NONSEP, True))
            text = text[1:]
        else:
            text = home.rstrip("/\\") + text[1:]
            if text == "~":                 # the unknown home itself: its root is "~/"
                text = "~/"
    text = normalize(text, style)
    return user + _squeezed(_Token(_ALL, True) if c == "*" else _Token(_ALL, False) if c == "?" else _Token(c, False)
                            for c in text)


# ``~`` in a pattern also names every other user's home folder: writing
# /home/bob/.ssh/authorized_keys is sensitive whoever runs the command.
_ANY_USER = "\x00any-user:"
_OTHER_HOMES = {PathStyle.POSIX: (_ANY_USER + "/home/", _ANY_USER + "/Users/", "/root"),
                PathStyle.WINDOWS: (_ANY_USER + "?:/Users/",)}


@functools.lru_cache(maxsize=4096)
def _pattern_anchor(text: str, style: PathStyle, home: str | None) -> str | None:
    tokens = _pattern_tokens(text, style, home)
    if tokens is None:
        return None
    prefix = []
    for token in tokens:
        if token.cls.startswith("\x00"):
            break
        prefix.append(token.cls)
    text = "".join(prefix)
    cut = text.rfind("/")
    if cut < 0:
        return None
    return text[:cut] or "/"


@dataclass(frozen=True, slots=True)
class PathShape:
    """A path as a pattern of what it may be, plus its fully known start."""
    tokens: _Tokens
    known: str                 # the literal start, up to the first unknown character
    exact: bool                # no unknown part at all
    globbed: bool              # some unknown part is a glob (a set of existing names)
    folder: FsPath             # the deepest folder known to contain it
    style: PathStyle


# An 8.3 short name (PROGRA~1, MYDOCU~2.TXT): the start of a long name.
_SHORT_NAME = re.compile(r"([^~\s.]{1,6})~[1-9][0-9]{0,5}(?:\.[^.\s]{1,3})?")


def _short_name_tokens(name: str) -> list[_Token] | None:
    """The long names an 8.3 name may stand for: its first characters, in
    order, with spaces and dots between them (``Program Files`` is
    ``PROGRA~1``), then anything."""
    match = _SHORT_NAME.fullmatch(name)
    if match is None:
        return None
    tokens: list[_Token] = []
    for ch in normalize(match.group(1), PathStyle.WINDOWS):
        tokens += [_Token(ch, False), _Token(_set_class(_SET, [(32, 32), (46, 46)]), True)]
    return tokens + [_Token(_NONSEP, True)]


_LONGEST_SHAPE = 256


def shape(path: FsPath) -> PathShape:
    """Windows names are matched as the system reads them: a named stream
    (``a.txt:s``) is part of its file, and an 8.3 short name
    (``PROGRA~1``) may be any long name it abbreviates, like a glob."""
    style = path.style
    tokens: list[_Token] = list(_literal(normalize(path.root, style)))
    exact = True
    globbed = False
    known_parts = 0
    for index, part in enumerate(path.parts):
        if index:
            tokens.append(_Token("/", False))
        literal_part = True
        short = _short_name_tokens(part.known) if style is PathStyle.WINDOWS and part.known is not None else None
        if short is not None:
            tokens.extend(short)
            literal_part, globbed = False, True
            exact = False
            continue
        name: list[_Token] = []
        for segment in part.segments:
            if isinstance(segment, str) and style is PathStyle.WINDOWS and ":" in segment:
                name.extend(_literal(normalize(segment.split(":", 1)[0], style)))
                break                                   # a stream of the file
            if isinstance(segment, str):
                name.extend(_literal(normalize(segment, style)))
            elif isinstance(segment, Glob):
                literal_part = False
                globbed = True
                name.extend(_glob_tokens(segment.pattern))
            elif isinstance(segment, Opaque):
                literal_part = False
                cls = _OPAQUE_SAFE if segment.kind is TextKind.SAFE else _OPAQUE_ANY
                name += [_Token(cls, False), _Token(cls, True)]
        if part.segments and isinstance(part.segments[0], Glob) and part.segments[0].dots is False:
            # The whole name, with what follows the glob ("*" then "git"): its start.
            name = _hide_dot_entries(name)
        tokens.extend(name)
        if literal_part and exact:
            known_parts = index + 1
        exact = exact and literal_part
    known = "".join(t.cls for t in _prefix(tokens))
    folder = path if exact else FsPath(style, path.root, path.parts[:known_parts])
    shaped = _squeezed(tokens)
    if not exact and len(shaped) > _LONGEST_SHAPE:
        # Matching a partly known path costs its length for every policy pattern;
        # past this, the rest of it may be anything (a match turns into a maybe).
        shaped = (*shaped[:_LONGEST_SHAPE], _Token(_ALL, True))
    return PathShape(shaped, known, exact, globbed, folder, style)


def _prefix(tokens: list[_Token]) -> list[_Token]:
    out = []
    for token in tokens:
        if token.cls.startswith("\x00"):
            break
        out.append(token)
    return out


def _hide_dot_entries(tokens: list[_Token]) -> list[_Token]:
    """A wildcard never matches the leading "." of a name (Bash without
    ``dotglob``; PowerShell and cmd wildcards, ``Glob.dots``, may), and a
    name made of wildcards only is never empty."""
    if not tokens:
        return tokens
    first, rest = tokens[0], tokens[1:]
    if not first.repeat:
        if first.cls == _NONSEP:
            return [_Token(_ENTRY_START, False), *rest]
        if first.cls.startswith(_SET):
            return [_Token(_without(first.cls, "."), False), *rest]
        if first.cls.startswith(_NOT_SET):
            return [_Token(_with(first.cls, "."), False), *rest]
        return tokens
    # A leading "*": the name, whatever its first character comes from (the
    # star, or what follows an empty star: "*git", "*??", "*[a-g]it"), does not
    # start with "."; and it is not empty.
    return [_Token(_NO_DOT, False), *tokens]


def _bracket(body: str, prefix: str) -> str:
    """The class of a bracket expression body (without the brackets), as ranges."""
    chars: set[str] = set()
    ranges: list[tuple[int, int]] = []
    i = 0
    while i < len(body):
        if body.startswith("[:", i):
            end = body.find(":]", i + 2)
            if end > 0:
                name = body[i + 2:end]
                chars.update({"alpha": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                              "digit": "0123456789", "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                              "lower": "abcdefghijklmnopqrstuvwxyz",
                              "alnum": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                              "space": " \t", "punct": "!\"#$%&'()*+,-.:;<=>?@[\\]^_`{|}~"}.get(name, ""))
                i = end + 2
                continue
        if i + 2 < len(body) and body[i + 1] == "-":
            ranges.append((ord(body[i]), ord(body[i + 2])))
            i += 3
            continue
        chars.add(body[i])
        i += 1
    return _without(_set_class(prefix, [*ranges, *((ord(c), ord(c)) for c in chars)]), "/")


def _glob_tokens(pattern: str) -> list[_Token]:
    tokens, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            if not tokens or tokens[-1] != _Token(_NONSEP, True):    # ** is *: one star, not a run to explore
                tokens.append(_Token(_NONSEP, True))
        elif c == "?":
            tokens.append(_Token(_NONSEP, False))
        elif c == "[":
            negate = pattern[i + 1:i + 2] in ("!", "^")
            start = i + 2 if negate else i + 1
            end = pattern.find("]", start + 1)    # a "]" right after "[" is a member
            if end < 0:
                tokens.append(_Token("[", False))
            else:
                tokens.append(_Token(_bracket(pattern[start:end], _NOT_SET if negate else _SET), False))
                i = end
        elif c == "\\" and i + 1 < len(pattern):
            i += 1
            tokens.append(_Token(pattern[i], False))
        else:
            tokens.append(_Token(c, False))
        i += 1
    return tokens


def match(pattern: PathPattern, target: PathShape, home: str | None) -> Match:
    """Whether ``target`` is a path the pattern names."""
    tokens = pattern.tokens(target.style, home)
    if tokens is None:
        return Match.NO
    if target.exact:
        # Every token is literal, and ``known`` is the whole path: one cached expression decides.
        pattern_regex = _regex(tokens)
        if pattern_regex is not None:
            return Match.YES if pattern_regex.fullmatch(target.known) else Match.NO
        return Match.YES if _intersects(tokens, target.tokens) else Match.NO
    if _covers(tokens, target.known):
        return Match.YES
    return Match.MAYBE if _intersects(tokens, target.tokens) else Match.NO


def affects(pattern: PathPattern, target: PathShape, home: str | None, recursive: bool) -> Match:
    """Whether an operation on ``target`` reaches a path the pattern names.

    A recursive operation also reaches what is below the target: a path the
    pattern names inside it (``rm -rf .git`` against ``*/.git/*``), or the
    pattern's anchor folder when the target contains it (``rm -rf ~``
    against ``~/.ssh/*``). Patterns that start with a wildcard are not
    assumed to match something below every folder."""
    direct = match(pattern, target, home)
    if not recursive or direct is Match.YES:
        return direct
    pattern = _on_drive(pattern, target)
    tokens = pattern.tokens(target.style, home)
    if tokens is None:
        return direct
    inside = target.tokens + (_Token("/", False), _Token("\x02", False))
    below = Match.NO
    if _intersects(tokens, inside):
        below = Match.YES if target.exact else Match.MAYBE
    anchor = pattern.anchor(target.style, home)
    if anchor is not None:
        for ancestor in _text_ancestors(anchor):
            if _intersects(_literal(ancestor), target.tokens):
                below = max(below, Match.YES if target.exact else Match.MAYBE)
                break
    return max(direct, below)


def _on_drive(pattern: PathPattern, target: PathShape) -> PathPattern:
    """``?:/Windows/*`` on a path of drive C: is ``C:/Windows/*``: its anchor
    folder is then known (rd /s /q C:\ reaches it)."""
    known = target.known
    if target.style is PathStyle.WINDOWS and pattern.text[:2] == "?:" and len(known) >= 2 and known[1] == ":" \
            and known[0].isalpha():
        return PathPattern(known[0] + pattern.text[1:])
    return pattern


def _text_ancestors(folder: str) -> list[str]:
    """A pattern's anchor ``/a/b`` and its ancestors: ``/a/b``, ``/a``, ``/``."""
    out = [folder]
    while True:
        cut = folder.rstrip("/").rfind("/")
        if cut < 0:
            return out
        parent = folder[:cut + 1] if cut == folder.find("/") else folder[:cut]
        if parent == folder or not parent:
            return out
        out.append(parent)
        folder = parent


def _ancestors(folder: FsPath) -> list[str]:
    """``/a/b`` and its ancestors: ``/a/b``, ``/a``, ``/``. The root is the
    path's own (``//server/share/``, ``C:/``), never a piece of it."""
    root = normalize(folder.root, folder.style)
    out, text = [], root
    for part in folder.parts:
        text += ("" if text.endswith("/") else "/") + normalize(part.describe(), folder.style)
        out.append(text)
    return [*reversed(out), root]


def _best(results: Iterable[tuple[Match, str]]) -> tuple[Match, tuple[str, ...]]:
    best, texts = Match.NO, []
    for result, text in results:
        if result > best:
            best, texts = result, [text]
        elif result is best and result is not Match.NO:
            texts.append(text)
    return best, tuple(texts)


@functools.lru_cache(maxsize=4096)
def _pattern_prefix(text: str, style: PathStyle, home: str | None) -> str:
    tokens = _pattern_tokens(text, style, home)
    return "" if tokens is None else "".join(t.cls for t in _prefix(list(tokens)))


def _related(prefix: str, known: str) -> bool:
    return prefix.startswith(known) or known.startswith(prefix)


def match_any(patterns: Iterable[PathPattern], target: PathShape, home: str | None, *,
              recursive: bool = False) -> tuple[Match, tuple[str, ...]]:
    """The best match among ``patterns`` and the patterns that gave it. A
    pattern that names the target itself is preferred over patterns that
    only name something below it."""
    # Neither literal start extends the other: no path is named by both, and
    # neither is below the other, so the pattern cannot match.
    patterns = tuple(patterns)
    homes = (home, *_OTHER_HOMES[target.style])
    pairs = [(p, h) for h in homes for p in patterns
             if (h is home or p.text.startswith("~")) and _related(_pattern_prefix(p.text, target.style, h), target.known)]
    direct = _best((match(p, target, h), p.text) for p, h in pairs)
    if direct[0] is Match.YES or not recursive:
        return direct
    return _best((affects(p, target, h, recursive), p.text) for p, h in pairs)


def _folder_tokens(folder: FsPath) -> str:
    return normalize(folder.describe(), folder.style)


def within(target: PathShape, folder: FsPath) -> Match:
    """Whether the target is ``folder`` or below it."""
    if folder.style is not target.style:
        return Match.NO
    base = _folder_tokens(folder)
    below = _literal(base if base.endswith("/") else base + "/") + (_Token(_ALL, True),)
    if target.exact or _covers(below, target.known):
        exact = _intersects(_literal(base), target.tokens) or _intersects(below, target.tokens)
        return Match.YES if exact else Match.NO
    if _intersects(_literal(base), target.tokens) or _intersects(below, target.tokens):
        return Match.MAYBE
    return Match.NO


def contains(target: PathShape, folder: FsPath) -> Match:
    """Whether the target is ``folder`` or one of its ancestors."""
    if folder.style is not target.style:
        return Match.NO
    if any(_opaque(t) for t in target.tokens):
        # An unknown value (a digest) never spells literal text, and the folder
        # and its ancestors are all literal: as _intersects would find, one by one.
        return Match.NO
    base = _folder_tokens(folder)
    if len(folder.parts) > _FEW_ANCESTORS:
        # A deep folder has many ancestors: one match at C speed, not one per
        # ancestor. The folder itself, its root, or a start of it ending before "/".
        whole, prefix = _regex(target.tokens), _ancestor_regex(target.tokens)
        if whole is not None and prefix is not None:
            root = normalize(folder.root, folder.style)
            if whole.fullmatch(base) or whole.fullmatch(root) or prefix.match(base):
                return Match.YES if target.exact else Match.MAYBE
            return Match.NO
    for ancestor in _ancestors(folder):
        if _intersects(_literal(ancestor), target.tokens):
            return Match.YES if target.exact else Match.MAYBE
    return Match.NO


#: Past this many ancestors, contains() asks one regular expression, not each.
_FEW_ANCESTORS = 32


@functools.lru_cache(maxsize=4096)
def _ancestor_regex(tokens: _Tokens) -> re.Pattern[str] | None:
    """The tokens, matched at the start of a path and ended before a "/"."""
    whole = _regex(tokens)
    return None if whole is None else re.compile(f"(?:{whole.pattern})(?=/)", re.DOTALL)
