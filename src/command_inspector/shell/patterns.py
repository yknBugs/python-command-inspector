"""Shell pattern matching and pathname expansion over evidence.

Patterns are :class:`~..core.text.Text` values: literal segments match
themselves (even ``*`` that was quoted), :class:`Glob` segments are wildcards.
"""
from __future__ import annotations

import re

from ..core.evidence import FileKind, Stat
from ..core.paths import UNKNOWN_ROOT, FsPath, PathStyle, _split_root
from ..core.state import FsView
from ..core.limits import Limits
from ..core.text import Glob, Opaque, Text, TextKind


def compile_pattern(pattern: Text, *, fold: bool = False, path: bool = False) -> re.Pattern[str] | None:
    """A regular expression for ``pattern``; ``None`` when it has opaque parts."""
    pieces: list[str] = []
    for segment in pattern.segments:
        if isinstance(segment, Opaque):
            return None
        if isinstance(segment, str):
            pieces.append(re.escape(segment))
        elif segment.pattern == "*":
            star = "[^/]*" if path else ".*"
            if not pieces or pieces[-1] != star:      # ** matches what * does; a run only backtracks
                pieces.append(star)
        elif segment.pattern == "?":
            pieces.append("[^/]" if path else ".")
        else:
            body = segment.pattern[1:-1]
            negate = body[:1] in {"!", "^"}
            body = body[1:] if negate else body
            body = body.replace("\\", "\\\\").replace("[:alpha:]", "a-zA-Z").replace("[:digit:]", "0-9") \
                .replace("[:alnum:]", "a-zA-Z0-9").replace("[:space:]", r"\s").replace("[:upper:]", "A-Z") \
                .replace("[:lower:]", "a-z")
            # Literal in a glob, but set syntax Python may give a meaning ([, &&, ~~, ||).
            for char in "[&~|":
                body = body.replace(char, "\\" + char)
            pieces.append("[" + ("^" if negate else "") + body + "]")
    try:
        return re.compile("".join(pieces), re.DOTALL | (re.IGNORECASE if fold else 0))
    except re.error:
        return None


def matches(text: Text, pattern: Text, *, fold: bool = False) -> bool | None:
    """Whether ``text`` matches ``pattern``; ``None`` when it cannot be decided."""
    known = text.known
    regex = compile_pattern(pattern, fold=fold)
    if regex is None:
        return None
    if known is None:
        return _matches_partly(text, pattern, fold)
    return regex.fullmatch(known) is not None


def _shortest(text: Text) -> int:
    """The fewest characters ``text`` may have."""
    return sum(len(s) if isinstance(s, str) else 0 if isinstance(s, Glob) or s.kind is TextKind.ANY else 1
               for s in text.segments)


def _leading_literals(segments):  # type: ignore[no-untyped-def]
    for segment in segments:
        if not isinstance(segment, str):
            return
        yield segment


def _matches_partly(text: Text, pattern: Text, fold: bool) -> bool | None:
    """What can be decided for a text with unknown parts: ``*`` matches
    anything, ``?*`` anything nonempty, and a known start that differs from
    the pattern's literal start never matches."""
    segments = pattern.segments
    stars = [isinstance(s, Glob) and s.pattern == "*" for s in segments]
    singles = [isinstance(s, Glob) and s.pattern == "?" for s in segments]
    if segments and all(stars):
        return True
    if sum(singles) == 1 and all(a or b for a, b in zip(stars, singles)) and not text.may_be_empty:
        return True
    if not segments and not text.may_be_empty:
        return False
    literal = ""
    for segment in segments:
        if not isinstance(segment, str):
            break
        literal += segment
    prefix = "".join(text.iter_known_prefix())
    size = min(len(literal), len(prefix))
    left, right = literal[:size], prefix[:size]
    if (left.casefold() != right.casefold()) if fold else (left != right):
        return False
    rest = segments[sum(1 for _ in _leading_literals(segments)):]
    if rest and all(isinstance(s, Glob) and s.pattern == "*" for s in rest) and len(prefix) >= len(literal):
        return True                        # a literal start the text has, then only *
    if all(isinstance(s, str) for s in segments) and _shortest(text) > len(literal):
        return False                       # the text is longer than the whole literal pattern
    return None


def expand_pathname(pattern: Text, cwd: FsPath | None, fs: FsView, style: PathStyle,
                    limits: Limits, *, dotglob: bool = False, nocase: bool = False,
                    globstar: bool = False) -> list[Text] | None:
    """Expand a glob against the filesystem view (see :func:`expand_marked`)."""
    marked = expand_marked(pattern, cwd, fs, style, limits, dotglob=dotglob, nocase=nocase, globstar=globstar)
    return None if marked is None else [text for text, _ in marked]


def expand_marked(pattern: Text, cwd: FsPath | None, fs: FsView, style: PathStyle,
                  limits: Limits, *, dotglob: bool = False, nocase: bool = False,
                  globstar: bool = False) -> list[tuple[Text, bool]] | None:
    """Expand a glob against the filesystem view. Each match comes with
    whether it is only possible: a wildcard whose ``Glob.dots`` is None
    matched a name starting with a dot, which is skipped when hidden.

    Returns the sorted matches, ``[]`` when nothing matches, or ``None`` when
    evidence cannot answer (effort, changed directories, opaque parts).
    ``dotglob``: * matches names starting with a dot (never . or ..);
    ``nocase``: case is ignored; ``globstar``: a ``**`` component is not
    expanded (any depth), so the answer is None. A Glob's ``dots`` (True or
    None) also lets it match names starting with a dot.
    """
    maybe: set[tuple[str, ...]] = set()      # parts reached through a name that may be hidden
    prefix: list[str] = []
    rooted: FsPath | None = None
    if style is PathStyle.WINDOWS:
        root, rest = _split_root(pattern, style)
        if root is UNKNOWN_ROOT:
            return None
        if root is not None:
            # C:\x, \\server\share\x, or \x on the working directory's drive.
            if root == "\\":
                if cwd is None:
                    return None
                root, written = cwd.root, ""
            else:
                written = root.rstrip("\\")
            pattern, rooted, prefix = rest, FsPath(style, root), [written]
    components = pattern.split(style.separators)
    if components is None:
        return None
    absolute = style is PathStyle.POSIX and bool(components) and components[0].known == "" and len(components) > 1
    if absolute:
        base = FsPath(style, "/")
        components = components[1:]
        prefix = [""]
    elif rooted is not None:
        base = rooted
    else:
        if cwd is None:
            return None
        base, prefix = cwd, []
    candidates: list[tuple[FsPath, list[str]]] = [(base, prefix)]
    needs_check = False
    for index, component in enumerate(components):
        last = index == len(components) - 1
        known = component.known
        if known == "":
            if last:
                # "dir/*/" keeps only directories.
                kept = []
                for path, parts in candidates:
                    info = fs.stat(path)
                    if not isinstance(info, Stat):
                        return None
                    if info.kind is FileKind.DIRECTORY:
                        if tuple(parts) in maybe:
                            maybe.add((*parts, ""))
                        kept.append((path, parts + [""]))
                candidates = kept
            continue
        if any(isinstance(s, Opaque) for s in component.segments):
            return None
        if globstar and known is None and "".join(s.pattern for s in component.segments if isinstance(s, Glob)) == "**" \
                and all(isinstance(s, Glob) for s in component.segments):
            return None
        if not component.has_glob:
            assert known is not None
            for _, parts in candidates:
                if tuple(parts) in maybe:
                    maybe.add((*parts, known))
            candidates = [(path.child(known), parts + [known]) for path, parts in candidates]
            needs_check = needs_check or len(candidates) > 0 and index > 0
            continue
        regex = compile_pattern(component, fold=style is PathStyle.WINDOWS or nocase, path=True)
        if regex is None:
            return None
        first = component.segments[0]
        show_hidden = dotglob or isinstance(first, str) and first.startswith(".") or \
            isinstance(first, Glob) and first.dots is not False
        hidden_unknown = isinstance(first, Glob) and first.dots is None and not dotglob
        expanded: list[tuple[FsPath, list[str]]] = []
        for path, parts in candidates:
            names = fs.list(path)
            if not isinstance(names, tuple):
                return None
            for name in names:
                if name.startswith(".") and not show_hidden or name in (".", ".."):
                    continue
                if regex.fullmatch(name):
                    if tuple(parts) in maybe or hidden_unknown and name.startswith("."):
                        maybe.add((*parts, name))
                    expanded.append((path.child(name), parts + [name]))
                    if len(expanded) > limits.glob_matches:
                        return None
        if not last:
            directories = []
            for path, parts in expanded:
                info = fs.stat(path)
                if not isinstance(info, Stat):
                    return None
                if info.kind is FileKind.DIRECTORY:
                    directories.append((path, parts))
            expanded = directories
        candidates = expanded
        needs_check = False
    if needs_check:
        existing = []
        for path, parts in candidates:
            info = fs.stat(path)
            if not isinstance(info, Stat):
                return None
            if info.kind is not FileKind.MISSING:
                existing.append((path, parts))
        candidates = existing
    separator = style.separator
    results = sorted((separator.join(parts) if parts != [""] else separator, tuple(parts) in maybe)
                     for _, parts in candidates)
    return [(Text.literal(r), possible) for r, possible in results]


def has_glob(text: Text) -> bool:
    return any(isinstance(s, Glob) for s in text.segments)


def expand_tree(folder: Text, name: Text, cwd: FsPath | None, fs: FsView, style: PathStyle, limits: Limits,
                *, dots: bool | None, nocase: bool = False) -> list[tuple[Text, bool]] | None:
    """The paths named ``name`` (a pattern) in ``folder`` and every folder
    below it (``del /s FOLDER\\NAME``, ``find FOLDER -name NAME``), level by
    level while the evidence lists deeper entries. None when it cannot tell,
    or past ``limits.tree_depth`` levels."""
    sep = Text.literal("\\" if style is PathStyle.WINDOWS else "/")
    star = Text((Glob("*", dots),))
    base = folder if (folder.known or "x")[-1:] in ("/", "\\") else folder + sep
    out: list[tuple[Text, bool]] = []
    level = base
    for _ in range(limits.tree_depth):
        found = expand_marked(level + name, cwd, fs, style, limits, dotglob=dots is not False, nocase=nocase)
        if found is None:
            return None
        out.extend(found)
        deeper = expand_marked(level + star, cwd, fs, style, limits, dotglob=dots is not False)
        if deeper is None:
            return None
        if not deeper:
            return out
        if len(out) > limits.glob_matches:
            return None
        level = level + star + sep
    return None
