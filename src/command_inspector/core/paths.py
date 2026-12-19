"""Lexical path resolution over partly known text.

A path resolves to :class:`FsPath` when its directory structure is known:

* every separator position is known, and
* each component is literal, a ``SAFE`` opaque piece, or a glob pattern.

``build/<safe $h>`` therefore resolves inside ``build``. ``build/<any $x>``
does not, because ``$x`` may be ``../..``; it becomes :class:`UnresolvedPath`.

Resolution is purely lexical. Symbolic links are not followed, which matches
how shells treat ``cd`` and how most tools report their operands.
"""
from __future__ import annotations

import fnmatch
import re

from dataclasses import dataclass
from enum import Enum

from .text import Glob, Opaque, Text, TextKind


class PathStyle(Enum):
    POSIX = "posix"
    WINDOWS = "windows"

    @property
    def separators(self) -> str:
        return "/" if self is PathStyle.POSIX else "\\/"

    @property
    def separator(self) -> str:
        return "/" if self is PathStyle.POSIX else "\\"

    def fold(self, text: str) -> str:
        return text if self is PathStyle.POSIX else text.casefold()


@dataclass(frozen=True, slots=True)
class FsPath:
    """An absolute path with known structure.

    ``root`` is ``/``, ``C:\\`` or ``\\\\server\\share\\``. ``parts`` never
    contain separators, ``.`` or ``..``.
    """
    style: PathStyle
    root: str
    parts: tuple[Text, ...] = ()

    @property
    def known(self) -> str | None:
        names = [part.known for part in self.parts]
        if any(name is None for name in names):
            return None
        return self.root + self.style.separator.join(names)  # type: ignore[arg-type]

    @property
    def has_glob(self) -> bool:
        return any(part.has_glob for part in self.parts)

    @property
    def is_root(self) -> bool:
        return not self.parts

    @property
    def parent(self) -> FsPath:
        return FsPath(self.style, self.root, self.parts[:-1])

    @property
    def name(self) -> Text | None:
        return self.parts[-1] if self.parts else None

    def child(self, name: str | Text) -> FsPath:
        part = Text.literal(name) if isinstance(name, str) else name
        return FsPath(self.style, self.root, (*self.parts, part))

    def key(self) -> str | None:
        """Comparable form of a fully known path (case-folded on Windows)."""
        known = self.known
        return None if known is None else self.style.fold(known)

    def within(self, ancestor: FsPath) -> bool | None:
        """``True`` when this path is ``ancestor`` or below it, ``False`` when it
        is not, ``None`` when an opaque or pattern component decides it."""
        if self.style is not ancestor.style or self.style.fold(self.root) != self.style.fold(ancestor.root):
            return False
        if len(self.parts) < len(ancestor.parts):
            return False
        undecided = False
        for mine, theirs in zip(self.parts, ancestor.parts):
            mine_known, theirs_known = mine.known, theirs.known
            if mine_known is not None and theirs_known is not None:
                if self.style.fold(mine_known) != self.style.fold(theirs_known):
                    return False
            else:
                undecided = True
        return None if undecided else True

    def as_text(self) -> Text:
        """The path as text, keeping opaque components opaque. The home
        folder of an unknown HOME is the unknown $HOME again, so the text
        resolves back to this path (a working directory after ``cd ~``)."""
        if self.root == HOME_ROOTS[self.style]:
            origin = "$HOME" if self.style is PathStyle.POSIX else "$USERPROFILE"
            text = Text.opaque(TextKind.NONEMPTY, origin)
            for part in self.parts:
                text = text + Text.literal(self.style.separator) + part
            return text
        text = Text.literal(self.root)
        for index, part in enumerate(self.parts):
            text = text + (Text.literal(self.style.separator) if index else Text()) + part
        return text

    def describe(self) -> str:
        return self.root + self.style.separator.join(part.describe() for part in self.parts)

    def __repr__(self) -> str:
        return f"FsPath({self.describe()!r})"


class UnresolvedReason(Enum):
    """Why a path's location cannot be determined lexically."""
    EMPTY = "empty"                                   # an empty operand names no file
    UNKNOWN_START = "unknown_start"                   # starts with an unknown piece
    UNKNOWN_ROOT = "unknown_root"                     # \\server\share not fully known
    DRIVE_RELATIVE = "drive_relative"                 # C:name: the cwd on drive C is unknown
    NO_WORKING_DIRECTORY = "no_working_directory"
    UNRESOLVED_WORKING_DIRECTORY = "unresolved_working_directory"
    SEVERAL_WORKING_DIRECTORIES = "several_working_directories"
    UNKNOWN_SEPARATOR = "unknown_separator"           # an unknown piece may hold separators
    DOT_PATTERN = "dot_pattern"                       # a pattern may name . or ..


@dataclass(frozen=True, slots=True)
class UnresolvedPath:
    """A path whose location cannot be determined lexically."""
    style: PathStyle
    text: Text
    reason: UnresolvedReason

    def describe(self) -> str:
        return self.text.describe()


ResolvedPath = FsPath | UnresolvedPath

#: A rooted path whose root (UNC server and share) is not fully known.
UNKNOWN_ROOT = "<unknown root>"

#: The root of a path under a home directory that is not known ($HOME/.ssh
#: when the caller's HOME is not given): ``~/.ssh`` for the policy's patterns.
HOME_ROOTS = {PathStyle.POSIX: "~/", PathStyle.WINDOWS: "~\\"}
_HOME_VARIABLES = frozenset({"home", "userprofile", "env:home", "env:userprofile"})


def _home_variable(segment: object) -> bool:
    if not isinstance(segment, Opaque):
        return False
    name = segment.variable or segment.origin.removeprefix("$")
    return name.casefold() in _HOME_VARIABLES


def parse_absolute(text: str, style: PathStyle) -> FsPath | None:
    """Parse a fully known absolute path, or return ``None``."""
    resolved = resolve(Text.literal(text), None, style)
    return resolved if isinstance(resolved, FsPath) else None


def resolve(text: Text, cwd: Text | None, style: PathStyle) -> ResolvedPath:
    """Resolve ``text`` against ``cwd``; ``cwd`` is needed only for relative paths."""
    if not text.segments:
        # An empty operand names no file at all; it must never mean the cwd.
        return UnresolvedPath(style, text, UnresolvedReason.EMPTY)
    head = text.segments[0]
    if _home_variable(head):
        rest = Text(tuple(text.segments[1:]))
        first = rest.segments[0] if rest.segments else ""
        if not rest.segments or isinstance(first, str) and first[:1] in ("/", "\\" if style is PathStyle.WINDOWS else "/"):
            return _append(FsPath(style, HOME_ROOTS[style]), _drop(rest, len(first) - len(first.lstrip("/\\")))
                           if rest.segments else rest, style)
    if isinstance(head, Opaque) and head.kind is not TextKind.SAFE:
        return UnresolvedPath(style, text, UnresolvedReason.UNKNOWN_START)
    # A safe piece or a pattern cannot start with a separator or a drive.
    root, rest = _split_root(text, style) if isinstance(head, str) else (None, text)
    if root is UNKNOWN_ROOT:
        return UnresolvedPath(style, text, UnresolvedReason.UNKNOWN_ROOT)
    if root is None:
        rooted = _drive_relative(text, style)
        if rooted is not None:
            return UnresolvedPath(style, text, rooted)
        if cwd is None:
            return UnresolvedPath(style, text, UnresolvedReason.NO_WORKING_DIRECTORY)
        base = resolve(cwd, None, style)
        if not isinstance(base, FsPath):
            return UnresolvedPath(style, text, UnresolvedReason.UNRESOLVED_WORKING_DIRECTORY)
        return _append(base, text, style)
    if root == "\\":
        # Root-relative: the drive of the working directory.
        if cwd is None:
            return UnresolvedPath(style, text, UnresolvedReason.NO_WORKING_DIRECTORY)
        base = resolve(cwd, None, style)
        if not isinstance(base, FsPath):
            return UnresolvedPath(style, text, UnresolvedReason.UNRESOLVED_WORKING_DIRECTORY)
        return _append(FsPath(style, base.root), rest, style)
    return _append(FsPath(style, root), rest, style)


def _split_root(text: Text, style: PathStyle) -> tuple[str | None, Text]:
    head = "".join(text.iter_known_prefix())
    count = 0
    if style is PathStyle.POSIX:
        if head.startswith("/"):
            count = len(head) - len(head.lstrip("/"))
            return "/", _drop(text, count)
        return None, text
    if len(head) >= 2 and head[1] == ":" and head[0].isalpha():
        if len(head) >= 3 and head[2] in "\\/":
            return head[0].upper() + ":\\", _drop(text, 3)
        return None, text
    slashed = head.replace("/", "\\")
    if slashed[:4] in ("\\\\?\\", "\\\\.\\", "\\??\\"):
        # \\?\C:\x, \\.\C:\x (and NT's \??\C:\x) name C:\x; \\?\UNC\server\share is \\server\share.
        # Other names after the prefix are devices (\\.\PhysicalDrive0, \\?\GLOBALROOT\...).
        after = slashed[4:]
        if len(after) >= 3 and after[0].isalpha() and after[1] == ":" and after[2] == "\\":
            return after[0].upper() + ":\\", _drop(text, 7)
        if after[:4].casefold() == "unc\\":
            return _split_root(Text.literal("\\\\") + _drop(text, 8), style)
    if head[:2] in {"\\\\", "//", "\\/", "/\\"}:
        pieces = slashed[2:].split("\\")
        if len(pieces) >= 3 and pieces[0] and pieces[1]:
            # \\server\share\rest
            return _share(pieces[0], pieces[1], _drop(text, 2 + len(pieces[0]) + len(pieces[1]) + 2))
        if len(pieces) == 2 and pieces[0] and pieces[1] and text.known is not None:
            return _share(pieces[0], pieces[1], Text())
        return UNKNOWN_ROOT, text
    if head[:1] in {"\\", "/"}:
        return "\\", _drop(text, 1)
    return None, text


_LOCAL_HOSTS = re.compile(r"localhost|127(?:\.\d{1,3}){3}|\[?::1\]?|0--1\.ipv6-literal\.net", re.IGNORECASE)


def _share(server: str, share: str, rest: Text) -> tuple[str, Text]:
    """The root of ``\\\\server\\share``. This computer's administrative
    shares are its drives: ``\\\\localhost\\C$`` is ``C:\\``, ``ADMIN$`` is the
    Windows folder (assumed ``C:\\Windows``)."""
    if _LOCAL_HOSTS.fullmatch(server):
        if len(share) == 2 and share[0].isalpha() and share[1] == "$":
            return share[0].upper() + ":\\", rest
        if share.casefold() == "admin$":
            return "C:\\", Text.literal("Windows\\") + rest
    return "\\\\" + server + "\\" + share + "\\", rest


# A data stream that is the file itself: name::$DATA, dir::$INDEX_ALLOCATION, dir:$I30:$INDEX_ALLOCATION.
_DEFAULT_STREAM = re.compile(r"(.+?):(?::\$DATA|:\$INDEX_ALLOCATION|\$I30:\$INDEX_ALLOCATION)", re.IGNORECASE)


def _windows_component(component: Text) -> Text:
    """A Windows name as the system reads it: trailing dots and spaces are
    dropped (``Windows.`` is ``Windows``), and a default data stream names
    the file itself. A named stream (``a.txt:s``) stays: see pathmatch."""
    known = component.known
    if known is not None:
        match = _DEFAULT_STREAM.fullmatch(known)
        if match:
            known = match.group(1)
        if known in (".", ".."):
            return Text.literal(known)
        stripped = known.rstrip(" .")
        return Text.literal(stripped) if stripped != component.known else component
    last = component.segments[-1] if component.segments else None
    if isinstance(last, str) and last != last.rstrip(" ."):
        segments = list(component.segments[:-1])
        if last.rstrip(" ."):
            segments.append(last.rstrip(" ."))
        return Text(tuple(segments))
    return component


def _drive_relative(text: Text, style: PathStyle) -> UnresolvedReason | None:
    """``C:name`` is relative to the working directory *on drive C*, which is
    not known from a single working directory."""
    if style is not PathStyle.WINDOWS:
        return None
    head = "".join(text.iter_known_prefix())
    if len(head) >= 2 and head[1] == ":" and head[0].isalpha():
        return UnresolvedReason.DRIVE_RELATIVE
    return None


def _drop(text: Text, count: int) -> Text:
    segments = list(text.segments)
    while count and segments:
        first = segments[0]
        assert isinstance(first, str)
        if len(first) <= count:
            count -= len(first)
            segments.pop(0)
        else:
            segments[0] = first[count:]
            count = 0
    return Text(segments)


def _joined(base: FsPath, rest: Text, style: PathStyle) -> Text:
    prefix = base.describe()
    return Text.literal(prefix if prefix.endswith(tuple(style.separators)) else prefix + style.separator) + rest


def _append(base: FsPath, rest: Text, style: PathStyle) -> ResolvedPath:
    components = rest.split(style.separators)
    if components is None:
        return UnresolvedPath(style, _joined(base, rest, style), UnresolvedReason.UNKNOWN_SEPARATOR)
    parts = list(base.parts)
    # Above an unknown home folder (~/..) is a folder of any depth (/usr,
    # /home/u, /data/data/com.termux/files/usr): the path is unresolved.
    escaped = False
    for component in components:
        if style is PathStyle.WINDOWS:
            component = _windows_component(component)
        known = component.known
        if known in {"", "."}:
            continue
        if known == "..":
            if parts:
                parts.pop()
            elif base.root == HOME_ROOTS[style]:
                escaped = True
            continue
        if _may_name_a_dot_entry(component):
            # ".*" can match ".." in some shells, which would leave the directory.
            return UnresolvedPath(style, _joined(base, rest, style), UnresolvedReason.DOT_PATTERN)
        parts.append(component)
    if escaped:
        text = Text.opaque(TextKind.ANY, "possible path")
        for part in parts:
            text = text + Text.literal(style.separator) + part
        return UnresolvedPath(style, text, UnresolvedReason.UNKNOWN_START)
    return FsPath(style, base.root, tuple(parts))


def _may_name_a_dot_entry(component: Text) -> bool:
    """Whether a name pattern may match ``.`` or ``..``: only a pattern that
    starts with a literal dot can (``.*``, ``.?``), never ``.??*``."""
    if not any(isinstance(s, Glob) for s in component.segments):
        return False
    head = component.segments[0]
    if not (isinstance(head, str) and head.startswith(".")):
        return False          # a wildcard never matches a leading dot
    pattern = "".join(s.pattern if isinstance(s, Glob) else "".join(f"[{c}]" for c in s) if isinstance(s, str)
                      else "*" for s in component.segments)
    return fnmatch.fnmatchcase(".", pattern) or fnmatch.fnmatchcase("..", pattern)


def link_destination(link: Text, destination: Text, relative_to_link: bool, separators: str) -> Text:
    """The path a link points to, as the working folder sees it: a relative
    symbolic link's target is relative to the link's own folder."""
    known, link_known = destination.known, link.known
    if not relative_to_link or known is None or link_known is None:
        return destination
    if known[:1] in ("/", "\\") or (len(known) >= 2 and known[1] == ":"):
        return destination                       # absolute: /etc, \\server\share, C:\Windows (or C:x)
    cut = max(link_known.rfind(c) for c in separators)
    if cut < 0:
        return destination
    return Text.literal(link_known[:cut + 1]) + destination
