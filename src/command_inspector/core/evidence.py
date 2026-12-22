"""Read-only facts about the filesystem as it is *before* the command runs.

A :class:`EvidenceSource` answers three questions about host paths: what is
there (:meth:`stat`), what a regular file contains (:meth:`read`), and what a
directory holds (:meth:`list`). Sources never write, never follow into special
files, and never execute anything.

:class:`Evidence` is the per-analysis gatekeeper: it applies the requested
:class:`Effort`, caches answers and enforces byte and entry budgets.

* ``FULL``: metadata, directory listings and file contents, within budgets.
* ``PARTIAL``: metadata and directory listings, never file contents or
  byte sizes.
* ``NONE``: nothing; every answer is unavailable.

Code read from a file (a script, ``cat f | bash``) is analyzed one effort
lower (:meth:`Evidence.lowered`), as v1 did: Full reads a script's content,
but the script cannot read the scripts it runs, so dependencies do not
chain from one file to the next.
"""
from __future__ import annotations

import os
import stat as stat_module
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from enum import Enum
from typing import Protocol

from .limits import Limits
from .paths import HOME_ROOTS, FsPath, PathStyle, parse_absolute


class Effort(Enum):
    FULL = "full"
    PARTIAL = "partial"
    NONE = "none"

    def lower(self) -> Effort:
        return Effort.PARTIAL if self is Effort.FULL else Effort.NONE


class FileKind(Enum):
    FILE = "file"
    DIRECTORY = "directory"
    OTHER = "other"          # device, FIFO, socket
    MISSING = "missing"


@dataclass(frozen=True, slots=True)
class Stat:
    kind: FileKind
    size: int | None = None
    executable: bool | None = None


MISSING = Stat(FileKind.MISSING)


class Unavailable(Enum):
    """Why a fact could not be established."""
    EFFORT = "effort"                  # the requested effort forbids it
    CHANGED = "changed"                # an earlier command may have changed it
    UNRESOLVED_PATH = "unresolved_path"
    HOST_STYLE = "host_style"          # e.g. a Windows path on a POSIX host
    BUDGET = "budget"
    TOO_LARGE = "too_large"
    NOT_REGULAR = "not_regular_file"
    ERROR = "error"
    DISABLED = "disabled"


class EvidenceSource(Protocol):
    def stat(self, path: str, style: PathStyle) -> Stat | Unavailable: ...
    def read(self, path: str, style: PathStyle, limit: int) -> bytes | Unavailable: ...
    def list(self, path: str, style: PathStyle, limit: int) -> tuple[str, ...] | Unavailable: ...
    # Optional: def head(self, path, style, size) -> bytes | Unavailable, the first ``size`` bytes.


class DisabledEvidence:
    def stat(self, path: str, style: PathStyle) -> Stat | Unavailable:
        return Unavailable.DISABLED

    def read(self, path: str, style: PathStyle, limit: int) -> bytes | Unavailable:
        return Unavailable.DISABLED

    def head(self, path: str, style: PathStyle, size: int) -> bytes | Unavailable:
        return Unavailable.DISABLED

    def list(self, path: str, style: PathStyle, limit: int) -> tuple[str, ...] | Unavailable:
        return Unavailable.DISABLED


class LocalEvidence:
    """The host filesystem, read-only. Only paths in the host's style are answered."""

    def __init__(self) -> None:
        self.style = PathStyle.WINDOWS if os.name == "nt" else PathStyle.POSIX

    def stat(self, path: str, style: PathStyle) -> Stat | Unavailable:
        if style is not self.style:
            return Unavailable.HOST_STYLE
        try:
            info = os.stat(path)
        except (FileNotFoundError, NotADirectoryError):
            return MISSING
        except (OSError, ValueError):
            return Unavailable.ERROR
        if stat_module.S_ISREG(info.st_mode):
            kind = FileKind.FILE
        elif stat_module.S_ISDIR(info.st_mode):
            kind = FileKind.DIRECTORY
        else:
            kind = FileKind.OTHER
        executable = bool(info.st_mode & 0o111) if self.style is PathStyle.POSIX else None
        return Stat(kind, info.st_size if kind is FileKind.FILE else None, executable)

    def head(self, path: str, style: PathStyle, size: int) -> bytes | Unavailable:
        """The first ``size`` bytes (fewer for a shorter file)."""
        return self._read(path, style, size, whole=False)

    def read(self, path: str, style: PathStyle, limit: int) -> bytes | Unavailable:
        return self._read(path, style, limit, whole=True)

    def _read(self, path: str, style: PathStyle, limit: int, *, whole: bool) -> bytes | Unavailable:
        if style is not self.style:
            return Unavailable.HOST_STYLE
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        try:
            descriptor = os.open(path, flags)
        except OSError:
            return Unavailable.ERROR
        try:
            # Check the opened object itself: a path swapped for a FIFO between
            # stat and open must still never be read.
            if not stat_module.S_ISREG(os.fstat(descriptor).st_mode):
                return Unavailable.NOT_REGULAR
            chunks: list[bytes] = []
            total = 0
            wanted = limit + 1 if whole else limit     # one byte more tells a whole read the file is too large
            while total < wanted:
                data = os.read(descriptor, wanted - total)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
            content = b"".join(chunks)
            return Unavailable.TOO_LARGE if whole and len(content) > limit else content
        except OSError:
            return Unavailable.ERROR
        finally:
            os.close(descriptor)

    def list(self, path: str, style: PathStyle, limit: int) -> tuple[str, ...] | Unavailable:
        if style is not self.style:
            return Unavailable.HOST_STYLE
        try:
            with os.scandir(path) as entries:
                names = []
                for entry in entries:
                    if len(names) >= limit:
                        return Unavailable.BUDGET
                    names.append(entry.name)
        except OSError:
            return Unavailable.ERROR
        return tuple(sorted(names))


class MemoryEvidence:
    """An in-memory filesystem for tests and embedding.

    ``files`` maps absolute paths to contents (``str`` or ``bytes``), or to
    ``None`` for a directory. Parent directories exist implicitly.
    """

    def __init__(self, files: Mapping[str, str | bytes | None], *, style: PathStyle = PathStyle.POSIX,
                 executables: frozenset[str] = frozenset()):
        self.style = style
        self.entries: dict[str, bytes | None] = {}
        self.children: dict[str, dict[str, str]] = {}   # a folder's key: its names, by their folded form
        for raw, content in files.items():
            path = parse_absolute(raw, style)
            if path is None or path.key() is None:
                raise ValueError(f"MemoryEvidence paths must be absolute: {raw!r}")
            self.entries[path.key()] = content.encode() if isinstance(content, str) else content  # type: ignore[index]
            # Each ancestor's key (as FsPath.key() gives it), built from its parent's.
            keys, known = [style.fold(path.root)], path.root
            for index, part in enumerate(path.parts):
                known += (style.separator if index else "") + (part.known or "")
                keys.append(style.fold(known))
            for index, part in enumerate(path.parts):
                name = part.known or ""
                self.children.setdefault(keys[index], {}).setdefault(style.fold(name), name)
                if index + 1 < len(path.parts):
                    self.entries.setdefault(keys[index + 1], None)
            self.entries.setdefault(keys[0], None)
        self.executables = {self._key(p) for p in executables}

    def _key(self, path: str) -> str | None:
        parsed = parse_absolute(path, self.style)
        return parsed.key() if parsed is not None else None

    def stat(self, path: str, style: PathStyle) -> Stat | Unavailable:
        if style is not self.style:
            return Unavailable.HOST_STYLE
        key = self._key(path)
        if key is None or key not in self.entries:
            return MISSING
        content = self.entries[key]
        if content is None:
            return Stat(FileKind.DIRECTORY)
        return Stat(FileKind.FILE, len(content), key in self.executables)

    def read(self, path: str, style: PathStyle, limit: int) -> bytes | Unavailable:
        if style is not self.style:
            return Unavailable.HOST_STYLE
        content = self.entries.get(self._key(path) or "")
        if content is None:
            return Unavailable.NOT_REGULAR
        return Unavailable.TOO_LARGE if len(content) > limit else content

    def head(self, path: str, style: PathStyle, size: int) -> bytes | Unavailable:
        if style is not self.style:
            return Unavailable.HOST_STYLE
        content = self.entries.get(self._key(path) or "")
        return Unavailable.NOT_REGULAR if content is None else content[:size]

    def list(self, path: str, style: PathStyle, limit: int) -> tuple[str, ...] | Unavailable:
        if style is not self.style:
            return Unavailable.HOST_STYLE
        directory = parse_absolute(path, self.style)
        if directory is None:
            return Unavailable.ERROR
        names = sorted(self.children.get(directory.key() or "", {}).values())
        if len(names) > limit:
            return Unavailable.BUDGET
        return tuple(sorted(names))


def _host_path(path: FsPath) -> str | None:
    """The path to ask the host about. None when parts are unknown, or when
    it starts at the home folder of an unknown HOME: ``~/x`` stands for a
    folder whose name is not known, not for a folder named ``~``."""
    if path.root == HOME_ROOTS[path.style]:
        return None
    return path.known


class Evidence:
    """Per-analysis access to an :class:`EvidenceSource`, with effort and budgets."""

    def __init__(self, source: EvidenceSource, effort: Effort, limits: Limits):
        self.source, self.requested, self.limits = source, effort, limits
        self._lowered = 0
        self._disabled = 0
        self._stats: dict[str, Stat | Unavailable] = {}
        self._reads: dict[str, str | Unavailable] = {}
        self._lists: dict[str, tuple[str, ...] | Unavailable] = {}
        self._heads: dict[str, bytes | Unavailable] = {}
        self._bytes_read = 0
        self._entries_listed = 0
        self._paths: set[str] = set()      # distinct paths asked about, for the evidence_paths budget
        # Questions the evidence answered: a command whose outcome may rest on the evidence asked one
        # (set -e: a failure the evidence decides does not certainly end the shell).
        self.answered = 0

    @property
    def effort(self) -> Effort:
        """The effort in force: the requested one, lowered once per level of
        code read from a file."""
        if self._disabled:
            return Effort.NONE
        effort = self.requested
        for _ in range(self._lowered):
            effort = effort.lower()
        return effort

    @contextmanager
    def disabled(self) -> Iterator[None]:
        """Use no evidence: the code runs on another machine, whose files
        this machine's evidence does not describe."""
        self._disabled += 1
        try:
            yield
        finally:
            self._disabled -= 1

    @contextmanager
    def lowered(self) -> Iterator[None]:
        """Analyze code read from a file one effort lower."""
        self._lowered += 1
        try:
            yield
        finally:
            self._lowered -= 1

    @contextmanager
    def raised(self) -> Iterator[None]:
        """Undo one ``lowered`` (when one is in effect): code a file starts
        that the same reader reads at the same depth."""
        step = 1 if self._lowered else 0
        self._lowered -= step
        try:
            yield
        finally:
            self._lowered += step

    def _admit(self, known: str) -> bool:
        """Whether one more distinct path may be asked about."""
        if known in self._paths:
            return True
        if len(self._paths) >= self.limits.evidence_paths:
            return False
        self._paths.add(known)
        return True

    def stat(self, path: FsPath) -> Stat | Unavailable:
        effort = self.effort
        if effort is Effort.NONE:
            return Unavailable.EFFORT
        known = _host_path(path)
        if known is None:
            return Unavailable.UNRESOLVED_PATH
        if known not in self._stats and not self._admit(known):
            return Unavailable.BUDGET
        if known not in self._stats:
            self._stats[known] = self.source.stat(known, path.style)
        info = self._stats[known]
        self.answered += 1
        if effort is Effort.PARTIAL and isinstance(info, Stat) and info.size is not None:
            return replace(info, size=None)     # a byte size tells about the content
        return info

    def read(self, path: FsPath) -> str | Unavailable:
        if self.effort is not Effort.FULL:
            return Unavailable.EFFORT
        known = _host_path(path)
        if known is None:
            return Unavailable.UNRESOLVED_PATH
        if known not in self._reads and not self._admit(known):
            return Unavailable.BUDGET
        if known not in self._reads:
            budget = min(self.limits.file_bytes, self.limits.total_read_bytes - self._bytes_read)
            if budget <= 0:
                return Unavailable.BUDGET
            data = self.source.read(known, path.style, budget)
            if isinstance(data, bytes):
                self._bytes_read += len(data)
                self._reads[known] = data.decode("utf-8", errors="replace")
            else:
                if data is Unavailable.TOO_LARGE and budget < self.limits.file_bytes:
                    data = Unavailable.BUDGET
                self._reads[known] = data
        self.answered += 1
        return self._reads[known]

    def head(self, path: FsPath, size: int) -> bytes | Unavailable:
        """The first ``size`` bytes of a file, raw: enough to tell a compiled
        program from a script without reading (or budgeting) the rest."""
        if self.effort is not Effort.FULL:
            return Unavailable.EFFORT
        known = _host_path(path)
        if known is None:
            return Unavailable.UNRESOLVED_PATH
        cached = self._heads.get(known)
        if cached is not None and (isinstance(cached, Unavailable) or len(cached) >= size):
            self.answered += 1
            return cached if isinstance(cached, Unavailable) else cached[:size]
        if not self._admit(known):
            return Unavailable.BUDGET
        budget = min(size, self.limits.total_read_bytes - self._bytes_read)
        if budget <= 0:
            return Unavailable.BUDGET
        reader = getattr(self.source, "head", None)
        if reader is not None:
            data = reader(known, path.style, budget)
        else:
            # A source without head(): a bounded whole read, kept only in part.
            data = self.source.read(known, path.style, self.limits.file_bytes)
            data = data[:budget] if isinstance(data, bytes) else data
        if isinstance(data, bytes):
            self._bytes_read += len(data)
        self._heads[known] = data
        self.answered += 1
        return data

    def list(self, path: FsPath) -> tuple[str, ...] | Unavailable:
        if self.effort is Effort.NONE:
            return Unavailable.EFFORT
        known = _host_path(path)
        if known is None:
            return Unavailable.UNRESOLVED_PATH
        if known not in self._lists and not self._admit(known):
            return Unavailable.BUDGET
        if known not in self._lists:
            remaining = self.limits.directory_entries - self._entries_listed
            if remaining <= 0:
                return Unavailable.BUDGET
            names = self.source.list(known, path.style, remaining)
            if isinstance(names, tuple):
                self._entries_listed += len(names)
            self._lists[known] = names
        self.answered += 1
        return self._lists[known]
