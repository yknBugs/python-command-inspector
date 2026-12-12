"""Flow-sensitive program state, shared by every shell interpreter.

A :class:`State` describes one program point: variable values, the working
directory, shell options, the last exit status, the content written so far to
open output buffers, and an :class:`Overlay` of filesystem changes made by
earlier commands. States are immutable; branches that meet are *joined*.

The overlay is what keeps evidence honest. Evidence describes the filesystem
before the command runs. After ``echo hi > f``, a later ``cat f`` must see
``hi``, and after an unmodeled command nothing on disk can be trusted.
"""
from __future__ import annotations

import fnmatch
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any

from .effects import Reach
from .evidence import Evidence, FileKind, MISSING, Stat, Unavailable
from .paths import FsPath
from .text import Glob, Opaque, Tag, Text, TextKind
from .limits import Limits
from .values import EMPTY_VALUE, Value


class Status(Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"

    def join(self, other: Status) -> Status:
        return self if self is other else Status.UNKNOWN

    def negate(self) -> Status:
        return {Status.SUCCESS: Status.FAILURE, Status.FAILURE: Status.SUCCESS}.get(self, Status.UNKNOWN)


class ShellOption(Enum):
    ERREXIT = "errexit"       # set -e
    PIPEFAIL = "pipefail"     # set -o pipefail
    NOUNSET = "nounset"       # set -u
    NOGLOB = "noglob"         # set -f
    NOCLOBBER = "noclobber"   # set -C: ">" refuses an existing file, ">|" does not


@dataclass(frozen=True, slots=True)
class Var:
    """A shell variable. ``elements`` holds an indexed array's values (the
    scalar ``value`` is element 0); ``None`` means not an array, or an array
    whose shape is unknown when ``value`` is opaque."""
    value: Value
    exported: bool = False
    readonly: bool | None = False   # None: read-only on some paths only
    is_set: bool | None = True    # None: set on some paths only
    elements: tuple[Value, ...] | None = None


@dataclass(frozen=True, slots=True)
class FileFact:
    """What earlier commands did to one path.

    ``kind`` and ``content`` are ``None`` when unknown. ``subtree`` makes the
    fact apply to every descendant too (after ``rm -r dir`` they are missing).
    ``tags``: what the unknown content may hold, of the path and, with
    ``subtree``, of every file below it (a ``git clone`` is downloaded).
    """
    kind: FileKind | None
    content: Value | None = None
    subtree: bool = False
    tags: frozenset[Tag] = frozenset()

    def join(self, other: FileFact, limits: Limits) -> FileFact:
        kind = self.kind if self.kind is other.kind else None
        content = (self.content.join(other.content, limits)
                   if self.content is not None and other.content is not None and kind is FileKind.FILE else None)
        return FileFact(kind, content, self.subtree or other.subtree, self.all_tags | other.all_tags)

    @property
    def all_tags(self) -> frozenset[Tag]:
        return self.tags | (self.content.tags if self.content is not None else frozenset())


CHANGED = FileFact(None)


@dataclass(frozen=True, slots=True)
class Overlay:
    facts: Mapping[str, FileFact] = field(default_factory=dict)
    paths: Mapping[str, FsPath] = field(default_factory=dict)
    patterns: tuple[FsPath, ...] = ()   # changed paths with opaque or pattern parts
    unknown: bool = False               # something unknown may have changed anything

    def record(self, path: FsPath, fact: FileFact, limits: Limits) -> Overlay:
        """The overlay after ``fact``; past ``limits.file_changes`` tracked
        changes, anything may have changed."""
        if self.unknown:
            return self
        if len(self.facts) + len(self.patterns) >= limits.file_changes:
            return self.anything_changed()
        key = path.key()
        if key is None:
            if path in self.patterns:
                return self
            return replace(self, patterns=(*self.patterns, path))
        facts = dict(self.facts)
        paths = dict(self.paths)
        if fact.subtree:
            # Keys are known paths: the ones below ``key`` extend it past a separator.
            below = key if key.endswith(path.style.separator) else key + path.style.separator
            for other in [k for k in facts if k.startswith(below)]:
                del facts[other], paths[other]
        facts[key], paths[key] = fact, path
        return replace(self, facts=facts, paths=paths)

    def anything_changed(self) -> Overlay:
        return Overlay(unknown=True)

    def lookup(self, path: FsPath) -> FileFact | None:
        """The fact for ``path``, ``CHANGED`` when it may have changed in an
        unknown way, or ``None`` when evidence still describes it."""
        if self.unknown:
            return CHANGED
        key = path.key()
        if key is not None and key in self.facts:
            return self.facts[key]
        if key is not None:
            # Recorded paths are known, so only the path's own ancestors can hold it.
            ancestor = path
            while ancestor.parts:
                ancestor = ancestor.parent
                fact = self.facts.get(ancestor.key())  # type: ignore[arg-type]
                if fact is not None and fact.subtree:
                    return FileFact(FileKind.MISSING) if fact.kind is FileKind.MISSING else CHANGED
        else:
            for ancestor_key, fact in self.facts.items():
                if fact.subtree and path.within(self.paths[ancestor_key]) is not False:
                    return FileFact(FileKind.MISSING) if fact.kind is FileKind.MISSING else CHANGED
        if any(_may_match(path, pattern) for pattern in self.patterns):
            return CHANGED
        return CHANGED if self.unknown else None

    def tags(self, path: FsPath) -> frozenset[Tag]:
        """What a file's content may hold, by what this command wrote there:
        to the file itself or to a tree it is in."""
        if self.unknown:
            return frozenset()
        found: set[Tag] = set()
        for key, fact in self.facts.items():
            if not fact.all_tags:
                continue
            within = path.within(self.paths[key])
            if key == path.key() or (fact.subtree and within is not False):
                found |= fact.all_tags
        return frozenset(found)

    def listing_changed(self, directory: FsPath) -> bool:
        if self.unknown:
            return True
        key = directory.key()
        if key is None:
            return any(p.within(directory) is not False for p in (*self.paths.values(), *self.patterns))
        # Recorded paths with a key are known: below the directory means extending its key.
        below = key if key.endswith(directory.style.separator) else key + directory.style.separator
        return any(k == key or k.startswith(below) for k in self.facts) or \
            any(p.within(directory) is not False for p in self.patterns)

    def join(self, other: Overlay, limits: Limits) -> Overlay:
        if self.unknown or other.unknown:
            return Overlay(unknown=True)
        facts: dict[str, FileFact] = {}
        paths = {**self.paths, **other.paths}
        for key in self.facts.keys() | other.facts.keys():
            mine, theirs = self.facts.get(key), other.facts.get(key)
            if mine is not None and theirs is not None:
                facts[key] = mine.join(theirs, limits)
            else:
                # Changed on one path only: the other still has the original.
                one = mine or theirs
                facts[key] = FileFact(None, subtree=one.subtree, tags=one.all_tags)  # type: ignore[union-attr]
        patterns = tuple(dict.fromkeys((*self.patterns, *other.patterns)))
        if len(facts) + len(patterns) > limits.file_changes:
            return Overlay(unknown=True)
        return Overlay(facts, paths, patterns)


def _may_match(path: FsPath, pattern: FsPath) -> bool:
    if path.style is not pattern.style or path.style.fold(path.root) != pattern.style.fold(pattern.root):
        return False
    # A change below the queried path, or to the queried path itself, both count.
    for mine, theirs in zip(path.parts, pattern.parts):
        if not _component_may_match(mine, theirs, path):
            return False
    return True


def _component_may_match(name: Text, pattern: Text, path: FsPath) -> bool:
    known = name.known
    if known is None:
        return True
    if any(isinstance(s, Opaque) for s in pattern.segments):
        return True
    expression = "".join(s if isinstance(s, str) else s.pattern for s in pattern.segments  # type: ignore[misc]
                         if isinstance(s, (str, Glob)))
    return fnmatch.fnmatchcase(path.style.fold(known), path.style.fold(expression))


#: The key in State.functions of the names ``export -f`` exported (no
#: command name holds a NUL).
EXPORTED_FUNCTIONS = "\x00exported"


@dataclass(frozen=True, slots=True)
class State:
    cwd: Value
    vars: Mapping[str, Var] = field(default_factory=dict)
    functions: Mapping[str, Any] = field(default_factory=dict)
    options: frozenset[ShellOption] = frozenset()
    status: Status = Status.SUCCESS
    positional: tuple[Value, ...] = ()
    buffers: Mapping[int, Value] = field(default_factory=dict)
    files: Overlay = field(default_factory=Overlay)
    reach: Reach = Reach.CERTAIN
    dirstack: tuple[Value, ...] | None = ()        # pushd/popd; None when unknown
    consumed: Mapping[int, int | None] = field(default_factory=dict)  # stdin lines read, per source

    # Variables ------------------------------------------------------------
    def var(self, name: str) -> Var | None:
        return self.vars.get(name)

    def assign(self, name: str, value: Value, *, exported: bool | None = None, readonly: bool | None = None,
               elements: tuple[Value, ...] | None = None) -> State:
        old = self.vars.get(name)
        var = Var(value,
                  exported if exported is not None else (old.exported if old else False),
                  readonly if readonly is not None else (old.readonly if old else False),
                  True, elements)
        return replace(self, vars={**self.vars, name: var})

    def narrow(self, name: str, text: Text) -> State:
        """The same state on the run where variable ``name`` held ``text``
        (one of its alternatives): attributes are kept, only the value is
        narrowed. Used after a command ran once per alternative."""
        old = self.vars.get(name) or unknown_var(name)
        if old.value.single == text:
            return self
        return replace(self, vars={**self.vars, name: replace(old, value=Value.of(text), elements=None)})

    def set_attributes(self, name: str, *, exported: bool | None = None, readonly: bool | None = None) -> State:
        old = self.vars.get(name)
        if old is None:
            # Declared without a value: it holds whatever it held before.
            old = Var(Value.opaque(TextKind.ANY, "$" + name), is_set=None)
        var = replace(old, exported=old.exported if exported is None else exported,
                      readonly=old.readonly if readonly is None else readonly)
        return replace(self, vars={**self.vars, name: var})

    def unset(self, name: str) -> State:
        return replace(self, vars={**self.vars, name: Var(EMPTY_VALUE, is_set=False)})

    def environment(self) -> dict[str, Value]:
        """Exported variables, as a child process would inherit them."""
        return {name: var.value for name, var in self.vars.items() if var.exported and var.is_set is not False}

    def with_buffer(self, buffer: int, data: Value, limits: Limits) -> State:
        current = self.buffers.get(buffer)
        combined = data if current is None else current.concat(data, limits)
        return replace(self, buffers={**self.buffers, buffer: combined})

    def without_buffer(self, buffer: int) -> State:
        return replace(self, buffers={k: v for k, v in self.buffers.items() if k != buffer})

    def possible(self) -> State:
        return replace(self, reach=Reach.POSSIBLE)


def unknown_var(name: str, *, environment: bool = True) -> Var:
    """A variable the analysis never saw assigned: the caller's environment
    may or may not supply it (``environment``: a PowerShell variable that is
    not ``$env:`` is not inherited)."""
    variable = name.removeprefix("env:") if environment else None
    return Var(Value.opaque(TextKind.ANY, "$" + name, variable=variable), exported=True, is_set=None)


def join_states(a: State | None, b: State | None, limits: Limits) -> State | None:
    """Join two states that are alternatives at the same program point.

    The result's reach is the weaker of the two; callers that join *all*
    alternatives of a construct restore the construct's own reach.
    """
    if a is None:
        return b
    if b is None:
        return a
    if a == b:
        return a
    vars: dict[str, Var] = {}
    for name in a.vars.keys() | b.vars.keys():
        left, right = a.vars.get(name, unknown_var(name)), b.vars.get(name, unknown_var(name))
        if left == right:
            vars[name] = left
            continue
        is_set = left.is_set if left.is_set == right.is_set else None
        elements = None
        if left.elements is not None and right.elements is not None and len(left.elements) == len(right.elements):
            elements = tuple(x.join(y, limits) for x, y in zip(left.elements, right.elements))
        vars[name] = Var(left.value.join(right.value, limits), left.exported or right.exported,
                         left.readonly if left.readonly == right.readonly else None, is_set, elements)
    functions = {name: body for name, body in a.functions.items() if b.functions.get(name, body) == body}
    functions.update({name: body for name, body in b.functions.items() if name not in a.functions})
    buffers = {}
    for key in a.buffers.keys() | b.buffers.keys():
        left_buffer, right_buffer = a.buffers.get(key, EMPTY_VALUE), b.buffers.get(key, EMPTY_VALUE)
        buffers[key] = left_buffer.join(right_buffer, limits)
    positional: tuple[Value, ...]
    if len(a.positional) == len(b.positional):
        positional = tuple(x.join(y, limits) for x, y in zip(a.positional, b.positional))
    else:
        positional = a.positional if len(a.positional) > len(b.positional) else b.positional
        positional = tuple(Value.opaque(TextKind.ANY, f"${i + 1}") for i in range(len(positional)))
    reach = Reach.CERTAIN if a.reach is b.reach is Reach.CERTAIN else Reach.POSSIBLE
    dirstack: tuple[Value, ...] | None = None
    if a.dirstack is not None and b.dirstack is not None and len(a.dirstack) == len(b.dirstack):
        dirstack = tuple(x.join(y, limits) for x, y in zip(a.dirstack, b.dirstack))
    consumed = {key: a.consumed.get(key, 0) if a.consumed.get(key, 0) == b.consumed.get(key, 0) else None
                for key in a.consumed.keys() | b.consumed.keys()}
    return State(cwd=a.cwd.join(b.cwd, limits), vars=vars, functions=functions,
                 options=a.options & b.options, status=a.status.join(b.status), positional=positional,
                 buffers=buffers, files=a.files.join(b.files, limits), reach=reach,
                 dirstack=dirstack, consumed=consumed)


class FsView:
    """Evidence seen through the changes earlier commands made."""

    def __init__(self, evidence: Evidence, overlay: Overlay):
        self.evidence, self.overlay = evidence, overlay

    def stat(self, path: FsPath) -> Stat | Unavailable:
        fact = self.overlay.lookup(path)
        if fact is not None:
            if fact.kind is None:
                return Unavailable.CHANGED
            if fact.kind is FileKind.MISSING:
                return MISSING
            size = None
            return Stat(fact.kind, size)
        # A missing ancestor recorded by the overlay already answered above.
        return self.evidence.stat(path)

    def read(self, path: FsPath) -> Value | Unavailable:
        fact = self.overlay.lookup(path)
        if fact is not None:
            if fact.kind is FileKind.FILE and fact.content is not None:
                return fact.content
            return Unavailable.CHANGED
        content = self.evidence.read(path)
        return content if isinstance(content, Unavailable) else Value.literal(content)

    def list(self, directory: FsPath) -> tuple[str, ...] | Unavailable:
        """The directory's entries: the evidence listing updated with the
        overlay's exact changes to direct children."""
        overlay = self.overlay
        if overlay.unknown or overlay.lookup(directory) is not None:
            return Unavailable.CHANGED
        if any(p.within(directory) is not False for p in overlay.patterns):
            return Unavailable.CHANGED
        changed = [(key, path) for key, path in overlay.paths.items() if path.within(directory) is not False]
        base = self.evidence.list(directory)
        if not changed or isinstance(base, Unavailable):
            return base
        entries = set(base)
        depth = len(directory.parts)
        for key, path in changed:
            if path.within(directory) is None or len(path.parts) <= depth:
                return Unavailable.CHANGED
            name = path.parts[depth].known
            if name is None:
                return Unavailable.CHANGED
            if len(path.parts) > depth + 1:
                if name not in entries:
                    return Unavailable.CHANGED   # a new entry may have been made on the way
                continue
            kind = overlay.facts[key].kind
            if kind is None:
                return Unavailable.CHANGED
            if kind is FileKind.MISSING:
                entries.discard(name)
            else:
                entries.add(name)
        return tuple(sorted(entries))
