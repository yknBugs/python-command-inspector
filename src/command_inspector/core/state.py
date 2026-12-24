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

import itertools
import operator

import fnmatch
import re
from collections import OrderedDict
from collections.abc import Iterable, Mapping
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
    DOTGLOB = "dotglob"       # shopt -s dotglob: * matches names starting with a dot
    NULLGLOB = "nullglob"     # a pattern that matches nothing is removed
    FAILGLOB = "failglob"     # a pattern that matches nothing is an error: the command does not run
    NOCASEGLOB = "nocaseglob" # patterns match without regard to case
    GLOBSTAR = "globstar"     # ** matches any number of folders


#: Options on along any path are on after the paths join: the glob may match more.
_UNION_OPTIONS = frozenset({ShellOption.DOTGLOB, ShellOption.NOCASEGLOB, ShellOption.GLOBSTAR})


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
    # A name reference (declare -n): the variable it stands for, "" before one is given
    # (declare -n r), UNKNOWN_REFERENCE when not known; None: an ordinary variable.
    ref: str | None = None


UNKNOWN_REFERENCE = "\x00unknown"
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_REFERENCE_HOPS = 8          # bash follows a chain of name references this far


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
            # Recorded paths are known, so only the path's own ancestors can hold it;
            # their keys are the starts of this key, up to a separator (and the root).
            # A deep path has more ancestors than there are facts: then look at each fact.
            separator = path.style.separator
            if not path.parts:
                ancestors: Iterable[tuple[str, FileFact]] = ()
            elif len(self.facts) < len(path.parts):
                ancestors = ((k, f) for k, f in self.facts.items() if len(k) < len(key) and key.startswith(k)
                             and (k.endswith(separator) or key[len(k)] == separator))
            else:
                root = len(path.style.fold(path.root))
                ends = [root, *(i for i in range(root, len(key)) if key[i] == separator)]
                ancestors = ((key[:end], self.facts[key[:end]]) for end in ends if key[:end] in self.facts)
            for _, fact in ancestors:
                if fact.subtree:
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


@dataclass(frozen=True, slots=True)
class Aliases:
    """Bash aliases (bash/aliases.py). An alias is a word the parser replaces,
    so it applies to the lines read after the one that defined it:
    ``defined`` holds what ``alias``/``unalias`` set so far, ``active`` what
    the parser uses (``defined`` as it was when the current line was read).
    Each maps a name to (value, certain); not certain: it may not exist.
    ``enabled``: expand_aliases (set in sh, --posix and -i); None: on some
    paths only."""
    defined: Mapping[str, tuple[Value, bool]] = field(default_factory=dict)
    active: Mapping[str, tuple[Value, bool]] = field(default_factory=dict)
    enabled: bool | None = False
    active_enabled: bool | None = False

    def committed(self) -> Aliases:
        """A new line is read: the definitions so far apply to it."""
        if self.active is self.defined and self.active_enabled == self.enabled:
            return self
        return Aliases(self.defined, self.defined, self.enabled, self.enabled)

    def join(self, other: Aliases, limits: Limits) -> Aliases:
        if self == other:
            return self
        return Aliases(_join_aliases(self.defined, other.defined, limits),
                       _join_aliases(self.active, other.active, limits),
                       self.enabled if self.enabled == other.enabled else None,
                       self.active_enabled if self.active_enabled == other.active_enabled else None)


def _join_aliases(a: Mapping[str, tuple[Value, bool]], b: Mapping[str, tuple[Value, bool]],
                  limits: Limits) -> Mapping[str, tuple[Value, bool]]:
    if a is b:
        return a
    joined: dict[str, tuple[Value, bool]] = {}
    for name in a.keys() | b.keys():
        left, right = a.get(name), b.get(name)
        if left is None or right is None:
            value, _ = left or right       # type: ignore[misc]
            joined[name] = (value, False)
        else:
            joined[name] = (left[0].join(right[0], limits), left[1] and right[1])
    return joined


NO_ALIASES = Aliases()


#: The key in State.functions of the names ``export -f`` exported (no
#: command name holds a NUL).
EXPORTED_FUNCTIONS = "\x00exported"


@dataclass(frozen=True, slots=True)
class State:
    cwd: Value
    vars: Mapping[str, Var] = field(default_factory=dict)
    functions: Mapping[str, Any] = field(default_factory=dict)
    options: frozenset[ShellOption] = frozenset()
    aliases: Aliases = NO_ALIASES
    # hash -p PATH NAME: NAME runs PATH (value, certain), as Aliases.defined.
    hashed: Mapping[str, tuple[Value, bool]] = field(default_factory=dict)
    status: Status = Status.SUCCESS
    positional: tuple[Value, ...] = ()
    arg0: Value | None = None           # $0: the script as named (bash FILE), NAME of bash -c CODE NAME; None: bash
    buffers: Mapping[int, Value] = field(default_factory=dict)
    files: Overlay = field(default_factory=Overlay)
    reach: Reach = Reach.CERTAIN
    dirstack: tuple[Value, ...] | None = ()        # pushd/popd; None when unknown
    consumed: Mapping[int, int | None] = field(default_factory=dict)  # stdin lines read, per source
    # The shell's own descriptors changed by "exec >file" (shell/runtime.py ShellStream): later commands write there.
    streams: tuple[Any, ...] = ()
    # Links the command made: the key of the link's path -> the FsPath it points to (Context.resolve follows them).
    links: Mapping[str, Any] = field(default_factory=dict)
    # Limits.variables: past this many names, the variable accessed least recently is no
    # longer tracked (never a readonly one). ``untracked`` holds the tags of the values
    # such variables held (None: none so far); ``recency`` orders names by last access.
    variable_limit: int = 1024
    untracked: frozenset[Tag] | None = None
    recency: Recency | None = field(default=None, compare=False)
    # What a value may hold (Context.taint: a secret read earlier in its known text): an
    # untracked variable keeps that, as its text is gone.
    taint: Any = field(default=None, compare=False)

    # Variables ------------------------------------------------------------
    def target(self, name: str) -> str:
        """The variable ``name`` stands for: itself, or what its name
        references lead to (``UNKNOWN_REFERENCE`` when one is not known)."""
        for _ in range(_REFERENCE_HOPS):
            var = self.vars.get(name)
            if var is None or not var.ref or var.is_set is False:
                return name
            name = var.ref
            if name == UNKNOWN_REFERENCE:
                return name
        return name

    def _last_reference(self, name: str) -> Var | None:
        """The last name reference on the way from ``name`` to an unknown target."""
        last = None
        for _ in range(_REFERENCE_HOPS):
            var = self.vars.get(name)
            if var is None or not var.ref or var.is_set is False:
                return None
            last, name = var, var.ref
            if name == UNKNOWN_REFERENCE:
                return last
        return None

    def var(self, name: str) -> Var | None:
        """The variable ``name`` stands for, through name references. With an
        unknown target, what was last assigned through the reference (kept
        on it), else any value."""
        last = self._last_reference(name)
        name = self.target(name)
        if name == UNKNOWN_REFERENCE:
            return Var(last.value if last is not None else Value.opaque(TextKind.ANY, "a referenced variable"),
                       is_set=None, elements=last.elements if last is not None else None)
        found = self.vars.get(name)
        if found is not None and self.recency is not None:
            self.recency.touch(name)
        if found is None and self.untracked is not None:
            # The name may be one no longer tracked: any text, holding what those values held.
            return Var(Value.opaque(TextKind.ANY, "$" + name, tags=self.untracked), is_set=None)
        return found

    def _with_var(self, name: str, var: Var) -> State:
        if self.recency is not None:
            self.recency.touch(name)
        if name in self.vars or len(self.vars) < self.variable_limit:
            return replace(self, vars={**self.vars, name: var})
        variables = {**self.vars, name: var}
        dropped = _evict(variables, len(variables) - self.variable_limit, self.recency, keep=name)
        if len(variables) > self.variable_limit:
            # Every other variable is read-only and stays: the new one is not
            # tracked either (it may hold anything), so the table stays within
            # the limit and each assignment costs no more than the limit.
            variables.pop(name)
            dropped.append(var)
            if self.recency is not None:
                self.recency.order.pop(name, None)
        return replace(self, vars=variables, untracked=_untracked(self, dropped))

    def assign(self, name: str, value: Value, *, exported: bool | None = None, readonly: bool | None = None,
               elements: tuple[Value, ...] | None = None, force: bool = False) -> State:
        """``force``: the caller has already applied its shell's rules
        (PowerShell's Set-Variable -Force overrides ReadOnly). Through a name
        reference the variable it stands for changes; with an unknown one,
        which is not known: nothing tracked changes."""
        own = self.vars.get(name)
        if own is not None and own.ref == "" and own.is_set is not False:
            # declare -n r; r=t: the first assignment gives the reference its variable.
            known = value.single.known if value.single is not None else None
            return self._with_var(name, replace(own, value=value, ref=known if known and _NAME.fullmatch(known)
                                                else UNKNOWN_REFERENCE))
        last = self._last_reference(name)
        name = self.target(name)
        if name == UNKNOWN_REFERENCE:
            # Some variable changes (which, not known); reading through the reference gives the value.
            assert last is not None
            holder = next(n for n, v in self.vars.items() if v is last)
            return self._with_var(holder, replace(last, value=value, elements=elements))
        old = self.vars.get(name)
        if force:
            pass
        elif old is not None and old.readonly:
            # Bash refuses to change a read-only variable however it is assigned (read, printf -v,
            # mapfile, getopts, for, ${X:=v}, arithmetic): it keeps its value.
            return self
        elif old is not None and old.readonly is None:
            # Read-only on some paths: either value may follow.
            value, elements = old.value.join(value, Limits()), None
        var = Var(value,
                  exported if exported is not None else (old.exported if old else False),
                  readonly if readonly is not None else (old.readonly if old else False),
                  True, elements)
        return self._with_var(name, var)

    def narrow(self, name: str, text: Text) -> State:
        """The same state on the run where variable ``name`` held ``text``
        (one of its alternatives): attributes are kept, only the value is
        narrowed. Used after a command ran once per alternative."""
        name = self.target(name)
        if name == UNKNOWN_REFERENCE:
            return self
        old = self.vars.get(name) or unknown_var(name)
        if old.value.single == text:
            return self
        return self._with_var(name, replace(old, value=Value.of(text), elements=None))

    def maybe_readonly(self, name: str) -> State:
        """Variable ``name`` became read-only on some paths only (an option
        that is not known): a later assignment may or may not change it."""
        name = self.target(name)
        old = self.vars.get(name)
        return self if old is None or old.readonly is True else self._with_var(name, replace(old, readonly=None))

    def set_attributes(self, name: str, *, exported: bool | None = None, readonly: bool | None = None) -> State:
        name = self.target(name)
        if name == UNKNOWN_REFERENCE:
            return self
        old = self.vars.get(name)
        if old is None:
            # Declared without a value: it holds whatever it held before.
            old = Var(Value.opaque(TextKind.ANY, "$" + name), is_set=None)
        var = replace(old, exported=old.exported if exported is None else exported,
                      readonly=old.readonly if readonly is None else readonly)
        return self._with_var(name, var)

    def unset(self, name: str, *, reference: bool = False) -> State:
        """``unset NAME`` unsets what a name reference stands for; ``unset -n``
        (``reference``) the reference itself."""
        if not reference:
            name = self.target(name)
            if name == UNKNOWN_REFERENCE:
                return self
        return self._with_var(name, Var(EMPTY_VALUE, is_set=False))

    def reference(self, name: str, target: str, *, readonly: bool | None = None) -> State:
        """``declare -n NAME=TARGET``: NAME stands for TARGET from now on."""
        old = self.vars.get(name)
        return self._with_var(name, Var(Value.literal(target) if target != UNKNOWN_REFERENCE else
                                        Value.opaque(TextKind.ANY, f"name reference {name}"),
                                        old.exported if old else False,
                                        readonly if readonly is not None else (old.readonly if old else False),
                                        True, None, target))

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


class Recency:
    """Variable names by last access, oldest first. One per analysis, shared
    by its states: which variable to stop tracking is a choice of precision,
    any choice is sound."""

    def __init__(self, initial: Iterable[str] = ()) -> None:
        self.order: OrderedDict[str, None] = OrderedDict()
        self.initial = tuple(initial)      # the starting variables: the only names never accessed

    def touch(self, name: str) -> None:
        self.order[name] = None
        self.order.move_to_end(name)


_READONLY = operator.attrgetter("readonly")


def _evict(variables: dict[str, Var], count: int, recency: Recency | None, keep: str | None = None) -> list[Var]:
    """Remove ``count`` variables accessed least recently, never a readonly
    one nor ``keep``; return them."""
    seen = recency.order if recency is not None else {}
    initial = recency.initial if recency is not None else tuple(variables)
    # The usual case: among the oldest few candidates, in the order below, enough may go.
    # (Starting names already gone are skipped at C speed: they stay in ``initial``.)
    order = filter(variables.__contains__, itertools.chain(itertools.filterfalse(seen.__contains__, initial), seen))
    quick = [n for n in itertools.islice(order, 16) if n != keep and variables[n].readonly is False][:count]
    if len(quick) == count:
        for name in quick:
            if recency is not None:
                recency.order.pop(name, None)
        return [variables.pop(name) for name in quick]
    mutable_count = list(map(_READONLY, variables.values())).count(False)
    if keep in variables and variables[keep].readonly is False:
        mutable_count -= 1
    if mutable_count == 0:
        return []                                      # all read-only: nothing may go
    # The names that may go, found at C speed: read-only ones never go, and
    # passing over them name by name would cost the table for every new name.
    flags = map(operator.is_, map(_READONLY, variables.values()), itertools.repeat(False))
    mutable = set(itertools.compress(list(variables), flags))
    mutable.discard(keep)
    evictable = mutable.__contains__
    # Names never accessed (the starting environment) first, then by last access (oldest first).
    victims = list(itertools.islice(filter(evictable, itertools.filterfalse(seen.__contains__, initial)), count))
    if len(victims) < count:
        victims += itertools.islice(filter(evictable, seen), count - len(victims))
    if len(victims) < count:                           # a child's own starting variables
        chosen = set(victims)
        victims += [n for n in variables if n not in seen and n not in chosen and evictable(n)][:count - len(victims)]
    for name in victims:
        if recency is not None:
            recency.order.pop(name, None)
    return [variables.pop(name) for name in victims]


def _untracked(state: State, dropped: list[Var]) -> frozenset[Tag] | None:
    if not dropped:
        return state.untracked
    values = [value for var in dropped for value in (var.value, *(var.elements or ()))]
    return (state.untracked or frozenset()).union(
        *(state.taint(v) if state.taint is not None else v.tags for v in values))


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
        ref = left.ref if left.ref == right.ref else (UNKNOWN_REFERENCE if left.ref or right.ref else None)
        vars[name] = Var(left.value.join(right.value, limits), left.exported or right.exported,
                         left.readonly if left.readonly == right.readonly else None, is_set, elements, ref)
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
    untracked = None if a.untracked is None and b.untracked is None else \
        (a.untracked or frozenset()) | (b.untracked or frozenset())
    if len(vars) > a.variable_limit:
        # Each path tracked its own names: the ones accessed least recently are dropped.
        dropped = _evict(vars, len(vars) - a.variable_limit, a.recency)
        untracked = _untracked(replace(a, untracked=untracked), dropped)
    return State(cwd=a.cwd.join(b.cwd, limits), vars=vars, functions=functions, variable_limit=a.variable_limit,
                 untracked=untracked, taint=a.taint, recency=a.recency,
                 options=(a.options & b.options) | ((a.options | b.options) & _UNION_OPTIONS),
                 aliases=a.aliases.join(b.aliases, limits), hashed=_join_aliases(a.hashed, b.hashed, limits), status=a.status.join(b.status), positional=positional,
                 arg0=a.arg0 if a.arg0 == b.arg0 else (a.arg0 or Value.literal("bash")).join(
                     b.arg0 or Value.literal("bash"), limits),
                 buffers=buffers, files=a.files.join(b.files, limits), reach=reach,
                 dirstack=dirstack, consumed=consumed, streams=_join_streams(a.streams, b.streams),
                 links={**a.links, **b.links})        # a link made on one path only may be followed


def _join_streams(a: tuple[Any, ...], b: tuple[Any, ...]) -> tuple[Any, ...]:
    """Descriptors "exec >file" changed on one path only stay changed, as
    possible: what is written through them possibly reaches the file."""
    if a == b:
        return a
    kept = [s for s in a if s in b]
    for stream in (*a, *b):
        if stream not in kept and not any(k.fd == stream.fd for k in kept):
            kept.append(replace(stream, possible=True))
    return tuple(kept)


def through_links(path: FsPath, state: State | Mapping[str, Any]) -> FsPath:
    """``path`` with each link the command made above it replaced by what
    it points to (``l\\System32`` under the junction ``l`` to ``C:\\Windows``
    is ``C:\\Windows\\System32``). A link to a link is followed too, a few
    times: a loop stops."""
    links = state.links if isinstance(state, State) else state
    if not links:
        return path
    for _ in range(8):
        found = _deepest_link(path, links)
        if found is None:
            return path
        size, target = found
        path = FsPath(target.style, target.root, target.parts + path.parts[size:])
    return path


def _deepest_link(path: FsPath, links: Mapping[str, Any]) -> tuple[int, FsPath] | None:
    """The deepest folder above ``path`` that is a link, as (its number of
    parts, its target). The path's known start is joined once and each link
    tested against it: linear in the path, not quadratic."""
    names: list[str] = []
    for part in path.parts[:-1]:
        if part.known is None:
            break
        names.append(part.known)
    if not names:
        return None
    sep = path.style.separator
    root = path.style.fold(path.root)
    known = path.style.fold(path.root + sep.join(names))
    best: tuple[int, FsPath] | None = None
    for key, target in links.items():
        if not isinstance(target, FsPath) or len(key) <= len(root) or not known.startswith(key):
            continue
        if len(known) > len(key) and known[len(key)] != sep:
            continue                    # /w/ab is not below the link /w/a
        size = key[len(root):].count(sep) + 1
        if size <= len(names) and (best is None or size > best[0]):
            best = (size, target)
    return best


class FsView:
    """Evidence seen through the changes earlier commands made."""

    def __init__(self, evidence: Evidence, overlay: Overlay, links: Mapping[str, Any] | None = None):
        self.evidence, self.overlay, self.links = evidence, overlay, links or {}

    def _followed(self, path: FsPath) -> FsPath:
        """A link the command made is followed, as stat and open follow a symbolic link."""
        for _ in range(8):
            target = self.links.get(path.key() or "")
            if not isinstance(target, FsPath):
                return path
            path = through_links(target, self.links)
        return path

    def stat(self, path: FsPath) -> Stat | Unavailable:
        if not isinstance(path, FsPath):
            return Unavailable.UNRESOLVED_PATH      # a path with unknown parts ($FILE) names no one file
        path = self._followed(path) if self.links else path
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
        if not isinstance(path, FsPath):
            return Unavailable.UNRESOLVED_PATH
        path = self._followed(path) if self.links else path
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
        if not isinstance(directory, FsPath):
            return Unavailable.UNRESOLVED_PATH
        directory = self._followed(directory) if self.links else directory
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
