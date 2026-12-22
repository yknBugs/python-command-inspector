"""PowerShell cmdlets: parameter binding and the file effects of each cmdlet.

Binding follows PowerShell's rules closely enough for the analysis:

* Parameter names are case-insensitive and may be shortened to any unique
  prefix (``-r`` is ``-Recurse`` for Remove-Item); aliases (``-LP``) count.
* A switch is on when named, or ``-Recurse:$false`` sets it explicitly.
* Arguments that are not named fill the positional parameters in order.
* An unknown or ambiguous parameter, or a missing value, is a binding
  error: the cmdlet does not run.
* A splatted ``@opts`` whose content is unknown may set any parameter: the
  switches it could set are unknown (``execution.option-unresolved``), and
  the first positional parameter, when nothing else binds it, is unknown
  rather than missing (``Remove-Item @opts`` deletes an unresolved path).
  A splat of a known hashtable binds its entries by name.

Aliases: those PowerShell defines on every platform, and those it defines
only on Windows (``ls rm cp mv cat ps sort kill``; InitialSessionState.cs,
``#if !UNIX``). Elsewhere those names run the native programs.
"""
from __future__ import annotations

import fnmatch
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field

from ..core.effects import Action, Effect
from ..core.limits import Limits
from ..core.evidence import FileKind
from ..core.paths import FsPath, PathStyle, link_destination
from ..core.evidence import Stat
from ..core.state import State, Status
from ..core.targets import AccountTarget, MachineTarget, SystemTarget, ProcessTarget, Selection, Target, UnknownReason, UnknownTarget, UsageTarget
from ..core.text import EMPTY, Opaque, Text, TextKind
from ..commands.base import CodeRun
from ..core.values import EMPTY_VALUE, Value

TRUE = Text.literal("True")
FALSE = Text.literal("False")

Item = Text | tuple[Text, ...]


def boolean(value: bool) -> Text:
    return TRUE if value else FALSE


def truth(text: Text) -> bool | None:
    """PowerShell truthiness of a value: empty and $false are false. The
    entries a listing stands for (dir\\*) may be none."""
    if text.has_glob:
        return None
    known = text.known
    if known is not None:
        if known == TRUE.known:
            return True
        if known == FALSE.known:
            return False
        return known != ""
    return None if text.may_be_empty else True


def plain(text: Text) -> Text:
    """The text a value shows as a string ($true is "True")."""
    if text.known == TRUE.known:
        return Text.literal("True")
    if text.known == FALSE.known:
        return Text.literal("False")
    return text


def items(item: Item | None) -> list[Text]:
    if item is None:
        return []
    return list(item) if isinstance(item, tuple) else [item]


def stringify(item: Item) -> Text:
    """An array in a string is its items joined by spaces ($OFS)."""
    if isinstance(item, tuple):
        out = EMPTY
        for index, text in enumerate(item):
            out = out + (Text.literal(" ") if index else EMPTY) + plain(text)
        return out
    return plain(item)


@dataclass(frozen=True, slots=True)
class Param:
    name: str
    switch: bool = False
    aliases: tuple[str, ...] = ()


COMMON = (
    Param("Verbose", True, ("vb",)), Param("Debug", True, ("db",)), Param("ErrorAction", aliases=("ea",)),
    Param("WarningAction", aliases=("wa",)), Param("InformationAction", aliases=("infa",)),
    Param("ProgressAction", aliases=("proga",)), Param("ErrorVariable", aliases=("ev",)),
    Param("WarningVariable", aliases=("wv",)), Param("InformationVariable", aliases=("iv",)),
    Param("OutVariable", aliases=("ov",)), Param("OutBuffer", aliases=("ob",)),
    Param("PipelineVariable", aliases=("pv",)),
)
SHOULD_PROCESS = (Param("WhatIf", True, ("wi",)), Param("Confirm", True, ("cf",)))


class BindingError(Exception):
    pass


class UnknownParameter(BindingError):
    """A parameter the cmdlet's model does not list. The model may be
    incomplete, so this is an unmodeled option, not a binding failure."""

    def __init__(self, message: str, name: str):
        super().__init__(message)
        self.name = name


@dataclass
class Bound:
    """Bound parameters. ``unknown`` is set when a splat of unknown content
    may have set any parameter."""
    values: dict[str, Item] = field(default_factory=dict)
    unknown: list[str] = field(default_factory=list)

    def has(self, name: str) -> bool:
        return name in self.values

    def switch(self, name: str) -> bool | None:
        if name in self.values:
            value = self.values[name]
            return truth(stringify(value) if isinstance(value, tuple) else value) is not False
        return None if self.unknown else False

    def certain(self, name: str) -> bool:
        """Whether a switch is certainly on (-WhatIf, not -WhatIf:$false or -WhatIf:$x)."""
        value = self.values.get(name)
        if value is None or isinstance(value, tuple):
            return False
        return value.known is not None and truth(value) is True

    def list(self, name: str) -> list[Text]:
        return items(self.values.get(name))

    def text(self, name: str) -> Text | None:
        value = self.values.get(name)
        return None if value is None else stringify(value)


@dataclass(frozen=True)
class Cmdlet:
    name: str
    params: tuple[Param, ...]
    positional: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    windows_aliases: tuple[str, ...] = ()
    remaining: str | None = None          # takes every extra positional argument
    pipeline: str | None = None           # bound from pipeline input
    should_process: bool = False
    run: Callable[[Call], Result] | None = None

    def all_params(self) -> tuple[Param, ...]:
        return self.params + COMMON + (SHOULD_PROCESS if self.should_process else ())

    def lookup(self, written: str) -> Param:
        lowered = written.casefold()
        params = self.all_params()
        for param in params:
            if lowered == param.name.casefold() or lowered in (a.casefold() for a in param.aliases):
                return param
        found = [p for p in params if p.name.casefold().startswith(lowered)]
        if len(found) == 1:
            return found[0]
        if not found:
            raise UnknownParameter(f"A parameter cannot be found that matches parameter name '{written}'.", written)
        raise BindingError(f"Parameter cannot be processed because the parameter name '{written}' is ambiguous.")


# Elements after evaluation: ("param", name, value or None), ("arg", item),
# ("splat", name), ("end",).
Element = tuple


def bind(cmdlet: Cmdlet, elements: list[Element]) -> Bound:
    bound = Bound()
    positional: list[Item] = []
    index = 0
    parameters_ended = False
    while index < len(elements):
        element = elements[index]
        index += 1
        kind = element[0]
        if kind == "end":
            parameters_ended = True
        elif kind == "splat":
            bound.unknown.append("@" + element[1])
        elif kind == "param" and not parameters_ended:
            param = cmdlet.lookup(element[1])
            value = element[2]
            if param.name in bound.values:
                raise BindingError(f"Cannot bind parameter because parameter '{param.name}' is specified more than once.")
            if param.switch:
                bound.values[param.name] = value if value is not None else TRUE
            elif value is not None:
                bound.values[param.name] = value
            elif index < len(elements) and elements[index][0] == "arg":
                bound.values[param.name] = elements[index][1]
                index += 1
            else:
                raise BindingError(f"Missing an argument for parameter '{param.name}'.")
        elif kind == "param":
            positional.append(Text.literal("-" + element[1]))
        else:
            positional.append(element[1])
    for name in cmdlet.positional:
        # Path and LiteralPath are separate parameter sets: with -LiteralPath
        # the first positional argument is the next parameter (Set-Content
        # -LiteralPath x VALUE).
        if name == "Path" and "LiteralPath" in bound.values:
            continue
        if positional and name not in bound.values:
            bound.values[name] = positional.pop(0)
    if bound.unknown and cmdlet.positional:
        first = cmdlet.positional[0]
        if first not in bound.values and not (first == "Path" and "LiteralPath" in bound.values):
            bound.values[first] = Text.opaque(TextKind.ANY, f"a value of {bound.unknown[0]}")
    if positional:
        if cmdlet.remaining is None:
            raise BindingError("A positional parameter cannot be found that accepts argument "
                               f"'{stringify(positional[0]).describe()}'.")
        rest: list[Text] = []
        for item in positional:
            rest.extend(items(item))
        existing = items(bound.values.get(cmdlet.remaining))
        bound.values[cmdlet.remaining] = tuple(existing + rest)
    return bound


# Running a cmdlet ---------------------------------------------------------------------

@dataclass
class Result:
    effects: list[Effect] = field(default_factory=list)
    output: Value = EMPTY_VALUE           # pipeline output (paths, text, booleans)
    errors: Value = EMPTY_VALUE
    status: Status = Status.SUCCESS
    cwd: Text | None = None               # Set-Location
    runs: list[CodeRun] = field(default_factory=list)   # programs started apart (Start-Process)
    variables: list[tuple[Text, Value]] = field(default_factory=list)   # assigned (Tee-Object -Variable)
    items: bool = False                   # the output objects are file system items (Get-ChildItem)


@dataclass
class Call:
    name: str
    bound: Bound
    piped: Value | None
    state: State
    style: PathStyle
    target: Callable[[Text, bool], Target | None]     # (path text, literal) -> file target
    stat: Callable[[Target], Stat | None]
    path_text: Callable[[Text, bool], Text | None]
    search: Callable[[Text], tuple[Effect, list[Text] | None, frozenset[Text]]]
    searches: list[Effect] = field(default_factory=list)     # wildcard expansions, emitted first
    # Targets a wildcard may not reach: a name starting with a dot, skipped when hidden.
    possible: list[Target] = field(default_factory=list)
    tools: object | None = None       # the policy questions of network models (see bash _PathTools)
    # A hashtable argument's (key, value) entries; None when the text is no hashtable.
    hashtable: Callable[[Text], tuple[tuple[Text, Text], ...] | None] = lambda text: None
    read: Callable[[Target], Value | None] = lambda target: None   # a file's content, when known
    # The input objects are file system items (Get-ChildItem's), not strings: they
    # bind to -Path / -LiteralPath by property name (PSPath) where strings do not.
    piped_items: bool = False

    @property
    def separator(self) -> str:
        return "\\" if self.style is PathStyle.WINDOWS else "/"

    def paths(self, *names: str, literal: tuple[str, ...] = ("LiteralPath",)) -> list[tuple[Text, bool]]:
        """Path arguments: the first parameter given, else the pipeline input."""
        for name in names:
            if self.bound.has(name):
                return [(t, name in literal) for t in self.bound.list(name)]
        if self.piped is not None:
            # An empty input is no object (the cmdlet never runs) or an empty
            # path, which PowerShell refuses to bind: no path either way.
            return [(t, True) for t in self.piped if t.known != ""]
        return []


def _unknown_options(call: Call, *switches: str) -> list[Effect]:
    undecided = [s for s in switches if call.bound.switch(s) is None]
    if not undecided:
        return []
    return [Effect(Action.UNKNOWN, UnknownTarget(
        UnknownReason.UNRESOLVED_OPTIONS,
        f"{call.name}: {' '.join(call.bound.unknown)} may set {', '.join('-' + s for s in undecided)}"))]


def _missing(call: Call, what: str) -> Result:
    effects = [Effect(Action.REJECT, UsageTarget(call.name, what))] if "missing mandatory" in what else []
    return Result(effects, errors=Value.literal(f"{call.name}: {what}\n"), status=Status.FAILURE)


def _status_of(call: Call, targets: list[Target], *, missing_fails: bool = True) -> Status:
    statuses = set()
    for target in targets:
        info = call.stat(target)
        if info is None:
            statuses.add(Status.UNKNOWN)
        elif info.kind is FileKind.MISSING:
            statuses.add(Status.FAILURE if missing_fails else Status.SUCCESS)
        else:
            statuses.add(Status.SUCCESS)
    return statuses.pop() if len(statuses) == 1 else Status.UNKNOWN


def _dots(call: Call) -> bool | None:
    """Whether a wildcard matches names starting with a dot. PowerShell skips
    hidden items unless -Force: on Windows, whether a name is hidden is an
    attribute (Git for Windows hides .git), so it may; elsewhere a name
    starting with a dot is hidden."""
    if call.bound.switch("Force") is True and call.bound.has("Force"):
        return True
    return None if call.style is PathStyle.WINDOWS else False


def _with_dots(text: Text, dots: bool | None) -> Text:
    from ..core.text import Glob
    return Text(Glob(s.pattern, dots) if isinstance(s, Glob) else s for s in text.segments)


def _children(call: Call, text: Text) -> Text:
    """``dir\\*``: the entries a filter or a pipeline of found items stands for."""
    from ..core.text import Glob
    known = text.known
    sep = call.separator
    if known is not None and known.endswith(("\\", "/")):
        return text + Text((Glob("*", _dots(call)),))
    return text + Text.literal(sep) + Text((Glob("*", _dots(call)),))


def _targets(call: Call, paths: list[tuple[Text, bool]], *, children: bool = False) -> list[Target]:
    out = []
    for text, literal in paths:
        if children:
            converted = call.path_text(text, literal)
            if converted is None:
                continue
            text, literal = _children(call, converted), False
        converted = call.path_text(text, literal) if not literal else None
        if converted is not None and converted.has_glob:
            # -Path expands wildcards; a pattern that matches nothing names nothing.
            converted = _with_dots(converted, _dots(call))
            search, matches, hidden = call.search(converted)
            call.searches.append(search)
            if matches is not None:
                for match in matches:
                    target = call.target(match, True)
                    if target is not None:
                        out.append(target)
                        if match in hidden:
                            call.possible.append(target)
                continue
            # What the pattern may name (converted already: its wildcards say whether they match dots).
            target = call.target(converted, True)
            if target is not None:
                out.append(target)
            continue
        target = call.target(text, literal)
        if target is not None:
            out.append(target)
    return out


def remove_item(call: Call) -> Result:
    paths = call.paths("Path", "LiteralPath")
    if not paths:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Path.")
    recursive, force = call.bound.switch("Recurse"), call.bound.switch("Force")
    filtered = any(call.bound.has(p) for p in ("Filter", "Include", "Exclude"))
    targets = _targets(call, paths, children=filtered)
    if call.bound.has("Stream"):
        # -Stream Zone.Identifier: an alternate data stream goes, the file stays (as Unblock-File).
        return Result([Effect(Action.CHANGE_METADATA, t) for t in targets], status=_status_of(call, targets))
    effects = [Effect(Action.DELETE, t, recursive=recursive, force=force) for t in targets]
    effects += _unknown_options(call, "Recurse", "Force")
    return Result(effects, status=_status_of(call, targets))


def _name_matches(call: Call, name: str, pattern: str | None) -> bool:
    if pattern is None:
        return True
    if call.style is PathStyle.WINDOWS:
        return fnmatch.fnmatchcase(name.casefold(), pattern.casefold())
    return fnmatch.fnmatchcase(name, pattern)


def _child_items(call: Call, path: Text, pattern: str | None, *, depth: int = 0) -> list[Text] | None:
    """What Get-ChildItem PATH [-Filter PATTERN] returns, from the evidence:
    a folder's entries whose name matches, a file itself, nothing for a
    missing path; a wildcard path, its matches (a folder among them, its
    entries). None when the evidence cannot tell."""
    dots = _dots(call)
    if path.has_glob:
        _, matches, _ = call.search(_with_dots(path, dots))
        if matches is None or depth:
            return None
        out: list[Text] = []
        for match in matches:
            listed = _child_items(call, match, pattern, depth=depth + 1)
            if listed is None:
                return None
            out.extend(listed)
        return out
    target = call.target(path, True)
    info = call.stat(target) if target is not None else None
    if info is None:
        return None
    if info.kind is FileKind.MISSING:
        return []
    if info.kind is not FileKind.DIRECTORY:
        if path.known is None:
            return None
        return [path] if _name_matches(call, re.split(r"[\\/]", path.known)[-1], pattern) else []
    known = path.known
    separator = "" if known is not None and known.endswith(("\\", "/")) else call.separator
    entries = path + Text.literal(separator) + Text.pattern(pattern or "*", dots=dots)
    _, matches, _ = call.search(entries)
    return matches


def get_child_item(call: Call) -> Result:
    paths = call.paths("Path", "LiteralPath") or [(Text.literal("."), True)]
    recursive = call.bound.switch("Recurse") or call.bound.has("Depth")
    filtered = any(call.bound.has(p) for p in ("Filter", "Include", "Exclude"))
    pattern = call.bound.text("Filter")
    # Only -Filter is followed in the evidence; -Include, -Exclude and -Recurse keep the pattern.
    listable = not recursive and not call.bound.has("Include") and not call.bound.has("Exclude") and \
        (pattern is None or pattern.known is not None)
    effects, found, maybe_none = [], [], False
    for text, literal in paths:
        target = call.target(text, literal)
        if target is None:
            continue
        converted = call.path_text(text, literal)
        searched = recursive or filtered or (converted is not None and converted.has_glob)
        effects.append(Effect(Action.SEARCH if searched else Action.LIST, target, recursive=bool(recursive)))
        if converted is None:
            continue
        listed = _child_items(call, converted, pattern.known if pattern is not None else None) if listable else None
        if listed is not None:
            found.extend(listed)
            continue
        # Not known: what the pattern may stand for, or nothing (an empty folder, nothing matches).
        maybe_none = True
        if converted.has_glob and pattern is None:
            found.append(_with_dots(converted, _dots(call)))
        elif pattern is not None and pattern.known is not None and not converted.has_glob:
            found.append(converted + Text.literal(call.separator) + Text.pattern(pattern.known, dots=_dots(call)))
        else:
            found.append(_children(call, converted))
    if maybe_none:
        found.append(EMPTY)
    output = Value(found, _LIMITS) if found else EMPTY_VALUE
    # -Name writes the names as strings: piped on, they bind no path (Set-Content -Value x fails for each).
    return Result(effects, output=output, status=Status.UNKNOWN, items=not call.bound.switch("Name"))


def get_content(call: Call) -> Result:
    paths = call.paths("Path", "LiteralPath")
    targets = _targets(call, paths)
    output = Value.opaque(TextKind.ANY, "file content")
    # One whole file: its content (its lines, which a pipe to a program joins).
    if len(targets) == 1 and not any(call.bound.has(p) for p in ("TotalCount", "Tail", "Stream", "ReadCount",
                                                                  "Delimiter", "AsByteStream", "Wait")):
        content = call.read(targets[0])
        if content is not None:
            output = content
    return Result([Effect(Action.READ, t) for t in targets], output=output, status=_status_of(call, targets))


def _write(call: Call, action: Action, paths: list[tuple[Text, bool]], content: Value | None, *,
           clobbers: bool = True) -> Result:
    targets = _targets(call, paths)
    return Result([Effect(action, t, content, clobbers=clobbers) for t in targets], status=Status.UNKNOWN)


def set_content(call: Call) -> Result:
    paths = call.paths("Path", "LiteralPath") if (call.bound.has("Path") or call.bound.has("LiteralPath")) or \
        (call.piped_items and call.bound.has("Value")) else []
    if not paths:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Path.")
    content = Value.of(call.bound.text("Value") or EMPTY) if call.bound.has("Value") else call.piped
    action = Action.APPEND if call.name.casefold() in ("add-content", "ac") else Action.WRITE
    return _write(call, action, paths, content)


def clear_content(call: Call) -> Result:
    # Empties existing files only; it never creates one.
    return _write(call, Action.WRITE, call.paths("Path", "LiteralPath"), EMPTY_VALUE, clobbers=False)


def out_file(call: Call) -> Result:
    paths = [(t, False) for t in call.bound.list("FilePath")] or \
        [(t, True) for t in call.bound.list("LiteralPath")]
    if not paths:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: FilePath.")
    action = Action.APPEND if call.bound.switch("Append") else Action.WRITE
    # -NoClobber refuses to replace an existing file.
    return _write(call, action, paths, call.piped if call.piped is not None else call_input(call),
                  clobbers=call.bound.switch("NoClobber") is not True)


def call_input(call: Call) -> Value | None:
    text = call.bound.text("InputObject")
    return Value.of(text) if text is not None else None


def new_item(call: Call) -> Result:
    paths = call.bound.list("Path")
    name = call.bound.text("Name")
    if name is not None:
        paths = [p + Text.literal(call.separator) + name for p in paths] or [name]
    if not paths:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Path.")
    kind = (call.bound.text("ItemType") or Text.literal("File")).known
    directory = kind is not None and kind.casefold() in ("directory", "container")
    unknown_kind = kind is None
    link = kind is not None and kind.casefold() in ("symboliclink", "junction", "hardlink")
    effects = []
    for text in paths:
        target = call.target(text, True)
        if target is None:
            continue
        if link:
            # A link to -Value (-Target): paths under it then name paths under what it points to.
            destination = call.bound.text("Value")
            symbolic = kind.casefold() == "symboliclink"  # type: ignore[union-attr]
            pointed = call.target(link_destination(text, destination, symbolic, "\\/"), True) \
                if destination is not None else None
            path = getattr(pointed, "path", None)
            effects.append(Effect(Action.CREATE, target,
                                  created=FileKind.DIRECTORY if kind.casefold() == "junction" else FileKind.FILE,  # type: ignore[union-attr]
                                  link=path if isinstance(path, FsPath) else None))
            continue
        value = Value.of(call.bound.text("Value") or EMPTY) if call.bound.has("Value") else EMPTY_VALUE
        if not directory and not unknown_kind and call.bound.switch("Force"):
            # New-Item -Force replaces an existing file.
            effects.append(Effect(Action.WRITE, target, value))
            continue
        if unknown_kind:
            effects.append(Effect(Action.CREATE, target))
        else:
            effects.append(Effect(Action.CREATE, target, created=FileKind.DIRECTORY if directory else FileKind.FILE))
        if call.bound.has("Value"):
            # Without -Force, New-Item fails on an existing file: never a replacement.
            effects.append(Effect(Action.WRITE, target, value, clobbers=False))
    return Result(effects, output=Value(paths, _LIMITS) if paths else EMPTY_VALUE, status=Status.UNKNOWN)


def copy_item(call: Call, move: bool = False) -> Result:
    sources = call.paths("Path", "LiteralPath")
    destination = call.bound.text("Destination") or Text.literal(".")
    recursive = True if move else call.bound.switch("Recurse")
    effects = []
    for target in _targets(call, sources):
        effects.append(Effect(Action.DELETE if move else Action.READ, target, recursive=recursive,
                              force=call.bound.switch("Force") if move else False))
    dest = call.target(destination, True)
    if dest is not None:
        # Copy-Item replaces an existing file; Move-Item only with -Force.
        clobbers = call.bound.switch("Force") is True if move else True
        effects.append(Effect(Action.WRITE, dest, recursive=recursive, clobbers=clobbers))
    effects += _unknown_options(call, *(() if move else ("Recurse",)))
    return Result(effects, status=Status.UNKNOWN)


def rename_item(call: Call) -> Result:
    sources = call.paths("Path", "LiteralPath")
    new = call.bound.text("NewName")
    effects = [Effect(Action.DELETE, t, recursive=True, force=call.bound.switch("Force")) for t in _targets(call, sources)]
    for text, literal in sources:
        converted = call.path_text(text, literal)
        if new is None or converted is None:
            continue
        parts = converted.split("\\/")
        parent = EMPTY
        if parts is not None and len(parts) > 1:
            for piece in parts[:-1]:
                parent = parent + piece + Text.literal(call.separator)
        target = call.target(parent + new, True)
        if target is not None:
            effects.append(Effect(Action.CREATE, target))
    return Result(effects, status=Status.UNKNOWN)


def set_location(call: Call) -> Result:
    paths = call.paths("Path", "LiteralPath")
    if not paths:
        return Result(cwd=None, status=Status.SUCCESS)
    text, literal = paths[0]
    converted = call.path_text(text, literal)
    target = call.target(text, literal)
    if converted is None or target is None:
        return Result(status=Status.UNKNOWN, cwd=Text.opaque(TextKind.ANY, "new location"))
    # Entering a folder is a read of it: what runs there next reads it as its own.
    effects = [Effect(Action.READ, target)]
    path = getattr(target, "path", None)
    info = Stat(FileKind.DIRECTORY) if isinstance(path, FsPath) and not path.parts else call.stat(target)
    status = Status.UNKNOWN if info is None else \
        Status.SUCCESS if info.kind is FileKind.DIRECTORY else Status.FAILURE
    cwd = path.as_text() if isinstance(path, FsPath) else Text.opaque(TextKind.ANY, "new location")
    return Result(effects, status=status, cwd=cwd if status is not Status.FAILURE else None)


def test_path(call: Call) -> Result:
    paths = call.paths("Path", "LiteralPath")
    outputs = []
    for text, literal in paths:
        if text.known == "":
            return _missing(call, "Cannot bind argument to parameter 'Path' because it is an empty string.")
        target = call.target(text, literal)
        info = call.stat(target) if target is not None else None
        if info is None:
            outputs.extend((TRUE, FALSE))      # not known: either answer (an unknown text would be true)
        else:
            outputs.append(boolean(info.kind is not FileKind.MISSING))
    return Result(output=Value(outputs, _LIMITS) if outputs else EMPTY_VALUE)


def join_path(call: Call) -> Result:
    bases = call.bound.list("Path")
    children = call.bound.list("ChildPath") + call.bound.list("AdditionalChildPath")
    sep = call.separator
    out = []
    for base in bases or [EMPTY]:
        if not base.segments:
            continue        # an empty -Path does not bind: an error, no output
        text = base
        for child in children:
            known_end = text.known
            child_text = _strip_leading_separators(child)
            if known_end is not None and known_end.endswith(("\\", "/")):
                text = text + child_text
            else:
                text = text + Text.literal(sep) + child_text
        out.append(text)
    if not out:
        return Result(output=EMPTY_VALUE, status=Status.FAILURE)
    return Result(output=Value(out, _LIMITS))


def _strip_leading_separators(text: Text) -> Text:
    segments = list(text.segments)
    if segments and isinstance(segments[0], str):
        segments[0] = segments[0].lstrip("\\/")
    return Text(segments)


def resolve_path(call: Call) -> Result:
    """Resolve-Path, Convert-Path: the absolute paths of the items that exist
    (a missing one is an error and no output, as Get-Item)."""
    paths = call.paths("Path", "LiteralPath")
    targets = _targets(call, paths)
    out = []
    for text in _found_items(call, paths):
        target = call.target(text, True) if text.segments else None
        path = getattr(target, "path", None)
        out.append(EMPTY if not text.segments else path.as_text() if isinstance(path, FsPath) and path.as_text().known
                   is not None else Text.opaque(TextKind.NONEMPTY, "resolved path"))
    return Result(output=Value(out, _LIMITS) if out else EMPTY_VALUE,
                  status=_status_of(call, targets) if targets else Status.UNKNOWN)


def _found_items(call: Call, paths: list[tuple[Text, bool]]) -> list[Text]:
    """The items of these paths, as Get-Item finds them: the path when the
    evidence has it, nothing when it is missing, either (with EMPTY, $null)
    when the evidence cannot tell; a wildcard's matches."""
    found: list[Text] = []
    maybe_none = False
    for text, literal in paths:
        converted = call.path_text(text, literal)
        if converted is None:
            continue
        if not literal and converted.has_glob:
            _, matches, _ = call.search(_with_dots(converted, _dots(call)))
            if matches is None:
                found.append(converted)
                maybe_none = True
            else:
                found.extend(matches)
            continue
        target = call.target(converted, True)
        info = call.stat(target) if target is not None else None
        if info is None:
            found.append(converted)
            maybe_none = True
        elif info.kind is not FileKind.MISSING:
            found.append(converted)
    if maybe_none or not found:
        found.append(EMPTY)
    return found


def write_output(call: Call) -> Result:
    texts = call.bound.list("InputObject")
    if call.piped is not None and not texts:
        return Result(output=call.piped)
    return Result(output=Value([plain(t) for t in texts], _LIMITS) if texts else EMPTY_VALUE)


def pass_through(call: Call) -> Result:
    # Sort-Object, Select-Object -First: the same objects; -Property / -ExpandProperty make others.
    same = not any(call.bound.has(p) for p in ("Property", "ExpandProperty"))
    return Result(output=call.piped if call.piped is not None else EMPTY_VALUE, items=call.piped_items and same)


def where_object(call: Call) -> Result:
    """Passes on the input objects its filter keeps: any of them, or none."""
    if call.piped is None:
        return Result(output=EMPTY_VALUE)
    return Result(output=call.piped.join(EMPTY_VALUE, _LIMITS), items=call.piped_items)


def out_null(call: Call) -> Result:
    return Result()


def get_location(call: Call) -> Result:
    cwd = call.state.cwd.single
    return Result(output=Value.of(cwd) if cwd is not None else Value.opaque(TextKind.NONEMPTY, "location"))


def stop_process(call: Call) -> Result:
    """``Stop-Process -Id ID[,...] | -Name NAME[,...] | -InputObject`` (from
    the pipeline): ends the processes (TerminateProcess, like KILL). Names
    take wildcards and any case. ``-WhatIf`` stops nothing."""
    targets = [ProcessTarget(text, Selection.PID, "KILL") for text in call.bound.list("Id")]
    targets += [ProcessTarget(text, Selection.NAME, "KILL", wildcard=True, ignore_case=True)
                for text in call.bound.list("Name")]
    if call.bound.has("InputObject") or (not targets and call.piped is not None):
        targets.append(ProcessTarget(Text.literal("process objects from the pipeline"), Selection.OTHER, "KILL"))
    if not targets:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Id.")
    return Result(effects=[Effect(Action.SIGNAL, t) for t in targets], errors=Value.opaque(TextKind.ANY,
                  "errors of Stop-Process"), status=Status.UNKNOWN)


def change_power(call: Call) -> Result:
    """``Restart-Computer``, ``Stop-Computer`` [-ComputerName NAME[,...]]:
    reboot or power off this computer or the ones named. ``-WhatIf`` does
    nothing."""
    operation = "reboot" if call.name.casefold() == "restart-computer" else "poweroff"
    hosts = [text for text in call.bound.list("ComputerName")
             if text.known is None or text.known.casefold() not in ("localhost", ".", "127.0.0.1")]
    local = not call.bound.has("ComputerName") or len(hosts) < len(call.bound.list("ComputerName"))
    targets = ([MachineTarget(operation)] if local else []) + [MachineTarget(operation, host) for host in hosts]
    return Result(effects=[Effect(Action.POWER, t) for t in targets], status=Status.UNKNOWN)


def _quoted(word: str) -> str:
    return "'" + word.replace("'", "''") + "'"


def start_process(call: Call) -> Result:
    """``Start-Process [-FilePath] PROGRAM [[-ArgumentList] ARGS] [-Verb
    RunAs] [-Credential C]``: start a program apart from the shell (its
    output does not reach the pipeline). ``-Verb RunAs`` runs it as an
    administrator, ``-Credential`` as another user. The program and its
    arguments form one command line, analyzed like ``cmd`` on Windows and
    ``sh`` elsewhere. Another verb (Open, Print) hands a document to its
    application, which is not analyzed."""
    effects: list[Effect] = []
    verb = call.bound.text("Verb")
    if verb is not None and (verb.known is None or verb.known.casefold() == "runas"):
        effects.append(Effect(Action.ELEVATE, AccountTarget("Start-Process")))
    if call.bound.has("Credential"):
        effects.append(Effect(Action.ELEVATE, AccountTarget(
            "Start-Process", Text.opaque(TextKind.NONEMPTY, "the account of -Credential"))))
    for name in ("RedirectStandardOutput", "RedirectStandardError"):
        for text in call.bound.list(name):
            target = call.target(text, True)
            if target is not None:
                effects.append(Effect(Action.WRITE, target, Value.opaque(TextKind.ANY, f"output of {name}")))
    program = call.bound.text("FilePath")
    if program is None:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: "
                              "FilePath.")
    result = Result(effects=effects, status=Status.UNKNOWN)
    if verb is not None and verb.known is not None and verb.known.casefold() != "runas":
        return result
    words = [program.known, *(t.known for t in call.bound.list("ArgumentList"))]
    if any(w is None for w in words):
        result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
            UnknownReason.CODE_UNAVAILABLE, f"Start-Process {program.describe()}")))
        return result
    result.runs.append(process_run(words, call.style,                      # type: ignore[arg-type]
                                   directory=call.bound.text("WorkingDirectory")))
    return result


def process_run(words: list[str], style: PathStyle, directory: Text | None = None) -> CodeRun:
    """A program started apart with its arguments (Start-Process,
    [Diagnostics.Process]::Start): one command line, analyzed like ``cmd``
    on Windows and ``sh`` elsewhere; in ``directory`` when given."""
    if style is PathStyle.WINDOWS:
        from ..cmd.arguments import windows_command_line
        return CodeRun(windows_command_line([words[0]]) + "".join(" " + w for w in words[1:]), language="cmd",
                       directory=directory)
    if words[0].rsplit("/", 1)[-1] in ("pwsh", "powershell"):
        # PowerShell started from PowerShell: its own interpreter reads the -Command.
        return CodeRun("& " + _quoted(words[0]) + "".join(" " + w for w in words[1:]), language="pwsh",
                       directory=directory)
    return CodeRun(shlex.quote(words[0]) + "".join(" " + w for w in words[1:]), language="bash", directory=directory)


def _reports(subject: str) -> Callable[[Call], Result]:
    """A cmdlet that only reports on the system (Get-Process, Get-Command)."""
    def run(call: Call) -> Result:
        return Result(effects=[Effect(Action.READ, SystemTarget(subject))],
                      output=Value.opaque(TextKind.ANY, f"output of {call.name}"))
    return run


def start_sleep(call: Call) -> Result:
    return Result()


def set_date(call: Call) -> Result:
    """``Set-Date [-Date] DATE | -Adjust SPAN``: set the system clock."""
    value = call.bound.text("Date") or call.bound.text("Adjust")
    if value is None:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Date.")
    return Result(effects=[Effect(Action.CONFIGURE, SystemTarget("clock", value))],
                  output=Value.opaque(TextKind.ANY, "the new date"), status=Status.UNKNOWN)


def set_time_zone(call: Call) -> Result:
    """``Set-TimeZone [-Name] NAME | -Id ID | -InputObject ZONE``: set the
    system time zone (timedatectl set-timezone, tzutil /s)."""
    value = call.bound.text("Name") or call.bound.text("Id") or call.bound.text("InputObject")
    if value is None and call.piped is not None:
        value = Text.literal("the piped time zone")
    if value is None:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Name.")
    return Result(effects=[Effect(Action.CONFIGURE, SystemTarget("time zone", value))],
                  output=Value.opaque(TextKind.ANY, "the time zone"), status=Status.UNKNOWN)


def new_psdrive(call: Call) -> Result:
    """``New-PSDrive [-Name] X [-PSProvider] FileSystem [-Root] ROOT
    -Persist``: maps a Windows drive letter to ROOT (a share), as
    ``net use`` (system.mount); without ``-Persist`` the drive is only a
    name in this session."""
    name, root = call.bound.text("Name"), call.bound.text("Root")
    if name is None or root is None:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: "
                              "Name Root.")
    if not call.bound.certain("Persist"):
        return Result(output=Value.opaque(TextKind.ANY, "a drive"))
    from ..core.targets import FileTarget, MountTarget
    letter = name.known
    place = call.target(Text.literal(f"{letter}:\\"), True) if letter is not None else None
    return Result(effects=[Effect(Action.MOUNT, MountTarget(place if isinstance(place, FileTarget) else None,
                                                            root.describe()))],
                  output=Value.opaque(TextKind.ANY, "a drive"), status=Status.UNKNOWN)


def clear_dns_cache(call: Call) -> Result:
    """``Clear-DnsClientCache``: empty the DNS cache (ipconfig /flushdns)."""
    return Result(effects=[Effect(Action.CONFIGURE, SystemTarget("network", Text.literal("DNS cache")))],
                  status=Status.UNKNOWN)


_WEB_SECRETS = {"Credential": "-Credential", "Token": "-Token", "ProxyCredential": "-ProxyCredential",
                "UseDefaultCredentials": "the default credentials", "Certificate": None}


def invoke_web(call: Call) -> Result:
    """``Invoke-WebRequest``/``Invoke-RestMethod [-Uri] URI``: the rules of
    curl (``commands/network.py``). ``-OutFile`` saves the response (a
    download), ``-InFile`` sends a file (an upload), ``-Credential``,
    ``-Token``, a credential header or a secret in ``-Body`` or the URI
    goes with the request (credentials.send). A whitelisted (loopback) URI
    is not the network. The response is the pipeline output, unknown:
    ``irm URI | iex`` runs code that cannot be read."""
    from ..core.network import url
    from ..core.targets import CredentialTarget, NetworkTarget, without_secrets
    tools = call.tools
    uri = call.bound.text("Uri")
    if uri is None:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Uri.")
    endpoint = url(uri)
    effects: list[Effect] = []
    sent: list[str] = []
    credentials: list[str] = []
    visible: list[str] = []
    for name, description in _WEB_SECRETS.items():
        if call.bound.has(name) and description is not None and call.bound.switch(name) is not False:
            credentials.append(description)
    for text in call.bound.list("InFile"):
        target = call.target(text, True)
        if target is not None:
            effects.append(Effect(Action.READ, target))
            sent.append(text.describe())
            if tools is not None and tools.credential_file(target):            # type: ignore[attr-defined]
                credentials.append(f"the credential file {text.describe()}")
            elif tools is not None and tools.file_holds_secret(target):         # type: ignore[attr-defined]
                credentials.append(f"a secret in {text.describe()}")
    body = call.bound.text("Body")
    if body is not None:
        if tools is not None and (tools.secret(body) or tools.holds_secret(Value.of(body))):  # type: ignore[attr-defined]
            credentials.append("a secret in -Body")
            if tools.written_secret(body):                                       # type: ignore[attr-defined]
                visible.append("-Body")
        if body.known is None or tools is not None and tools.holds_secret(Value.of(body)):  # type: ignore[attr-defined]
            sent.append(f"-Body ({body.describe()})")
    elif call.piped is not None:
        # Pipeline input is the body: Get-Content .env | Invoke-WebRequest URI -Method Post.
        sent.append("the pipeline input")
        if tools is not None and tools.holds_secret(call.piped):                  # type: ignore[attr-defined]
            credentials.append("a secret in the pipeline input")
    headers = call.bound.text("Headers")
    for key, value in (call.hashtable(headers) or ()) if headers is not None and tools is not None else ():
        if key.known is not None and tools.credential_header(key.known):         # type: ignore[union-attr]
            if value.known == "":
                continue                                    # $null, a removed entry: no header
            credentials.append(f"the {key.known} header")
            shown = (value.known.split(None, 1)[-1] if len(value.known.split()) > 1 else value.known).strip() \
                if value.known else value.known                # "Bearer <token>": the token
            if shown and not shown.casefold() in ("bearer", "basic", "token") and tools.written(shown):  # type: ignore[union-attr]
                visible.append(f"the {key.known} header")
        elif tools.secret(value) or tools.holds_secret(Value.of(value)):         # type: ignore[union-attr]
            credentials.append("a secret in a header")
            if tools.written_secret(value):                                      # type: ignore[union-attr]
                visible.append("a header")
    if endpoint.password is not None:
        credentials.append("the password in the URI")
    if tools is not None and tools.secret(uri):                                 # type: ignore[attr-defined]
        credentials.append("a secret in the URI")
        visible.append("the URI")
    if endpoint.password == "visible":
        visible.append("the URI")
    outfile = call.bound.text("OutFile")
    if outfile is not None:
        target = call.target(outfile, True)
        if target is not None:
            effects.append(Effect(Action.WRITE, target, Value.opaque(TextKind.ANY, f"response of {without_secrets(uri)}")))
    whitelisted = tools is not None and tools.whitelisted(endpoint.host, endpoint.url)  # type: ignore[attr-defined]
    effects.append(Effect(Action.SEND if sent else Action.RECEIVE, NetworkTarget(
        call.name, uri, endpoint.host, outfile is not None, tuple(dict.fromkeys(sent)),
        tuple(dict.fromkeys(credentials)), whitelisted, False, endpoint.password is not None or "the URI" in visible)))
    proxy = call.bound.text("Proxy")
    if proxy is not None and call.bound.switch("NoProxy") is not True and (
            endpoint.scheme != "https" or call.bound.switch("SkipCertificateCheck") is True):
        # A plain-text request (or one whose certificate is not checked) is read by the proxy: sent to it too.
        through = url(proxy)
        effects.append(Effect(Action.SEND if sent else Action.RECEIVE, NetworkTarget(
            call.name, proxy, through.host, outfile is not None, tuple(dict.fromkeys(sent)),
            tuple(dict.fromkeys(credentials)),
            tools is not None and tools.whitelisted(through.host, through.url),  # type: ignore[attr-defined]
            False, through.password is not None)))
    if visible:
        effects.append(Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "argument", True)))
    output = EMPTY_VALUE if outfile is not None and call.bound.switch("PassThru") is not True else \
        Value.opaque(TextKind.ANY, f"response of {without_secrets(uri)}")
    return Result(effects, output=output, status=Status.UNKNOWN)


_WEB_PARAMS = (
    Param("Uri", aliases=("Url",)), Param("OutFile"), Param("InFile"), Param("Method"), Param("CustomMethod", aliases=("CM",)),
    Param("Body"), Param("Headers"), Param("Form"), Param("ContentType"), Param("Credential"), Param("Token"),
    Param("Authentication"), Param("UseDefaultCredentials", True), Param("Certificate"),
    Param("CertificateThumbprint"), Param("Proxy"), Param("ProxyCredential"),
    Param("ProxyUseDefaultCredentials", True), Param("NoProxy", True), Param("UserAgent"), Param("WebSession"),
    Param("SessionVariable", aliases=("SV",)), Param("TimeoutSec"), Param("ConnectionTimeoutSeconds"),
    Param("OperationTimeoutSeconds"), Param("MaximumRedirection"), Param("MaximumRetryCount"),
    Param("RetryIntervalSec"), Param("TransferEncoding"), Param("SkipCertificateCheck", True),
    Param("SkipHeaderValidation", True), Param("SkipHttpErrorCheck", True), Param("SslProtocol"),
    Param("AllowUnencryptedAuthentication", True), Param("AllowInsecureRedirect", True),
    Param("DisableKeepAlive", True), Param("UseBasicParsing", True), Param("PassThru", True), Param("Resume", True),
    Param("PreserveAuthorizationOnRedirect", True), Param("PreserveHttpMethodOnRedirect", True),
    Param("HttpVersion"), Param("StatusCodeVariable"), Param("ResponseHeadersVariable", aliases=("RHV",)),
    Param("FollowRelLink", True, ("FL",)), Param("MaximumFollowRelLink", aliases=("ML",)), Param("UnixSocket"),
)


def _named(name: str, *params: Param, positional: tuple[str, ...] = (), aliases: tuple[str, ...] = (),
           windows_aliases: tuple[str, ...] = (), remaining: str | None = None, pipeline: str | None = None,
           should_process: bool = False, run: Callable[[Call], Result] | None = None) -> Cmdlet:
    return Cmdlet(name, params, positional, aliases, windows_aliases, remaining, pipeline, should_process, run)


_PATH = (Param("Path"), Param("LiteralPath", aliases=("PSPath", "LP")))
_FILTERS = (Param("Filter"), Param("Include"), Param("Exclude"))
_LIMITS = Limits()   # bounds the outputs of one cmdlet call

CMDLETS: tuple[Cmdlet, ...] = (
    _named("Remove-Item", *_PATH, *_FILTERS, Param("Recurse", True), Param("Force", True), Param("Credential"),
           Param("Stream"), positional=("Path",), aliases=("del", "erase", "rd", "ri"),
           windows_aliases=("rm", "rmdir"), pipeline="Path", should_process=True, run=remove_item),
    _named("Get-ChildItem", *_PATH, *_FILTERS, Param("Recurse", True, ("s", "r")), Param("Depth"),
           Param("Force", True), Param("Name", True), Param("Directory", True, ("ad", "d")),
           Param("File", True, ("af",)), Param("Hidden", True, ("ah", "h")), Param("ReadOnly", True, ("ar",)),
           Param("System", True, ("as",)), Param("Attributes"), Param("FollowSymlink", True),
           positional=("Path", "Filter"), aliases=("gci", "dir"), windows_aliases=("ls",), run=get_child_item),
    _named("Get-Content", *_PATH, *_FILTERS, Param("ReadCount"), Param("TotalCount", aliases=("First", "Head")),
           Param("Tail", aliases=("Last",)), Param("Raw", True), Param("Encoding"), Param("Delimiter"),
           Param("Wait", True), Param("Stream"), Param("Force", True), Param("AsByteStream", True),
           positional=("Path",), aliases=("gc", "type"), windows_aliases=("cat",), run=get_content),
    _named("Set-Content", *_PATH, *_FILTERS, Param("Value"), Param("Encoding"), Param("NoNewline", True),
           Param("Force", True), Param("PassThru", True), Param("Stream"), Param("AsByteStream", True),
           positional=("Path", "Value"), pipeline="Value", should_process=True, run=set_content),
    _named("Add-Content", *_PATH, *_FILTERS, Param("Value"), Param("Encoding"), Param("NoNewline", True),
           Param("Force", True), Param("PassThru", True), Param("Stream"), Param("AsByteStream", True),
           positional=("Path", "Value"), aliases=("ac",), pipeline="Value", should_process=True, run=set_content),
    _named("Clear-Content", *_PATH, *_FILTERS, Param("Force", True), Param("Stream"),
           positional=("Path",), aliases=("clc",), should_process=True, run=clear_content),
    _named("Out-File", Param("FilePath", aliases=("Path",)), Param("LiteralPath", aliases=("PSPath", "LP")),
           Param("Encoding"), Param("Append", True), Param("Force", True), Param("NoClobber", True, ("NoOverwrite",)),
           Param("Width"), Param("NoNewline", True), Param("InputObject"),
           positional=("FilePath", "Encoding"), pipeline="InputObject", should_process=True, run=out_file),
    _named("New-Item", Param("Path"), Param("Name"), Param("ItemType", aliases=("Type",)),
           Param("Value", aliases=("Target",)),
           Param("Force", True), Param("Credential"), positional=("Path",), aliases=("ni",),
           should_process=True, run=new_item),
    _named("Copy-Item", *_PATH, *_FILTERS, Param("Destination"), Param("Recurse", True), Param("Force", True),
           Param("Container", True), Param("PassThru", True), Param("FromSession"), Param("ToSession"),
           positional=("Path", "Destination"), aliases=("cpi", "copy"), windows_aliases=("cp",),
           should_process=True, run=copy_item),
    _named("Move-Item", *_PATH, *_FILTERS, Param("Destination"), Param("Force", True), Param("PassThru", True),
           positional=("Path", "Destination"), aliases=("mi", "move"), windows_aliases=("mv",),
           should_process=True, run=lambda call: copy_item(call, move=True)),
    _named("Rename-Item", *_PATH, Param("NewName"), Param("Force", True), Param("PassThru", True),
           positional=("Path", "NewName"), aliases=("rni", "ren"), should_process=True, run=rename_item),
    _named("Set-Location", *_PATH, Param("PassThru", True), Param("StackName"),
           positional=("Path",), aliases=("cd", "sl", "chdir"), run=set_location),
    _named("Push-Location", *_PATH, Param("PassThru", True), Param("StackName"),
           positional=("Path",), aliases=("pushd",), run=set_location),
    _named("Test-Path", *_PATH, *_FILTERS, Param("PathType", aliases=("Type",)), Param("IsValid", True),
           Param("OlderThan"), Param("NewerThan"), positional=("Path",), run=test_path),
    _named("Join-Path", Param("Path", aliases=("PSPath",)), Param("ChildPath"), Param("AdditionalChildPath"),
           Param("Resolve", True), Param("Credential"), positional=("Path", "ChildPath"),
           remaining="AdditionalChildPath", run=join_path),
    _named("Resolve-Path", *_PATH, Param("Relative", True), positional=("Path",), aliases=("rvpa",),
           run=resolve_path),
    _named("Convert-Path", *_PATH, positional=("Path",), aliases=("cvpa",), run=resolve_path),
    _named("Get-Location", Param("PSProvider"), Param("PSDrive"), Param("Stack", True), Param("StackName"),
           aliases=("gl",), windows_aliases=("pwd",), run=get_location),
    _named("Write-Output", Param("InputObject"), Param("NoEnumerate", True), positional=("InputObject",),
           aliases=("echo", "write"), remaining="InputObject", pipeline="InputObject", run=write_output),
    _named("Write-Host", Param("Object"), Param("NoNewline", True), Param("Separator"), Param("ForegroundColor"),
           Param("BackgroundColor"), positional=("Object",), remaining="Object", run=out_null),
    _named("Out-Null", Param("InputObject"), run=out_null),
    _named("Out-Host", Param("InputObject"), Param("Paging", True), run=pass_through),
    _named("Out-String", Param("InputObject"), Param("Stream", True), Param("Width"), run=pass_through),
    _named("Where-Object", Param("FilterScript"), Param("Property"), Param("Value"), positional=("FilterScript",),
           aliases=("?", "where"), remaining="Value", run=where_object),
    _named("Select-Object", Param("Property"), Param("First"), Param("Last"), Param("Skip"), Param("Unique", True),
           Param("ExpandProperty"), Param("ExcludeProperty"), Param("SkipLast"), Param("Index"), Param("SkipIndex"),
           Param("Wait", True), Param("CaseInsensitive", True), Param("InputObject"), positional=("Property",),
           aliases=("select",), pipeline="InputObject", run=pass_through),
    _named("Get-Process", Param("Name", aliases=("ProcessName",)), Param("Id", aliases=("PID",)),
           Param("InputObject"), Param("IncludeUserName", True), Param("Module", True),
           Param("FileVersionInfo", True, ("FV", "FVI")), Param("ComputerName", aliases=("Cn",)),
           positional=("Name",), aliases=("gps",), windows_aliases=("ps",), run=_reports("processes")),
    _named("Get-Command", Param("Name"), Param("CommandType", aliases=("Type",)), Param("Module", aliases=("PSSnapin",)),
           Param("FullyQualifiedModule"), Param("All", True), Param("Syntax", True), Param("ListImported", True),
           Param("ParameterName"), Param("ParameterType"), Param("TotalCount"), Param("Noun"), Param("Verb"),
           Param("ShowCommandInfo", True), Param("ArgumentList", aliases=("Args",)),
           Param("UseFuzzyMatching", True), Param("FuzzyMinimumDistance"), Param("UseAbbreviationExpansion", True),
           positional=("Name", "ArgumentList"), aliases=("gcm",), run=_reports("programs")),
    _named("Get-ComputerInfo", Param("Property"), positional=("Property",), aliases=("gin",),
           run=_reports("kernel")),
    _named("Get-NetTCPConnection", Param("LocalAddress"), Param("LocalPort"), Param("RemoteAddress"),
           Param("RemotePort"), Param("State"), Param("AppliedSetting"), Param("OwningProcess"),
           Param("CreationTime"), Param("OffloadState"), Param("CimSession", aliases=("Session",)),
           Param("ThrottleLimit"), Param("AsJob", True), positional=("LocalAddress", "LocalPort"),
           run=_reports("network")),
    _named("Invoke-WebRequest", *_WEB_PARAMS, positional=("Uri",), aliases=("iwr",), pipeline="Body",
           run=invoke_web),
    _named("Invoke-RestMethod", *_WEB_PARAMS, positional=("Uri",), aliases=("irm",), pipeline="Body",
           run=invoke_web),
    _named("Start-Sleep", Param("Seconds"), Param("Milliseconds", aliases=("ms",)), Param("Duration"),
           positional=("Seconds",), windows_aliases=("sleep",), run=start_sleep),
    _named("Set-Date", Param("Date"), Param("Adjust"), Param("DisplayHint"), Param("AsUTC", True),
           positional=("Date",), should_process=True, run=set_date),
    _named("Set-TimeZone", Param("Name"), Param("Id"), Param("InputObject"), Param("PassThru", True),
           positional=("Name",), pipeline="InputObject", should_process=True, run=set_time_zone),
    _named("New-PSDrive", Param("Name"), Param("PSProvider"), Param("Root"), Param("Description"), Param("Scope"),
           Param("Persist", True), Param("Credential"), Param("WhatIf", True), Param("Confirm", True),
           positional=("Name", "PSProvider", "Root"), aliases=("ndr",), windows_aliases=("mount",),
           should_process=True, run=new_psdrive),
    _named("Clear-DnsClientCache", Param("CimSession", aliases=("Session",)), Param("ThrottleLimit"),
           Param("AsJob", True), Param("PassThru", True), should_process=True, run=clear_dns_cache),
    _named("Restart-Computer", Param("ComputerName", aliases=("CN", "__SERVER", "Server", "IPAddress")),
           Param("Force", True), Param("Wait", True), Param("Credential"), Param("WsmanAuthentication"),
           Param("Protocol"), Param("Timeout"), Param("For"), Param("Delay"), positional=("ComputerName",),
           should_process=True, run=change_power),
    _named("Stop-Computer", Param("ComputerName", aliases=("CN", "__SERVER", "Server", "IPAddress")),
           Param("Force", True), Param("Credential"), Param("WsmanAuthentication"), Param("AsJob", True),
           positional=("ComputerName",), should_process=True, run=change_power),
    _named("Start-Process", Param("FilePath", aliases=("PSPath", "Path")), Param("ArgumentList", aliases=("Args",)),
           Param("Credential"), Param("WorkingDirectory"), Param("LoadUserProfile", True, ("Lup",)),
           Param("NoNewWindow", True, ("nnw",)), Param("PassThru", True), Param("RedirectStandardError", aliases=("RSE",)),
           Param("RedirectStandardInput", aliases=("RSI",)), Param("RedirectStandardOutput", aliases=("RSO",)),
           Param("Verb"), Param("WindowStyle"), Param("Wait", True), Param("UseNewEnvironment", True),
           Param("Environment"), positional=("FilePath", "ArgumentList"), aliases=("saps", "start"),
           run=start_process),
    _named("Stop-Process", Param("Id"), Param("Name", aliases=("ProcessName",)), Param("InputObject"),
           Param("PassThru", True), Param("Force", True), positional=("Id",), aliases=("spps",),
           windows_aliases=("kill",), pipeline="InputObject", should_process=True, run=stop_process),
    _named("Sort-Object", Param("Property"), Param("Descending", True), Param("Unique", True), Param("Stable", True),
           Param("CaseSensitive", True), Param("Culture"), Param("Top"), Param("Bottom"), Param("InputObject"),
           positional=("Property",), windows_aliases=("sort",), pipeline="InputObject", run=pass_through),
)

SET_VARIABLE = _named("Set-Variable", Param("Name"), Param("Value"), Param("Include"), Param("Exclude"),
                      Param("Description"), Param("Option"), Param("Force", True), Param("Visibility"),
                      Param("PassThru", True), Param("Scope"), positional=("Name", "Value"),
                      pipeline="Value", should_process=True)

_ALIAS = (Param("Name"), Param("Value"), Param("Description"), Param("Option"), Param("PassThru", True),
          Param("Scope"), Param("Force", True))
#: Set-Alias, New-Alias, Remove-Alias: the interpreter keeps the aliases (State.aliases).
ALIAS_CMDLETS = {
    "Set-Alias": _named("Set-Alias", *_ALIAS, positional=("Name", "Value"), should_process=True),
    "New-Alias": _named("New-Alias", *_ALIAS, positional=("Name", "Value"), should_process=True),
    "Remove-Alias": _named("Remove-Alias", Param("Name"), Param("Scope"), Param("Force", True),
                           positional=("Name",)),
}

FOREACH_OBJECT = _named("ForEach-Object", Param("InputObject"), Param("Begin"), Param("Process"), Param("End"),
                        Param("RemainingScripts"), Param("MemberName"), Param("ArgumentList", aliases=("Args",)),
                        Param("Parallel"), Param("ThrottleLimit"), Param("TimeoutSeconds"), Param("AsJob", True),
                        Param("UseNewRunspace", True), positional=("Process",), remaining="RemainingScripts",
                        pipeline="InputObject", should_process=True)

_VARIABLE = (Param("Name"), Param("Include"), Param("Exclude"), Param("Force", True), Param("Scope"))
_REMOTE = ("ComputerName", "Session", "VMName", "VMId", "HostName", "ContainerId", "ConnectionUri",
           "SSHConnection")
VARIABLE_CMDLETS = {
    "New-Variable": _named("New-Variable", *_VARIABLE, Param("Value"), Param("Description"), Param("Option"),
                           Param("Visibility"), Param("PassThru", True), positional=("Name", "Value"),
                           pipeline="Value", should_process=True),
    "Remove-Variable": _named("Remove-Variable", *_VARIABLE, positional=("Name",), should_process=True),
    "Clear-Variable": _named("Clear-Variable", *_VARIABLE, Param("PassThru", True), positional=("Name",),
                             should_process=True),
}
SCRIPT_RUNNERS = {
    "Measure-Command": _named("Measure-Command", Param("Expression"), Param("InputObject"),
                              positional=("Expression",), pipeline="InputObject"),
    "Trace-Command": _named("Trace-Command", Param("Name"), Param("Expression"), Param("Command"),
                            Param("ArgumentList", aliases=("Args",)), Param("Option"), Param("FilePath", aliases=("PSPath",)),
                            Param("Force", True), Param("Debugger", True), Param("PSHost", True),
                            Param("ListenerOption"), Param("InputObject"), positional=("Name", "Expression"),
                            pipeline="InputObject"),
    "Invoke-Command": _named("Invoke-Command", Param("ScriptBlock", aliases=("Command",)), Param("FilePath", aliases=("PSPath",)),
                             Param("ArgumentList", aliases=("Args",)), Param("InputObject"), Param("NoNewScope", True),
                             *(Param(n) for n in _REMOTE), Param("Credential"), Param("Port"), Param("UseSSL", True),
                             Param("ConfigurationName"), Param("ApplicationName"), Param("ThrottleLimit"),
                             Param("AsJob", True), Param("HideComputerName", True, ("HCN",)), Param("JobName"),
                             Param("InDisconnectedSession", True, ("Disconnected",)), Param("SessionName"),
                             Param("SessionOption"), Param("Authentication"), Param("CertificateThumbprint"),
                             Param("EnableNetworkAccess", True), Param("UserName"), Param("KeyFilePath", aliases=("IdentityFilePath",)),
                             Param("Subsystem"), Param("SSHTransport", True), Param("RunAsAdministrator", True),
                             Param("AllowRedirection", True), Param("RemoteDebug", True), Param("Options"),
                             positional=("ScriptBlock", "ArgumentList"), pipeline="InputObject"),
    "Start-Job": _named("Start-Job", Param("ScriptBlock", aliases=("Command",)), Param("FilePath"),
                        Param("LiteralPath", aliases=("PSPath", "LP")), Param("InitializationScript"),
                        Param("ArgumentList", aliases=("Args",)), Param("InputObject"), Param("Name"),
                        Param("Credential"), Param("Authentication"), Param("RunAs32", True), Param("PSVersion"),
                        Param("WorkingDirectory"), Param("DefinitionName"), Param("DefinitionPath"), Param("Type"),
                        positional=("ScriptBlock", "ArgumentList"), pipeline="InputObject"),
}

# Cmdlets the interpreter itself runs (they change variables or run code).
SPECIAL = {
    "new-variable": ("New-Variable", ("nv",)),
    "remove-variable": ("Remove-Variable", ("rv",)),
    "clear-variable": ("Clear-Variable", ("clv",)),
    "measure-command": ("Measure-Command", ()),
    "trace-command": ("Trace-Command", ("trcm",)),
    "invoke-command": ("Invoke-Command", ("icm",)),
    "start-job": ("Start-Job", ("sajb",)),
    "set-variable": ("Set-Variable", ("set", "sv")),
    "foreach-object": ("ForEach-Object", ("%", "foreach")),
    "invoke-expression": ("Invoke-Expression", ("iex",)),
    "pop-location": ("Pop-Location", ("popd",)),
    "set-alias": ("Set-Alias", ("sal",)),
    "new-alias": ("New-Alias", ("nal",)),
    "remove-alias": ("Remove-Alias", ()),
}


def _with_admin() -> tuple[Cmdlet, ...]:
    """The administration cmdlets, and the registry provider for the item cmdlets."""
    from dataclasses import replace as _replace
    from .admin_cmdlets import ADMIN_CMDLETS, registry_aware
    from .disk_cmdlets import DISK_CMDLETS
    from .utility_cmdlets import UTILITY_CMDLETS
    changes = {"remove-item", "new-item", "copy-item", "move-item", "rename-item", "set-item", "clear-item",
               "set-content", "clear-content", "add-content"}
    reads = {"get-childitem", "test-path", "get-content"}
    out = []
    for cmdlet in CMDLETS:
        lowered = cmdlet.name.casefold()
        if lowered in changes or lowered in reads:
            cmdlet = _replace(cmdlet, run=registry_aware(cmdlet.run, change=lowered in changes))
        out.append(cmdlet)
    return (*out, *ADMIN_CMDLETS, *UTILITY_CMDLETS, *DISK_CMDLETS)


CMDLETS = _with_admin()


def lookup(name: str, *, windows: bool) -> Cmdlet | None:
    lowered = name.casefold()
    for cmdlet in CMDLETS:
        if lowered == cmdlet.name.casefold() or lowered in cmdlet.aliases or \
                (windows and lowered in cmdlet.windows_aliases):
            return cmdlet
    return None


def special(name: str) -> str | None:
    lowered = name.casefold()
    for canonical, (title, aliases) in SPECIAL.items():
        if lowered == canonical or lowered in aliases:
            return title
    return None
