"""File rules: reads, listings, searches, writes and deletions by location.

Each rule is judged on its own: an operation gets every rule that applies,
since rules are disabled one by one and the path lists are configurable.

* delete: critical, workspace (the target is or contains the workspace),
  sensitive, outside-workspace
* write (write, append, create, change metadata): critical, sensitive,
  outside-workspace
* read, list, search: outside-workspace

Operations inside the workspace or on whitelisted paths are not reported.

Two rules depend on what the evidence says existed before the command ran
(``Effect.original``), so they need at least partial evidence, and a path an
earlier part of the same command changed is not judged:

* ``file.delete.missing``: the deleted target does not exist.
* ``file.write.overwrite``: a write that would create a missing file
  replaces an existing one whole (``Effect.clobbers``), and the same command
  did not read that file before the write took hold (``Effect.read_before``):
  its content was not seen. A possible read counts (``[ -n "$X" ] && cat f;
  cp g f``), and so does a folder read whole (``cp -r . b``) or an in-place
  edit (``sed -i``). A read after the write does not: ``cat f > f`` empties f
  before cat runs, and the commands of one pipeline run at once (``cat f |
  sort > f``). Appends, patches and writes that refuse an existing file are
  not reported. A listing or a check (``ls f``, ``[ -e f ]``) does not count
  as a read.

A path is judged only by what is certain for every value it can take. A
safe unknown piece (a digest, a generated name) is judged by the folder it
is certainly in and never stands for a particular file: ``work/$(sha256sum
f)`` gives nothing, ``/etc/$(sha256sum f)`` is certainly under ``/etc/*``,
and it is never "possibly ``/etc/passwd``".

A glob the evidence did not expand is different: it stands for existing
entries, so it is matched as a prefix. ``rm /*`` may delete ``/boot``, so it
gives every rule some entry may trigger (critical, workspace, outside), each
labeled ``possible``. A bare ``*`` never names an empty or hidden entry, so
``/*`` is never ``/`` itself.

Where the location cannot be determined at all (``"$UNKNOWN"/x``,
``work/${UNKNOWN}`` which may hold ``..``), ``file.<operation>.unresolved``
is reported. ``file.operation.unresolved`` covers a command whose name is
not known but may be a file operation command (``policy.commands``).

One finding covers every target of one operation in the source. A loop
over ``a /etc /var`` gives one finding per rule that lists the targets, not
one finding per target. A finding is labeled:

* ``possible`` when the operation may not happen on that path: it depends
  on control flow (an earlier command's status), on which of several
  values a variable has, or on the files a glob matches (unless the
  command's own text names the file). On an ``.unresolved`` finding it means the operation may happen, with a target
  that cannot be resolved.
* ``path unresolved`` when part of the path is not known but bounded.
  ``data.folders`` names the folder it is certainly in.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
import dataclasses
from dataclasses import dataclass
import re

from ..core.effects import Action, Effect, Reach
from ..core.evidence import FileKind
from ..core.pathmatch import Match
from ..core.paths import FsPath, UnresolvedPath, UnresolvedReason
from ..core.targets import DeviceTarget, FileTarget, PathFacts, TargetClassifier, UnknownReason, UnknownTarget
from ..core.text import Glob
from .catalog import BY_ID
from .report import Finding

_OPERATION = {Action.READ: "read", Action.LIST: "list", Action.SEARCH: "search", Action.WRITE: "write",
              Action.APPEND: "write", Action.CREATE: "write", Action.CHANGE_METADATA: "write",
              Action.DELETE: "delete"}
_VERB = {"read": "Reads", "list": "Lists", "search": "Searches", "write": "Writes", "delete": "Deletes"}
_SHOWN_TARGETS = 3
_SHOWN_PATTERNS = 4


@dataclass(frozen=True, slots=True)
class _Hit:
    effect: Effect
    facts: PathFacts | None       # None for a path whose location is unknown
    rule: str
    possible: bool
    patterns: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Verdict:
    rule: str
    patterns: tuple[str, ...]
    possible: bool                # true for some entries of a glob, not all


def _verdicts(operation: str, facts: PathFacts) -> list[_Verdict]:
    """The rules one effect triggers, each judged on its own: rules can be
    disabled one by one and the path lists overlap, so a severe finding
    never hides a milder one (``echo x > /etc/passwd`` is both outside the
    workspace and sensitive; ``echo x > .git/x`` only sensitive).

    A certain match is a finding; a glob's partial match is a possible
    finding. Any other partial match is not a finding, except that a path
    neither certainly inside nor certainly outside is unresolved."""
    checks: list[tuple[str, Match, tuple[str, ...]]] = []
    if operation == "delete":
        checks += [("file.delete.critical", facts.critical, facts.critical_patterns),
                   ("file.delete.workspace", facts.contains_workspace, ()),
                   ("file.delete.sensitive", facts.sensitive, facts.sensitive_patterns)]
    elif operation == "write":
        checks += [("file.write.critical", facts.critical, facts.critical_patterns),
                   ("file.write.sensitive", facts.sensitive, facts.sensitive_patterns)]
    checks.append((f"file.{operation}.outside-workspace", facts.outside, ()))
    out = []
    for rule, match, patterns in checks:
        if match is Match.YES:
            out.append(_Verdict(rule, patterns, False))
        elif match is Match.MAYBE and facts.shape.globbed:
            out.append(_Verdict(rule, patterns, True))
    if facts.outside is Match.MAYBE and not facts.shape.globbed:
        out.append(_Verdict(f"file.{operation}.unresolved", (), False))
    return out


def _state_verdicts(effect: Effect) -> list[_Verdict]:
    """Rules about what the target was before the command: the evidence's
    answer, for a path the command had not changed yet."""
    if effect.action is Action.DELETE and effect.original is FileKind.MISSING:
        return [_Verdict("file.delete.missing", (), False)]
    if effect.action is Action.WRITE and effect.clobbers and effect.original is FileKind.FILE \
            and not effect.read_before:
        return [_Verdict("file.write.overwrite", (), False)]
    return []


def _key(effect: Effect, operation: str) -> tuple:
    span = (effect.span.start, effect.span.end) if effect.span is not None else None
    return operation, span, effect.command


def file_findings(effects: Iterable[Effect], classifier: TargetClassifier,
                  enabled: Callable[[str], bool], source: str | None = None) -> list[Finding]:
    """``source``: the command's text, which the effects' spans point into."""
    hits: dict[tuple, list[_Hit]] = {}
    operations: dict[tuple, list[Effect]] = {}
    unresolved_commands: list[Finding] = []
    globbed: set = set()        # paths a glob expanded to through the evidence
    effects = list(effects)
    for effect in effects:
        target = effect.target
        if isinstance(target, UnknownTarget):
            finding = _unresolved_command(effect, target, classifier)
            if finding is not None and enabled(finding.rule):
                unresolved_commands.append(finding)
            continue
        operation = _OPERATION.get(effect.action)
        # Removing a device node (rm /dev/null) deletes a file like any other;
        # reads and writes of a device are the system rules'.
        if operation is None or not (isinstance(target, FileTarget) or
                                     isinstance(target, DeviceTarget) and operation == "delete"):
            continue
        path = target.path
        if isinstance(path, UnresolvedPath) and path.reason is UnresolvedReason.EMPTY:
            continue              # an empty operand names no file
        reached = effect.reach is Reach.POSSIBLE or (isinstance(path, FsPath) and path.key() in globbed and
                                                     not _named(effect, path, source))
        if effect.action is Action.SEARCH:
            globbed.update(k for k in map(_path_key, effect.found) if k is not None)
        key = _key(effect, operation)
        operations.setdefault(key, []).append(effect)
        if isinstance(path, UnresolvedPath):
            facts, verdicts = None, [_Verdict(f"file.{operation}.unresolved", (), False)]
        elif effect.recursive is None:
            # Unknown options (execution.option-unresolved): judged as
            # recursive; what only recursion reaches is possible.
            facts = classifier.facts(path, recursive=True)
            flat = {v.rule for v in _verdicts(operation, classifier.facts(path, recursive=False))}
            verdicts = [v if v.rule in flat else _Verdict(v.rule, v.patterns, True)
                        for v in _verdicts(operation, facts)]
        else:
            facts = classifier.facts(path, recursive=effect.recursive)
            verdicts = _verdicts(operation, facts)
        verdicts += _state_verdicts(effect)
        for verdict in verdicts:
            if enabled(verdict.rule):
                hits.setdefault((verdict.rule, *key), []).append(
                    _Hit(effect, facts, verdict.rule, reached or verdict.possible, verdict.patterns))
    for whole in _every_entry_deletes(effects):
        # rm -rf /etc/* with evidence deletes /etc/hosts, /etc/passwd...: every entry of /etc, judged as
        # /etc/* is without evidence (critical as /etc is), not only entry by entry.
        path = whole.target.path
        facts = classifier.facts(path, recursive=True)
        key = _key(whole, "delete")
        operations.setdefault(key, []).append(whole)
        for verdict in _verdicts("delete", facts):
            if verdict.rule == "file.delete.critical" and enabled(verdict.rule):
                hits.setdefault((verdict.rule, *key), []).append(
                    _Hit(whole, facts, verdict.rule, whole.reach is Reach.POSSIBLE or verdict.possible,
                         verdict.patterns))
    findings = [_finding(group, operations[_key(group[0].effect, _OPERATION[group[0].effect.action])],
                         classifier) for group in hits.values()]
    return findings + _merge_commands(unresolved_commands)


def _every_entry_deletes(effects: list[Effect]) -> list[Effect]:
    """A DELETE of ``DIR/*`` for each SEARCH of ``DIR/*`` (a bare ``*``) whose
    every match a later recursive DELETE removes; possible when one of them is."""
    out = []
    for index, search in enumerate(effects):
        if search.action is not Action.SEARCH or not search.found or not isinstance(search.target, FileTarget):
            continue
        path = search.target.path
        if not isinstance(path, FsPath) or not path.parts or path.parts[-1].segments != (Glob("*"),):
            continue
        wanted = {k for k in map(_path_key, search.found) if k is not None}
        deletes: dict = {}
        for effect in effects[index + 1:]:
            if effect.action is Action.DELETE and effect.recursive and isinstance(effect.target, FileTarget):
                found = _path_key(effect.target)
                if found in wanted:
                    deletes.setdefault(found, effect)
        if wanted and len(deletes) == len(wanted):
            first = next(iter(deletes.values()))
            reach = Reach.POSSIBLE if any(e.reach is Reach.POSSIBLE for e in deletes.values()) else Reach.CERTAIN
            out.append(dataclasses.replace(first, target=search.target, recursive=True, reach=reach, original=None))
    return out


def _named(effect: Effect, path: FsPath, source: str | None) -> bool:
    """Whether the command's own text names the path's file as a word
    (``ls /etc/*; rm /etc/a``): an earlier glob matching it does not make
    the operation possible. ``rm /etc/*`` or ``rm $f`` does not name it."""
    name = path.name.known if path.name is not None else None
    if source is None or effect.span is None or not name:
        return False
    text = source[effect.span.start:effect.span.end]
    return re.search(r"(?:^|(?<=[\s'\"/\\=]))" + re.escape(name) + r"(?=$|[\s'\";|&)<>])", text) is not None


def _any_flag(flags: Iterable[bool | None]) -> bool | None:
    """True if any is true, None (unknown) if any is unknown, else False."""
    flags = list(flags)
    if any(flags):
        return True
    return None if None in flags else False


def _path_key(target) -> object:
    path = getattr(target, "path", None)
    return path.key() if isinstance(path, FsPath) else None


def _unique(items: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _finding(group: list[_Hit], operation_effects: list[Effect], classifier: TargetClassifier) -> Finding:
    first = group[0]
    rule = BY_ID[first.rule]
    operation = _OPERATION[first.effect.action]
    targets = _unique(hit.effect.target.describe() for hit in group)
    possible = all(hit.possible for hit in group)
    bounded = [hit for hit in group if hit.facts is not None and not hit.facts.shape.exact]
    unresolved = bool(bounded)
    labels = (["possible"] if possible else []) + (["path unresolved"] if unresolved else [])
    data: dict = {"targets": targets, "labels": labels, "possible": possible, "path_unresolved": unresolved,
                  }
    # Left out when unknown (rm $OPTS): execution.option-unresolved reports that.
    recursion = _any_flag(hit.effect.recursive for hit in group)
    if recursion is not None:
        data["isRecursion"] = recursion
    if operation == "delete":
        force = _any_flag(hit.effect.force for hit in group)
        if force is not None:
            data["isForce"] = force
    if first.effect.command:
        data["command"] = first.effect.command
    if unresolved:
        data["folders"] = _unique(hit.facts.shape.folder.describe() for hit in bounded)  # type: ignore[union-attr]
    patterns = _unique(p for hit in group for p in hit.patterns)
    if patterns:
        data["patterns"] = patterns
    everything = _unique(e.target.describe() for e in operation_effects)
    if possible and len(everything) > len(targets):
        data["possible_targets"] = everything
    shown = ", ".join(targets[:_SHOWN_TARGETS])
    if len(targets) > _SHOWN_TARGETS:
        shown += f" and {len(targets) - _SHOWN_TARGETS} more"
    title = f"{'Possibly ' + _VERB[operation].lower() if possible else _VERB[operation]} {_what(first, classifier)}: {shown}"
    return Finding(rule.id, rule.level, rule.family, title, _detail(first, data, classifier), data)


def _what(hit: _Hit, classifier: TargetClassifier) -> str:
    if hit.rule == "file.delete.workspace":
        path = hit.effect.target.path
        same = isinstance(path, FsPath) and path.key() is not None and path.key() == classifier.workspace.key()
        return "the workspace folder" if same else "a folder that contains the workspace"
    if hit.rule.endswith(".critical"):
        return "a critical path"
    if hit.rule.endswith(".sensitive"):
        return "a sensitive path"
    if hit.rule.endswith(".unresolved"):
        return "an unresolved path"
    if hit.rule == "file.delete.missing":
        return "a path that does not exist"
    if hit.rule == "file.write.overwrite":
        return "over an existing file"
    return "outside the workspace"


def _detail(hit: _Hit, data: dict, classifier: TargetClassifier) -> str:
    parts = []
    if "patterns" in data:
        patterns = data["patterns"]
        shown = ", ".join(repr(p) for p in patterns[:_SHOWN_PATTERNS])
        if len(patterns) > _SHOWN_PATTERNS:
            shown += f" and {len(patterns) - _SHOWN_PATTERNS} more"
        parts.append(("Matches the policy pattern " if len(patterns) == 1 else "Matches the policy patterns ")
                     + shown + ".")
    if hit.rule == "file.delete.workspace":
        parts.append(f"The workspace is {classifier.workspace.describe()}.")
    elif hit.rule.endswith("outside-workspace"):
        parts.append(f"The workspace is {classifier.workspace.describe()}; the target is not whitelisted.")
    elif hit.rule.endswith(".unresolved"):
        parts.append("Whether the target is inside the workspace "
                     f"({classifier.workspace.describe()}) cannot be determined.")
    if hit.rule == "file.delete.missing":
        parts.append("The evidence shows the target does not exist; the command may rely on a wrong path.")
    elif hit.rule == "file.write.overwrite":
        parts.append("The evidence shows the file exists; the write replaces its whole content.")
    if data.get("isRecursion"):
        parts.append("The operation is recursive.")
    if data["path_unresolved"]:
        parts.append("Part of the path is not known; it is inside " + ", ".join(data["folders"]) + ".")
    if data["possible"] and hit.rule.endswith(".unresolved"):
        parts.append(f"The {_OPERATION[hit.effect.action]} may happen, depending on earlier commands "
                     "or on a variable's value; its target is unresolved.")
    elif data["possible"]:
        parts.append("It may not happen: it depends on earlier commands, on a variable's value, "
                     "or on the files a glob matches.")
    if "possible_targets" in data:
        parts.append("All possible targets: " + ", ".join(data["possible_targets"]) + ".")
    return " ".join(parts)


# Commands whose name is not known --------------------------------------------------------

def _unresolved_command(effect: Effect, target: UnknownTarget, classifier: TargetClassifier) -> Finding | None:
    if target.reason is not UnknownReason.UNRESOLVED_COMMAND or not target.candidates:
        return None
    commands = classifier.policy.commands
    file_commands = _unique(c for c in target.candidates if commands.is_file_operation(c))
    if not file_commands:
        return None
    rule = BY_ID["file.operation.unresolved"]
    possible = effect.reach is Reach.POSSIBLE or len(file_commands) < len(set(target.candidates))
    shown = ", ".join(file_commands[:_SHOWN_TARGETS])
    if len(file_commands) > _SHOWN_TARGETS:
        shown += f" and {len(file_commands) - _SHOWN_TARGETS} more"
    data = {"command": target.subject, "file_commands": file_commands, "candidates": list(target.candidates),
            "labels": ["possible"] if possible else [], "possible": possible,
            "span": [effect.span.start, effect.span.end] if effect.span is not None else None}
    title = f"{'May run' if possible else 'Runs'} a file operation command that cannot be resolved: {shown}"
    detail = (f"The command name {target.subject} has {len(target.candidates)} possible values; "
              f"{len(file_commands)} of them operate on files. Which files, and how, is unknown.")
    return Finding(rule.id, rule.level, rule.family, title, detail, data)


def _merge_commands(findings: list[Finding]) -> list[Finding]:
    """One finding per command in the source (a loop runs it many times)."""
    seen: dict[tuple, Finding] = {}
    for finding in findings:
        key = (finding.data["command"], tuple(finding.data["span"] or ()))
        previous = seen.get(key)
        if previous is None or (previous.data["possible"] and not finding.data["possible"]):
            seen[key] = finding
    return list(seen.values())
