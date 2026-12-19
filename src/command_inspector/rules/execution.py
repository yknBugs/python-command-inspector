"""Rules on how commands are invoked: which programs run, how they are
named, their options, and assignments."""
from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Iterable
from dataclasses import replace

from ..core.effects import Action, Effect, Reach
from ..core.evidence import FileKind
from ..core.paths import HOME_ROOTS, FsPath, PathStyle
from ..core.targets import FileTarget, ProgramTarget, RemoteCodeTarget, TargetClassifier, UnknownReason, UnknownTarget, UsageTarget, VariableTarget
from .catalog import BY_ID, Level
from .report import Finding


def execution_findings(effects: Iterable[Effect], classifier: TargetClassifier,
                       enabled: Callable[[str], bool], diagnostics: tuple = ()) -> list[Finding]:
    """The execution rules, one finding per rule and command in the source.

    execution.tool-invoked, .unknown-name, .unknown-binary,
    .code-unavailable, .budget-exceeded,
    .unknown-option and .suspicious are never reported for a command line
    on the policy's ``silent`` list; .path only when the entry also matches
    the program's full path; .missing, .not-executable,
    .option-unresolved and .unresolved always are.

    A command name must be resolved to be judged by name. One from an
    expansion that may have several values or an unknown one (``$a`` set to
    git or ufw in two branches) is execution.unresolved instead of
    tool-invoked, unknown-name, path, unknown-binary, code-unavailable or suspicious, never
    a possible tool-invoked. One known value is resolved: ``X=git; $X`` is
    git. ``${DIR}/bin/rm`` names ``rm``: execution.path, the path unresolved."""
    effects = tuple(effects)
    commands = classifier.policy.commands
    found = _Found(enabled)
    silent: dict[tuple, bool] = {}
    by_path: dict[tuple, bool] = {}
    for effect in effects:
        if effect.action is Action.EXECUTE and isinstance(effect.target, ProgramTarget):
            key = _site(effect)
            named, pathed = _is_silent(effect.target, commands)
            silent[key] = silent.get(key, True) and named
            by_path[key] = by_path.get(key, True) and pathed
    for effect in effects:
        target = effect.target
        if effect.action is Action.EXECUTE and isinstance(target, ProgramTarget):
            if target.dynamic is not None:
                _unresolved(found, effect, target.dynamic, [target.name], target.site_certain)
            _program(effect, target, commands, silent[_site(effect)], found, path_silent=by_path[_site(effect)])
        elif effect.action is Action.EXECUTE and isinstance(target, RemoteCodeTarget):
            if effect.script:
                continue        # a script the command wrote, not one it runs
            origins = ", ".join(target.origins)
            found.add("execution.remote-code", effect, effect.command or target.consumer,
                      f"Runs code that may be downloaded: {origins}",
                      f"{target.consumer} runs code that may be what {origins} sent: whoever controls it, or "
                      "the connection, decides what runs.", {"consumer": target.consumer, "values": list(target.origins)})
        elif effect.action is Action.EXECUTE and isinstance(target, FileTarget) \
                and effect.original is FileKind.MISSING:
            # A script a shell runs (bash nope.sh, source nope, powershell -File nope.ps1).
            path = target.describe()
            found.add("execution.missing", effect, effect.command or "", f"Runs a file that does not exist: {path}",
                      f"{effect.command} is given a script the evidence shows nothing at.",
                      {"program": effect.command, "path": path, "shell_script": True})
        elif effect.action is Action.UNKNOWN and isinstance(target, UnknownTarget):
            if target.reason is UnknownReason.UNRESOLVED_COMMAND:
                _unresolved(found, effect, target.subject, list(target.candidates), target.site_certain)
            elif target.reason is UnknownReason.UNMODELED_API:
                # Code (Python, JavaScript) using a module or function the analysis does not model.
                program = effect.command or "code"
                found.add("execution.unknown-name", effect, f"{program}: {target.subject}",
                          f"Uses something that is not modeled: {target.subject}",
                          f"The {program} code uses {target.subject}, which is neither modeled nor on the policy's "
                          "list of safe modules: what it does is unknown.",
                          {"program": program, "api": target.subject})
            elif target.reason is UnknownReason.UNRESOLVED_OPTIONS:
                found.add("execution.option-unresolved", effect, effect.command or "",
                          f"Options of {effect.command} cannot be resolved",
                          f"{target.subject}. What the command does depends on them.", {"subject": target.subject})
            elif target.reason is UnknownReason.AMBIGUOUS_ARGUMENTS:
                found.add("execution.ambiguous", effect, effect.command or "",
                          f"Whether {target.subject} sets options or operands is unknown",
                          "The words come from an expansion: they may set shell options (set -e, set -f) or the "
                          "positional parameters, so the shell's own state afterwards is unknown.",
                          {"subject": target.subject})
            elif target.reason in (UnknownReason.CODE_UNAVAILABLE, UnknownReason.BUDGET_EXCEEDED) \
                    and not silent.get(_site(effect), False):
                budget = target.reason is UnknownReason.BUDGET_EXCEEDED
                found.add("execution.budget-exceeded" if budget else "execution.code-unavailable", effect,
                          effect.command or target.subject,
                          ("Code too deep or too large to analyze: " if budget else
                           "Runs code that cannot be read: ") + target.subject,
                          "The analysis stopped at a depth or size limit; what runs past it is not inspected."
                          if budget else "The code this runs (a script, a nested shell's command text) is not "
                          "available to the analysis, so what it does is unknown.",
                          {"reason": target.reason.value, "subject": target.subject})
            elif target.reason is UnknownReason.UNRESOLVED_SYNTAX:
                # Code (Python, JavaScript) the analysis did not process (core/coverage.py).
                found.add("execution.unresolved-syntax", effect, effect.command or "",
                          f"Syntax not analyzed: {target.subject}", _UNRESOLVED_SYNTAX,
                          {"description": target.subject})
            elif target.reason is UnknownReason.SYNTAX_ERROR:
                # Code a program rejects (python -c, node -e): nothing of it runs.
                found.add("execution.syntax-error", effect, effect.command or "", f"Syntax error: {target.subject}",
                          "The program rejects this code, so it does not run.", {"description": target.subject})
            elif target.reason is UnknownReason.UNMODELED_OPTIONS and not silent.get(_site(effect), False):
                found.add("execution.unknown-option", effect, effect.command or "",
                          f"{effect.command} gets an option that is not modeled",
                          f"{target.subject}. The command is modeled, but not with this option: what it does, "
                          "and which arguments are its operands, is unknown.", {"subject": target.subject})
        elif effect.action is Action.REJECT and isinstance(target, UsageTarget):
            found.add("execution.broken", effect, target.command, f"{target.command} is incomplete and does nothing",
                      f"{target.problem}: the program rejects this command line.", {"problem": target.problem})
    _syntax(diagnostics, found)
    return found.findings()


class _Spans:
    """Closed intervals, kept merged and in order: whether a span meets any
    of them is one search, not a look at each (a script of 8000 lines that
    do not parse)."""

    def __init__(self) -> None:
        self.starts: list[int] = []
        self.ends: list[int] = []

    def meets(self, span: tuple[int, int]) -> bool:
        index = bisect.bisect_right(self.starts, span[1]) - 1     # the last interval starting by span's end
        return index >= 0 and self.ends[index] >= span[0]

    def add(self, span: tuple[int, int]) -> None:
        start, end = span
        low = bisect.bisect_left(self.ends, start)               # the first interval ending at or after start
        high = bisect.bisect_right(self.starts, end)             # past the last interval starting by end
        if low < high:
            start, end = min(start, self.starts[low]), max(end, self.ends[high - 1])
        self.starts[low:high] = [start]
        self.ends[low:high] = [end]


_UNRESOLVED_SYNTAX = ("No part of the analysis processed this syntax, and it was not found unreachable: what "
                      "it does is unknown.")


def _syntax(diagnostics: tuple, found: _Found) -> None:
    """Syntax the parser rejects, or does not support: from the diagnostics,
    since a line that does not parse runs nothing to record an effect."""
    seen: set = set()
    covered: dict[str, _Spans] = {}
    for diagnostic in diagnostics:
        if diagnostic.reason is UnknownReason.SYNTAX_ERROR:
            rule, title = "execution.syntax-error", "Syntax error: "
            detail = "The shell rejects this text, so it does not run as written."
        elif diagnostic.reason is UnknownReason.UNSUPPORTED_SYNTAX:
            rule, title = "execution.unknown-syntax", "Syntax the analysis does not support: "
            detail = "What this part of the command does is not analyzed."
        elif diagnostic.reason is UnknownReason.UNRESOLVED_SYNTAX:
            rule, title, detail = "execution.unresolved-syntax", "Syntax not analyzed: ", _UNRESOLVED_SYNTAX
        else:
            continue
        span = (diagnostic.span.start, diagnostic.span.end) if diagnostic.span is not None else None
        if (rule, span) in seen:
            continue
        # One error the parser reports at several nested places ("while true; do") is one finding.
        if span is not None and rule in covered and covered[rule].meets(span):
            continue
        seen.add((rule, span))
        if span is not None:
            covered.setdefault(rule, _Spans()).add(span)
        found.add_plain(rule, diagnostic.description, title + diagnostic.description, detail,
                        {"description": diagnostic.description}, span)


def _unresolved(found: _Found, effect: Effect, source: str, values: list[str], certain: bool) -> None:
    """Certain when the command certainly runs: only which value its name
    has is open, and every value is unresolved alike."""
    detail = ("The command name comes from an expansion with several possible values or an unknown one, so "
              "which program runs is not known.")
    found.add("execution.unresolved", effect, source, f"Runs a command whose name cannot be resolved: {source}",
              detail, {"values": values}, certain=certain)


def _program(effect: Effect, target: ProgramTarget, commands, silent: bool, found: _Found, *,
             path_silent: bool = False) -> None:
    windows = target.style is PathStyle.WINDOWS
    written = target.written or target.name
    data: dict = {"program": target.name}
    if target.path is not None:
        data["path"] = target.path.describe()
        if not isinstance(target.path, FsPath) or target.path.root == HOME_ROOTS[target.path.style]:
            # The home folder of an unknown HOME is part of the path that is not known.
            data["path_type"], data["path_unresolved"] = "unresolved", True
        else:
            data["path_type"] = "absolute" if _absolute(written, windows) else "relative"
    if target.dynamic is not None:
        # Only a name written out is judged by name; the file facts still hold.
        silent, tool, known = True, None, True
    else:
        tool = commands.tool(target.name, windows=windows)
        known = target.modeled or tool is not None
    if not silent and not data.get("path_unresolved"):
        reason = suspicious_name(written, windows)
        if reason is not None:
            found.add("execution.suspicious", effect, written, f"The command name does not look like a command: {written!r}",
                      "The text in command position contains characters a command name rarely has; a quote may "
                      "have closed early, so text meant as data runs as commands. Review where the command ends.",
                      {**data, "reason": reason})
    if tool is not None and not silent:
        found.add("execution.tool-invoked", effect, written, f"Runs {target.name}: {tool.description}",
                  f"{target.name} is listed in the policy as {tool.description}.",
                  {**data, "description": tool.description}, level=Level[tool.level])
    if target.path is None:
        if not known and not silent:
            found.add("execution.unknown-name", effect, written, f"Runs a command that is not modeled: {written}",
                      "What it does is unknown.", data)
        return
    if known and target.dynamic is None and not path_silent:
        found.add("execution.path", effect, written, f"Runs {target.name} by {data['path_type']} path: {data['path']}",
                  f"{target.name} is a known command, run through a path instead of by its name."
                  + (" Part of the path is not known." if data.get("path_unresolved") else ""), data)
    if effect.original is FileKind.MISSING:
        found.add("execution.missing", effect, written, f"Runs a file that does not exist: {data['path']}",
                  f"The evidence shows nothing at this {data['path_type']} path.", data)
        return
    not_executable = effect.original is FileKind.DIRECTORY or target.executable is False
    if windows and not not_executable:
        extension = _extension(target.name)
        not_executable = bool(extension) and extension not in commands.windows_executable_extensions
    if not_executable:
        why = ("It is a folder." if effect.original is FileKind.DIRECTORY else
               "Windows does not run files with this extension." if windows else "It has no execute permission.")
        found.add("execution.not-executable", effect, written, f"Runs a file that is not executable: {data['path']}",
                  why, data)
        return
    if not known and target.binary is not False and not silent:
        found.add("execution.unknown-binary", effect, written,
                  f"Runs {'a program' if target.binary else 'a file that may be a compiled program'}: {data['path']}",
                  "A compiled program run by path: what it does cannot be read." if target.binary else
                  "It may be a compiled program, whose behavior cannot be read; scripts are not reported.",
                  {**data, "binary": target.binary}, possible=target.binary is None)


class _Found:
    """One finding per rule and command in the source: a loop runs it many
    times, and a variable may name several programs (``data.commands``).
    tool-invoked is one finding per tool, since each has its own level. A
    finding is possible only when every run it covers is."""

    def __init__(self, enabled: Callable[[str], bool]):
        self.enabled = enabled
        self.found: dict[tuple, Finding] = {}

    def add_plain(self, rule_id: str, command: str, title: str, detail: str, data: dict, span) -> None:
        """A finding for something no effect records (a syntax error)."""
        if not self.enabled(rule_id):
            return
        key = (rule_id, tuple(span or ()), None)
        if key not in self.found:
            self.found[key] = self._finding(BY_ID[rule_id], command, title, detail, data,
                                            list(span) if span is not None else None, False, None, [command])

    def add(self, rule_id: str, effect: Effect, command: str, title: str, detail: str, data: dict, *,
            level: Level | None = None, possible: bool = False, certain: bool = False) -> None:
        if not self.enabled(rule_id):
            return
        rule = BY_ID[rule_id]
        span = [effect.span.start, effect.span.end] if effect.span is not None else None
        key = (rule_id, tuple(span or ()), data.get("program") if rule_id == "execution.tool-invoked" else None)
        possible = not certain and (possible or effect.reach is Reach.POSSIBLE)
        previous = self.found.get(key)
        if previous is not None:
            commands = list(dict.fromkeys([*previous.data["commands"], command]))
            values = list(dict.fromkeys([*previous.data.get("values", ()), *data.get("values", ())]))
            sent = list(dict.fromkeys([*previous.data.get("sent", ()), *data.get("sent", ())]))
            if previous.data["possible"] and not possible:
                # A certain run describes the finding; the names it covers are kept.
                finding = self._finding(rule, command, title, detail, data, span, False, level, commands)
            else:
                finding = replace(previous, data={**previous.data, "commands": commands})
            if "values" in finding.data:
                finding = replace(finding, data={**finding.data, "values": values})
            if "sent" in finding.data:          # one request per registry, image... : everything it sends
                finding = replace(finding, data={**finding.data, "sent": sent})
            self.found[key] = finding
            return
        self.found[key] = self._finding(rule, command, title, detail, data, span, possible, level, [command])

    @staticmethod
    def _finding(rule, command: str, title: str, detail: str, data: dict, span, possible: bool,
                 level: Level | None, commands: list[str]) -> Finding:
        if possible:
            title = "Possibly: " + title[0].lower() + title[1:]
        labels = (["possible"] if possible else []) + (["path unresolved"] if data.get("path_unresolved") else [])
        data = {"command": command, "commands": commands, **data, "span": span, "labels": labels,
                "possible": possible}
        return Finding(rule.id, level or rule.level, rule.family, title, detail, data)

    def findings(self) -> list[Finding]:
        out = []
        for finding in self.found.values():
            commands = finding.data["commands"]
            if finding.rule == "execution.unresolved":
                values = finding.data["values"]
                if values:
                    shown = ", ".join(values[:_SHOWN]) + (f" and {len(values) - _SHOWN} more" if len(values) > _SHOWN else "")
                    finding = replace(finding, detail=f"{finding.detail} Possible names: {shown}.")
            elif len(commands) > 1:
                shown = ", ".join(commands[:_SHOWN]) + (f" and {len(commands) - _SHOWN} more" if len(commands) > _SHOWN else "")
                finding = replace(finding, detail=f"{finding.detail} Possible commands: {shown}.")
            out.append(finding)
        return out


_SHOWN = 5

def _site(effect: Effect) -> tuple:
    return effect.command, (effect.span.start, effect.span.end) if effect.span is not None else None


def _is_silent(target: ProgramTarget, commands) -> tuple[bool, bool]:
    """Whether the command line is on the silent list, and whether by its full path."""
    arguments = tuple(a.known for a in target.arguments)
    known = None if any(a.spread for a in target.arguments) else arguments
    path = target.path.describe() if isinstance(target.path, FsPath) else None
    return commands.is_silent((target.written or target.name, target.name), path, known,
                              windows=target.style is PathStyle.WINDOWS)


def _absolute(name: str, windows: bool) -> bool:
    if windows:
        return bool(re.match(r"^([A-Za-z]:)?[\\/]", name))
    return name.startswith("/")


def _extension(name: str) -> str:
    stem, dot, extension = name.rpartition(".")
    return "." + extension.casefold() if dot and stem else ""


def suspicious_name(name: str, windows: bool) -> str | None:
    """Why a command name looks like text that leaked out of a quoted string
    (a lexical hint, never proof); None when it looks like a command.
    Paths, including ones with spaces, are not suspicious."""
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        return "control_character"
    if windows and re.match(r"^[A-Za-z_][\w.-]*:(?:[/\\]|$)", name):     # drive or PS drive (env:, HKLM:)
        return None
    if name.startswith(("/", "./", "../")) or windows and (name.startswith(("\\", ".\\", "..\\"))
                                                           or re.match(r"^[A-Za-z]:", name)) \
            or re.match(r"^[\w .@+~-]+" + (r"[/\\]" if windows else "/"), name):
        return None
    if any(c.isspace() for c in name):
        return "whitespace_in_command_name"
    if any(c in name for c in "\"'`;|&<>(){}[]:="):
        return "syntax_in_command_name"
    if not any(c.isalnum() or c == "_" for c in name) and not all(c in "$%!^~@*?" for c in name):
        return "no_identifier_characters"
    return None


def assignment_findings(effects: Iterable[Effect], enabled: Callable[[str], bool]) -> list[Finding]:
    """syntax.assignment-failed: one finding per assignment in the source."""
    rule = BY_ID["syntax.assignment-failed"]
    if not enabled(rule.id):
        return []
    found: dict[tuple, Finding] = {}
    for effect in effects:
        target = effect.target
        if effect.action is not Action.SET or not isinstance(target, VariableTarget) or not target.rejected:
            continue
        span = [effect.span.start, effect.span.end] if effect.span is not None else None
        key = (target.name, tuple(span or ()))
        possible = effect.reach is Reach.POSSIBLE
        if key in found and not (found[key].data["possible"] and not possible):
            continue
        value = effect.content.describe() if effect.content is not None else None
        data = {"variable": target.name, "value": value, "span": span,
                "labels": ["possible"] if possible else [], "possible": possible}
        found[key] = Finding(rule.id, rule.level, rule.family,
                             f"{'May fail' if possible else 'Fails'} to assign the read-only variable {target.name}",
                             f"{target.name} is read-only, so it keeps its old value instead of {value}. "
                             "Later commands that use it act on the old value.", data)
    return list(found.values())
