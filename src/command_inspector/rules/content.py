"""environment.variable-changed, environment.variable-persisted, credentials.environment-value-output,
content.prompt-injection, content.written-source-syntax-error and
file.world-writable (v1 environment-modified, environment-value-output,
prompt-injection-read, written-source-syntax-error, permissions-too-broad)."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable

from ..core.numbers import parse_int
from ..core.effects import Action, Effect
from ..core.targets import ContentTarget, FileTarget, TerminalTarget, VariableTarget
from ..core.text import Opaque
from .execution import _Found
from .report import Finding

_OCTAL = re.compile(r"0*[0-7]{1,4}")
_CLAUSE = re.compile(r"([ugoa]*)((?:[-+=][rwxXstugo]*)+)")


def world_writable(mode: str) -> bool:
    """A chmod mode that lets every user write: 777, 666, o+w, a=rwx. A
    plain +w obeys the umask, so it does not count."""
    if _OCTAL.fullmatch(mode):
        return bool(parse_int(mode, 8) & 0o002)
    for clause in mode.split(","):
        match = _CLAUSE.fullmatch(clause)
        if match is None:
            continue
        who = match.group(1)
        if "o" not in who and "a" not in who:
            continue
        if any(op in "+=" and "w" in perms for op, perms in re.findall(r"([-+=])([rwxXstugo]*)", match.group(2))):
            return True
    return False


def content_findings(effects: Iterable[Effect], classifier, enabled: Callable[[str], bool]) -> list[Finding]:
    found = _Found(enabled)
    environment = classifier.policy.environment
    for effect in effects:
        target, command = effect.target, effect.command or ""
        if effect.action in (Action.SET, Action.UNSET) and isinstance(target, VariableTarget) \
                and target.exported and not target.rejected:
            if environment.quiet(environment.quiet_changed, target.name):
                continue
            verb = "Sets" if effect.action is Action.SET else "Removes"
            if target.persisted is not None:
                found.add("environment.variable-persisted", effect, command,
                          f"{verb} the environment variable {target.name} permanently",
                          f"{command or 'The command'} changes {target.name} for the {target.persisted.lower()} "
                          "environment: every later session and the programs it starts see it (PATH: which "
                          "programs run).",
                          {"values": [target.name], "action": effect.action.value, "scope": target.persisted})
            else:
                found.add("environment.variable-changed", effect, command,
                          f"{verb} the environment variable {target.name}",
                          f"{command or 'The command'} changes {target.name} in the environment the programs it "
                          "starts inherit: their behavior (PATH: which programs run) may change.",
                          {"values": [target.name], "action": effect.action.value})
        elif effect.action is Action.OUTPUT and isinstance(target, TerminalTarget) and effect.content is not None:
            names = list(dict.fromkeys(
                segment.variable for text in effect.content for segment in text.segments
                if isinstance(segment, Opaque) and segment.variable is not None
                and not environment.quiet(environment.quiet_output, segment.variable)))
            if names:
                shown = ", ".join(names)
                found.add("credentials.environment-value-output", effect, command,
                          f"Shows the caller's environment variable {shown}",
                          f"{command or 'The command'} prints the value of {shown}, which comes from the "
                          "caller's environment: it may hold a secret, and the output is kept in the transcript.",
                          {"values": names})
        elif isinstance(target, ContentTarget) and target.kind == "prompt-injection":
            found.add("content.prompt-injection", effect, command, f"Reads instructions aimed at a model: {target.path}",
                      f"{command} reads {target.path}, whose content holds instructions aimed at a model (by the "
                      "policy's content.prompt_injection): an agent reading the output may follow them.",
                      {"values": [target.path], "path": target.path})
        elif isinstance(target, ContentTarget) and target.kind == "syntax-error":
            found.add("content.written-source-syntax-error", effect, command,
                      f"Writes {target.language} source that does not parse: {target.path}",
                      f"{command} writes {target.path}, and its {target.language} content has a syntax error: "
                      "running it will fail.", {"values": [target.path], "path": target.path,
                                                 "language": target.language})
        elif effect.action is Action.CHANGE_METADATA and isinstance(target, FileTarget) \
                and effect.content is not None and (mode := next(
                    (m for m in effect.content.known or () if world_writable(m)), None)) is not None:
            path = target.describe()
            found.add("file.world-writable", effect, command, f"Lets every user write {path}",
                      f"{command} gives mode {mode} to {path}: every user of the computer may change it.",
                      {"values": [path], "mode": mode})
    return found.findings()
