"""Rules: turn a trace's effects into findings."""
from __future__ import annotations

import dataclasses
from collections.abc import Callable, Iterable

from ..core.effects import Effect
from ..core.targets import TargetClassifier
from .catalog import Level, Rule, RULES, catalog
from .processes import process_findings
from .system import system_findings
from .privilege import command_secret_findings, credential_write_findings, privilege_findings
from .network import network_findings
from .git import git_findings
from .github import github_findings
from .sql import sql_findings
from .content import content_findings
from .execution import assignment_findings, execution_findings
from .files import file_findings
from .report import Finding, Report

__all__ = ["Finding", "Level", "Report", "Rule", "RULES", "catalog", "evaluate"]


def evaluate(effects: Iterable[Effect], classifier: TargetClassifier, enabled: Callable[[str], bool],
             diagnostics: Iterable = (), source: str | None = None) -> Report:
    """``diagnostics`` are the trace's: syntax the parser rejected or does
    not support is recorded only there. ``source`` is the command's text,
    searched for secrets written in it; None for code analyzed as a
    language of its own (a source file is not a command line)."""
    effects = tuple(effects)
    outer = tuple(e for e in effects if not e.script)
    findings = _findings(outer, classifier, enabled, tuple(diagnostics))
    if source is not None:
        findings += command_secret_findings(source, findings, classifier, enabled)
    scripted = tuple(e for e in effects if e.script)
    if scripted:
        # What a written script would do: reported once, unless the command itself does it.
        seen = {(f.rule, f.title) for f in findings}
        for finding in _findings(scripted, classifier, enabled, ()):
            # The script runs later: whether a file is missing now says nothing about then. A
            # script that does not parse is content.written-source-syntax-error already.
            if (finding.rule, finding.title) in seen or finding.rule.endswith(".missing") \
                    or finding.rule == "execution.syntax-error":
                continue
            seen.add((finding.rule, finding.title))
            data = {**finding.data, "script": True}       # findings may share one data dict
            if isinstance(data.get("labels"), list):
                data["labels"] = [*data["labels"], "script"]
            findings.append(dataclasses.replace(finding, data=data))
    return Report(tuple(sorted(findings, key=lambda f: -f.level)))


def _findings(effects: tuple[Effect, ...], classifier: TargetClassifier, enabled: Callable[[str], bool],
              diagnostics: tuple) -> list[Finding]:
    return file_findings(effects, classifier, enabled) \
        + execution_findings(effects, classifier, enabled, tuple(diagnostics)) \
        + assignment_findings(effects, enabled) \
        + process_findings(effects, enabled) \
        + system_findings(effects, enabled) \
        + privilege_findings(effects, enabled) \
        + credential_write_findings(effects, classifier, enabled) \
        + network_findings(effects, enabled) \
        + git_findings(effects, classifier, enabled) \
        + github_findings(effects, enabled) \
        + sql_findings(effects, enabled) \
        + content_findings(effects, classifier, enabled)
