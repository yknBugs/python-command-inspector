"""Rules: turn a trace's effects into findings."""
from __future__ import annotations

import dataclasses
from collections.abc import Callable, Iterable

from ..core.effects import Effect, Remote
from .redaction import known_secrets, redacted
from ..core.targets import TargetClassifier
from .catalog import Level, Rule, RULES, catalog
from .processes import process_findings
from .system import system_findings
from .android import android_findings
from .infrastructure import infrastructure_findings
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
             diagnostics: Iterable = (), source: str | None = None, *, per_rule: int | None = None,
             secrets: Iterable[str] = ()) -> Report:
    """``diagnostics`` are the trace's: syntax the parser rejected or does
    not support is recorded only there. ``source`` is the command's text,
    searched for secrets written in it; None for code analyzed as a
    language of its own (a source file is not a command line). ``secrets``:
    the secrets the trace read from files; with those in ``source``, no
    finding's text shows them (rules/redaction.py)."""
    effects = tuple(effects)
    outer = tuple(e for e in effects if not e.script and e.remote is None)
    findings = _findings(outer, classifier, enabled, tuple(diagnostics), source)
    if source is not None:
        findings += command_secret_findings(source, findings, classifier, enabled)
    # What runs on another machine: judged per machine, with no workspace there.
    for remote, group in _by_remote(e for e in effects if not e.script and e.remote is not None):
        findings += [_on(remote, f) for f in _findings(group, classifier.remote(), enabled, ())]
    scripted = tuple(e for e in effects if e.script)
    if scripted:
        # What a written script would do: reported once per script, unless the command itself does it.
        outer_seen = {(f.rule, f.title) for f in findings}
        groups: dict[str | None, list[Effect]] = {}
        for effect in scripted:
            groups.setdefault(effect.script_path, []).append(effect)
        for path, of_script in groups.items():
            script_findings = _findings(tuple(e for e in of_script if e.remote is None), classifier, enabled, ())
            for remote, group in _by_remote(e for e in of_script if e.remote is not None):
                script_findings += [_on(remote, f) for f in _findings(group, classifier.remote(), enabled, ())]
            seen = set(outer_seen)
            for finding in script_findings:
                # The script runs later: whether a file is missing now says nothing about then. A
                # script that does not parse is content.written-source-syntax-error already.
                if (finding.rule, finding.title) in seen or finding.rule.endswith(".missing") \
                        or finding.rule == "execution.syntax-error":
                    continue
                seen.add((finding.rule, finding.title))
                findings.append(_labeled(finding, "script", {"script": True, "script_path": path}))
    # Last: no finding's text holds a secret, whichever rule wrote it.
    # The secrets come from what the command is made of: its text, the files read, its effects' values.
    inputs = [*secrets, *((source,) if source is not None else ()), *(e.describe() for e in effects)]
    known = known_secrets(classifier.policy.credentials, inputs)
    findings = [redacted(f, known) for f in findings]
    return _bounded(sorted(findings, key=lambda f: -f.level), per_rule)


def _by_remote(effects: Iterable[Effect]) -> list[tuple[Remote, tuple[Effect, ...]]]:
    groups: dict[Remote, list[Effect]] = {}
    for effect in effects:
        assert effect.remote is not None
        groups.setdefault(effect.remote, []).append(effect)
    return [(remote, tuple(group)) for remote, group in groups.items()]


def _remote_data(remote: Remote) -> dict:
    """Where it runs: ``remote_run`` true (``remote`` is taken: git's remote
    name), ``remote_kind`` (ssh, container, android, wsl) and ``remote_target``
    (the host, container or image, device, WSL distribution; null for the
    default one)."""
    return {"remote_run": True, "remote_kind": remote.kind, "remote_target": remote.target}


def _on(remote: Remote, finding: Finding) -> Finding:
    labeled = _labeled(finding, "remote", _remote_data(remote))
    return dataclasses.replace(labeled, detail=f"{labeled.detail} It runs on {remote.describe()}, not on this "
                                               "machine; its files there are not known.".lstrip())


def _labeled(finding: Finding, label: str, extra: dict) -> Finding:
    data = {**finding.data, **extra}                 # findings may share one data dict
    if isinstance(data.get("labels"), list):
        data["labels"] = [*data["labels"], label]
    return dataclasses.replace(finding, data=data)


def _bounded(findings: list[Finding], per_rule: int | None) -> Report:
    """At most ``per_rule`` findings of each rule, the first in report order
    (the highest level first); the rest are counted. Each rule is bounded on
    its own: what one rule reports never depends on another."""
    if per_rule is None:
        return Report(tuple(findings))
    kept: list[Finding] = []
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.rule] = counts.get(finding.rule, 0) + 1
        if counts[finding.rule] <= per_rule:
            kept.append(finding)
    omitted = {rule: count - per_rule for rule, count in counts.items() if count > per_rule}
    return Report(tuple(kept), omitted)


def _findings(effects: tuple[Effect, ...], classifier: TargetClassifier, enabled: Callable[[str], bool],
              diagnostics: tuple, source: str | None = None) -> list[Finding]:
    return file_findings(effects, classifier, enabled, source) \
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
        + content_findings(effects, classifier, enabled) \
        + android_findings(effects, classifier, enabled) \
        + infrastructure_findings(effects, classifier, enabled)
