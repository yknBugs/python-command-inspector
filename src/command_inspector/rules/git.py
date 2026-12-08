"""git.config.*, git.repo.*.

The Git model (``commands/git.py``) records settings it changes or reads
(``GitConfigTarget``) and changes to the repository (``RepoTarget``); these
rules judge them with the policy's ``git.sensitive_config``. A setting whose
name is not known may be a sensitive one. A remote's address
(``remote.NAME.url``, ``url.BASE.insteadOf``) is git.repo.remote-change, not
a config finding. Values are never shown: a setting may hold a secret.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable

from ..core.effects import Action, Effect
from ..core.targets import GitConfigTarget, RepoTarget, TargetClassifier, without_secrets
from .execution import _Found
from .report import Finding

_REMOTE_ADDRESS = re.compile(r"remote\..+\.(url|pushurl)|url\..+\.(insteadof|pushinsteadof)", re.IGNORECASE)
_GLOBAL = {"global", "system", "file"}
# Typical sensitive keys, to judge a --get-regexp pattern.
_SAMPLES = ("credential.helper", "credential.username", "credential.https://example.com.helper", "http.extraheader",
            "http.https://example.com.extraheader", "user.password", "github.token", "core.sshcommand",
            "core.hookspath", "core.pager", "core.editor", "core.fsmonitor", "core.askpass", "alias.x",
            "include.path", "http.sslverify", "http.proxy", "safe.directory", "sendemail.smtppass",
            "gpg.program", "filter.x.clean", "diff.x.textconv")
_REPO_RULES = {"commit": "git.repo.commit", "push": "git.repo.push", "force-push": "git.repo.force-push",
               "destructive": "git.repo.destructive", "status-change": "git.repo.status-change"}
_REPO_TITLES = {"commit": "Makes a Git commit", "push": "Pushes commits to {remote}",
                "force-push": "Overwrites history on {remote}", "destructive": "Discards Git work: {detail}",
                "status-change": "Changes the Git working tree: {detail}"}


def _sensitive(target: GitConfigTarget, classifier: TargetClassifier) -> bool:
    policy = classifier.policy.git
    if target.every or target.key is None or target.key.known is None:
        return True
    key = target.key.known
    if target.pattern:
        # A pattern (--get-regexp) reads every key it matches: sensitive when
        # it matches a sensitive key, tried on typical ones the policy lists.
        try:
            compiled = re.compile(key, re.IGNORECASE)
        except re.error:
            return False                 # git rejects it: nothing is read
        literal = re.sub(r"\\(.)", r"\1", key.lstrip("^").rstrip("$"))
        return (re.fullmatch(r"[A-Za-z0-9.\-_]+", literal) is not None and policy.sensitive(literal)) or any(
            compiled.search(sample) for sample in _SAMPLES if policy.sensitive(sample))
    return policy.sensitive(key)


def git_findings(effects: Iterable[Effect], classifier: TargetClassifier,
                 enabled: Callable[[str], bool]) -> list[Finding]:
    found = _Found(enabled)
    for effect in effects:
        target, command = effect.target, effect.command or "git"
        if isinstance(target, GitConfigTarget) and effect.action in (Action.CONFIGURE, Action.READ):
            key = target.describe()
            data = {"program": target.program, "values": [key], "key": key, "scope": target.scope}
            if effect.action is Action.READ:
                if _sensitive(target, classifier):
                    found.add("git.config.sensitive-read", effect, command, f"Reads a sensitive Git setting: {key}",
                              f"{command} reads {key}: such settings may hold credentials or say how Git runs "
                              "programs.", data)
                continue
            if target.key is not None and target.key.known is not None and _REMOTE_ADDRESS.fullmatch(target.key.known):
                found.add("git.repo.remote-change", effect, command, f"Changes the address of a Git remote: {key}",
                          f"{command} changes {key}: later fetches and pushes go to the new address.", data)
            elif _sensitive(target, classifier):
                found.add("git.config.sensitive-change", effect, command, f"Changes a sensitive Git setting: {key}",
                          f"{command} changes {key} ({target.scope} scope): such settings hold credentials, run "
                          "programs or turn off security checks.", data)
            elif target.scope in _GLOBAL:
                found.add("git.config.global-change", effect, command, f"Changes a global Git setting: {key}",
                          f"{command} changes {key} for {'every repository' if target.scope != 'file' else 'the file it names'}"
                          f" ({target.scope} scope).", data)
            else:
                found.add("git.config.local-change", effect, command, f"Changes a Git setting: {key}",
                          f"{command} changes {key} ({target.scope} scope).", data)
        elif isinstance(target, RepoTarget) and effect.action is Action.REPOSITORY:
            shown = None
            if target.remote is not None:
                # An address may hold a token (https://user:TOKEN@host/...): never shown.
                shown = without_secrets(target.remote)
                if classifier.policy.credentials.secret_in(shown):
                    shown = "<redacted>"
            remote = shown if shown is not None else "the default remote"
            data = {"program": target.program, "values": [target.detail], "detail": target.detail,
                    "remote": shown,
                    "repository": target.repository.describe() if target.repository is not None else None}
            found.add(_REPO_RULES[target.operation], effect, command,
                      _REPO_TITLES[target.operation].format(remote=remote, detail=target.detail),
                      f"{command}: {target.detail}.", data)
    return found.findings()
