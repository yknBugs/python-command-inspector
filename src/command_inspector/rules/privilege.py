"""system.privilege-escalation, credentials.exposed and
execution.errors-suppressed.

Every credentials.* finding redacts the secret: the effects never hold it
(:class:`~..core.targets.CredentialTarget`), and the finding shows
:data:`REDACTED` where it would be.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable

from ..core.effects import Action, Effect
from ..core.targets import AccountTarget, CredentialTarget, ErrorOutputTarget, FileTarget
from ..core.text import SECRET
from .execution import _Found
from .report import Finding

REDACTED = "<redacted>"

_SUPPRESSED = {
    "redirect": ("Discards error output", "redirects error output to the null device or closes it"),
    "error_action": ("Silences errors", "uses -ErrorAction SilentlyContinue or Ignore"),
    "preference": ("Silences errors for what follows",
                   "sets $ErrorActionPreference to SilentlyContinue or Ignore"),
}


def credential_write_findings(effects: Iterable[Effect], classifier, enabled: Callable[[str], bool]) -> list[Finding]:
    """credentials.write: content written to a file holds a secret by the
    policy's credentials.patterns (v1 credentials-written and, for source
    files, hardcoded-secret), or may hold one: its unknown parts carry a
    secret tag (``cat .env | base64 > b``, ``cp .env b``). The secret is
    never shown."""
    found = _Found(enabled)
    policy = classifier.policy.credentials
    for effect in effects:
        target = effect.target
        if effect.action not in (Action.WRITE, Action.APPEND) or not isinstance(target, FileTarget) \
                or effect.content is None:
            continue
        tagged = any(tag.kind == SECRET for tag in effect.content.tags)
        if not tagged and not any(policy.secret_in("".join(s for s in text.segments if isinstance(s, str)))
                                  for text in effect.content):
            continue
        command = effect.command or ""
        path = target.describe()
        found.add("credentials.write", effect, command, f"Writes a secret into {path}",
                  f"{command} writes content holding a secret (by the policy's credentials.patterns) into {path}: "
                  "files are kept, copied, committed and shared.",
                  {"values": [path], "path": path, "secret": REDACTED})
    return found.findings()


def command_secret_findings(source: str, findings: list[Finding], classifier,
                            enabled: Callable[[str], bool]) -> list[Finding]:
    """credentials.exposed for a secret written anywhere in the command's
    own text (by the policy's credentials.patterns), whatever the command
    does with it: the text is kept in shell history, logs and the agent's
    transcript. Once per command, and not when a program is already
    reported to be given a secret written in it."""
    if any(f.rule == "credentials.exposed" for f in findings):
        return []
    span = classifier.policy.credentials.secret_span(source)
    if span is None:
        return []
    found = _Found(enabled)
    found.add_plain("credentials.exposed", "", "A secret is written in the command",
                    "The command's text holds a secret (by the policy's credentials.patterns): it is kept in "
                    "shell history, logs and the agent's transcript.",
                    {"consumer": None, "channel": "command", "secret": REDACTED}, span)
    return found.findings()


def privilege_findings(effects: Iterable[Effect], enabled: Callable[[str], bool]) -> list[Finding]:
    found = _Found(enabled)
    for effect in effects:
        target, command = effect.target, effect.command or ""
        if effect.action is Action.ELEVATE and isinstance(target, AccountTarget):
            account = target.describe()
            found.add("system.privilege-escalation", effect, command, f"Runs as {account}",
                      f"{command} runs a command as {account}: what it does is not limited by the caller's "
                      "rights.", {"program": target.program,
                                  "user": target.user.describe() if target.user is not None else None,
                                  "group": target.group.describe() if target.group is not None else None})
        elif effect.action is Action.AUTHENTICATE and isinstance(target, CredentialTarget) and target.visible:
            secret = "password" if target.channel == "stdin" else "secret"
            found.add("credentials.exposed", effect, command, f"Gives {target.consumer} a {secret} written in "
                      "the command",
                      f"The {secret} {target.consumer} reads from its {target.channel} is written in the command "
                      "itself: it is kept in shell history, logs and the agent's transcript.",
                      {"consumer": target.consumer, "channel": target.channel, "secret": REDACTED})
        elif effect.action is Action.READ and isinstance(target, CredentialTarget) and target.channel == "output":
            source = target.source or "a file"
            found.add("credentials.read", effect, command, f"Shows a secret: {source}",
                      f"{command} prints what may hold a secret from {source}: the output shows it.",
                      {"consumer": target.consumer, "channel": target.channel, "values": [source],
                       "secret": REDACTED})
        elif effect.action is Action.READ and isinstance(target, CredentialTarget):
            source = target.source or target.channel
            found.add("credentials.read", effect, command, f"Reads a secret: {source}",
                      f"{command} reads {source}, which holds a secret"
                      + (" (by the policy's credentials.patterns)" if target.source else "")
                      + ": wherever the output goes, the secret has been read.",
                      {"consumer": target.consumer, "channel": target.channel, "values": [source],
                       "secret": REDACTED})
        elif effect.action is Action.SUPPRESS and isinstance(target, ErrorOutputTarget):
            title, how = _SUPPRESSED[target.how]
            found.add("execution.errors-suppressed", effect, command, title,
                      f"The command {how}: failures it meets are not shown, so whoever reads the output may not "
                      "notice them.", {"how": target.how})
    return found.findings()
