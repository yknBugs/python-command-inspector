"""The report's promise: text in ``title``, ``detail``, ``data`` and
``evidence`` never holds a secret. Rules show what a command names (a path,
a service, a package, a setting's value), and any of those may be a token;
so every finding passes through here last, and each secret the policy's
patterns find (``[credentials] patterns``, the ones credentials.exposed
uses) becomes ``<redacted>``, and so does every secret the command holds
(written in it or read from a file, :func:`known_secrets`) wherever it
appears, also as a bare value (``API_KEY=hunter2`` written, ``hunter2``
shown in a path). Rules that know a secret no pattern finds (a
``-p PASSWORD`` argument, a URL's password) still leave it out
themselves."""
from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterable
from typing import Any

from ..policy import CredentialPolicy
from .report import Finding

REDACTED = "<redacted>"


_SHORTEST = 4     # a shorter bare value is too common a word to stand for the secret


def known_secrets(credentials: CredentialPolicy, texts: Iterable[str]) -> tuple[str, ...]:
    """The secrets ``texts`` hold, longest first: each as the pattern found
    it, and its value without the name (``token=abc123`` gives ``abc123``,
    ``Bearer abc123`` too), since a rule may show the value alone."""
    found: set[str] = set()
    for text in texts:
        for secret in credentials.secrets_in(text):
            found.add(secret)
            # The keyword pattern takes the character before the name too (`` API_KEY=...``).
            value = re.split(r"[=:\s]+", re.sub(r"^[^A-Za-z0-9]+", "", secret), maxsplit=1)[-1].strip("\"'")
            if len(value) >= _SHORTEST:
                found.add(value)
    return tuple(sorted(found, key=len, reverse=True))


def redacted(finding: Finding, credentials: CredentialPolicy, known: tuple[str, ...] = ()) -> Finding:
    if not credentials.patterns and not known:
        return finding
    clean = _Cleaner(credentials, known)
    title, detail = clean.text(finding.title), clean.text(finding.detail)
    data, evidence = clean.value(finding.data), clean.value(finding.evidence)
    if (title, detail) == (finding.title, finding.detail) and data is finding.data and evidence is finding.evidence:
        return finding
    return dataclasses.replace(finding, title=title, detail=detail, data=data, evidence=evidence)


class _Cleaner:
    def __init__(self, credentials: CredentialPolicy, known: tuple[str, ...]):
        self.credentials, self.known = credentials, known

    def text(self, text: str) -> str:
        for secret in self.known:
            if secret in text:
                text = text.replace(secret, REDACTED)
        if self.credentials.secret_in(text):
            for secret in sorted(set(self.credentials.secrets_in(text)), key=len, reverse=True):
                text = text.replace(secret, REDACTED)
        return text

    def value(self, value: Any) -> Any:
        """``value`` with its secrets redacted; the same object when it holds
        none (findings may share one data dict: it is never changed in place)."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            items = {key: self.value(item) for key, item in value.items()}
            return value if all(items[k] is value[k] for k in value) else items
        if isinstance(value, (list, tuple)):
            items = [self.value(item) for item in value]
            if all(a is b for a, b in zip(items, value)):
                return value
            return items if isinstance(value, list) else tuple(items)
        return value
