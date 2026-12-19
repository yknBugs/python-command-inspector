"""The report's promise: text in ``title``, ``detail``, ``data`` and
``evidence`` never holds a secret. Rules show what a command names (a path,
a service, a package, a setting's value, a URL), and any of those may be a
secret; so every finding passes through here last.

The secrets are found in what the command is made of, never in the
findings' own text, whose prose may look like one ("Shows a secret: f"):
the command's text, the files the trace read, and the values its effects
carry (a secret the command assembles from pieces). There the policy's
patterns (``[credentials] patterns``, the ones credentials.exposed uses)
find each secret, which is redacted as found and as a bare value
(``API_KEY=hunter2`` written, ``hunter2`` shown in a path); and the
password of a URL or a ``user:PASSWORD@host`` destination is redacted in
place (``user:<redacted>@host``), however short, and only there. Rules that know a secret
none of these find (a ``-p PASSWORD`` argument) still leave it out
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
# Where a user:PASSWORD@host destination ends: it holds none of these.
_DESTINATION_END = re.compile(r"[\s/'\"]+")


def known_secrets(credentials: CredentialPolicy, texts: Iterable[str]) -> tuple[tuple[str, str], ...]:
    """What to replace in a finding's text, and with what, longest first:
    each secret the patterns find in ``texts``, its value without the name
    (``token=abc123`` gives ``abc123``, ``Bearer abc123`` too), and each
    destination's password (``:PASSWORD@`` becomes ``:<redacted>@``)."""
    found: dict[str, str] = {}
    for text in texts:
        if not text:
            continue
        for secret in credentials.secrets_in(text):
            found[secret] = REDACTED
            # The keyword pattern takes the character before the name too (`` API_KEY=...``).
            value = re.split(r"[=:\s]+", re.sub(r"^[^A-Za-z0-9]+", "", secret), maxsplit=1)[-1].strip("\"'")
            if len(value) >= _SHORTEST:
                found[value] = REDACTED
        for password in _passwords(text):
            # Only in place: rules show a destination whole, and a bare password may be a word of
            # their own text ("user:secret@host" and "Gives curl a secret").
            found.setdefault(f":{password}@", f":{REDACTED}@")
    return tuple(sorted(found.items(), key=lambda item: len(item[0]), reverse=True))


def _passwords(text: str) -> Iterable[str]:
    """The PASSWORD of each ``user:PASSWORD@host`` in ``text``, with or
    without a scheme (``https://`` ends at its slashes). Each piece of a
    destination before an ``@`` that a host follows is ``user:password``:
    one pass, linear in the text."""
    if "@" not in text:
        return
    for token in _DESTINATION_END.split(text):
        if "@" not in token or ":" not in token:
            continue
        pieces = token.split("@")
        for piece, after in zip(pieces, pieces[1:]):
            user, colon, password = piece.partition(":")
            if user and colon and password and after and password != REDACTED:
                yield password
        # The user part ends at the last @ (curl: user:sec@ret@host has the password sec@ret).
        userinfo, _, host = token.rpartition("@")
        user, colon, password = userinfo.rsplit("/", 1)[-1].partition(":")
        if user and colon and password and host and password != REDACTED:
            yield password


def redacted(finding: Finding, known: tuple[tuple[str, str], ...]) -> Finding:
    if not known:
        return finding
    clean = _Cleaner(known)
    title, detail = clean.text(finding.title), clean.text(finding.detail)
    data, evidence = clean.value(finding.data), clean.value(finding.evidence)
    if (title, detail) == (finding.title, finding.detail) and data is finding.data and evidence is finding.evidence:
        return finding
    return dataclasses.replace(finding, title=title, detail=detail, data=data, evidence=evidence)


class _Cleaner:
    def __init__(self, known: tuple[tuple[str, str], ...]):
        self.known = known

    def text(self, text: str) -> str:
        for secret, replacement in self.known:
            if secret in text:
                text = text.replace(secret, replacement)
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
