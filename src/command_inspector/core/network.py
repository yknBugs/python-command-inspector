"""Network destinations in partly known text.

Unknown parts of a text become a placeholder character before parsing, so a
host is known only when every character of it is written in the command:
``http://localhost:$PORT/x`` names ``localhost``, ``https://$HOST/x`` no
host. A password in a URL (``https://user:pw@host``) is *visible* when it is
written, *hidden* when it comes from an unknown value (``user:$PW@host``).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .text import Glob, Opaque, Text

_UNKNOWN = "\x00"
_SCHEME = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://")
# [user@]host:path, the remote side of scp and rsync operands; not C:\ or C:/.
_REMOTE = re.compile(r"(?:([^@/\\]*)@)?(\[[^\]/]*\]|[^:/\\\[\]]+):(:?)(.*)", re.DOTALL)


@dataclass(frozen=True, slots=True)
class Endpoint:
    host: str | None                  # lower-cased; None when not fully known
    scheme: str | None = None
    password: str | None = None       # "visible", "hidden", or None (no password)
    user: bool = False                # a user name is given
    path: str | None = None           # the path part as marked text (unknown parts are \x00)
    url: str | None = None            # the whole destination when fully known


def marked(text: Text) -> str:
    """The text with each unknown part as one placeholder character."""
    return "".join(s if isinstance(s, str) else s.pattern if isinstance(s, Glob) else _UNKNOWN
                   for s in text.segments)


def _host(hostport: str) -> str | None:
    if hostport.startswith("["):
        end = hostport.find("]")
        host = hostport[:end + 1] if end > 0 else hostport
    else:
        host = hostport.split(":", 1)[0]
    if not host or _UNKNOWN in host:
        return None
    return host.casefold()


def _userinfo(info: str | None) -> tuple[bool, str | None]:
    if info is None:
        return False, None
    if ":" in info:
        secret = info.split(":", 1)[1]
        if not secret:
            return True, None
        return True, "hidden" if _UNKNOWN in secret else "visible"
    # An unknown user part may hold "user:password" itself.
    return True, "hidden" if _UNKNOWN in info else None


def url(text: Text, *, default_scheme: str | None = "http") -> Endpoint:
    """A URL; without ``scheme://``, ``default_scheme`` (curl's habit) or no URL."""
    value = marked(text)
    match = _SCHEME.match(value)
    if match:
        scheme, rest = match.group(1).casefold(), value[match.end():]
    elif default_scheme is not None and not value.startswith(_UNKNOWN):
        scheme, rest = default_scheme, value
    else:
        return Endpoint(None, None, url=text.known)
    end = min((i for i in (rest.find(c) for c in "/?#") if i >= 0), default=len(rest))
    authority, path = rest[:end], rest[end:]
    info, at, hostport = authority.rpartition("@")
    user, password = _userinfo(info if at else None)
    return Endpoint(_host(hostport), scheme, password, user, path, text.known)


def remote(text: Text, *, windows: bool = False) -> Endpoint | None:
    """``[user@]host:path`` (scp, rsync; ``host::module`` for an rsync
    daemon) or ``scp://``/``rsync://`` URLs; None for a local path."""
    value = marked(text)
    if value.startswith(("scp://", "sftp://", "rsync://", "ssh://")):
        return url(text, default_scheme=None)
    if windows and re.match(r"[A-Za-z]:[\\/]", value):
        return None
    match = _REMOTE.fullmatch(value)
    if not match or (match.group(1) is None and "/" in value.split(":", 1)[0]):
        return None
    user, password = _userinfo(match.group(1))
    host = _host(match.group(2))
    return Endpoint(host, "rsync" if match.group(3) else "ssh", password, user, match.group(4), text.known)


def opaque_parts(text: Text) -> bool:
    return any(isinstance(s, Opaque) for s in text.segments)


def split_once(text: Text, separator: str) -> tuple[Text, Text] | None:
    """``text`` cut at the first ``separator`` written in it; None when there
    is none, or an unknown part before it may hold one."""
    for index, segment in enumerate(text.segments):
        if isinstance(segment, str) and separator in segment:
            before, _, after = segment.partition(separator)
            head = Text((*text.segments[:index], *([before] if before else [])))
            tail = Text((*([after] if after else []), *text.segments[index + 1:]))
            return head, tail
        if isinstance(segment, Opaque) and segment.may_contain(separator):
            return None
    return None


def drop(text: Text, prefix: str) -> Text | None:
    """``text`` without a written ``prefix``; None when it does not start with it."""
    if not text.segments or not isinstance(text.segments[0], str) or not text.segments[0].startswith(prefix):
        return None
    first = text.segments[0][len(prefix):]
    return Text((*([first] if first else []), *text.segments[1:]))
