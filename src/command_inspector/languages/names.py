"""The names the public API accepts for a shell or a language.

Each is analyzed as one of the canonical languages: bash, pwsh, cmd,
python, javascript, sql. The other names are the programs people call them
by, mapped as the analyzer itself maps an interpreter it sees run (``sh
-c``, a ``#!/usr/bin/env python3`` line): sh, zsh, ksh and dash are analyzed
as bash, powershell as pwsh, python3 (any python version) as python, node
as javascript. Case is ignored, and so is a Windows ``.exe``.
"""
from __future__ import annotations

import re

#: The languages the analyzer has, shells first.
CANONICAL = ("bash", "pwsh", "cmd", "python", "javascript", "sql")

ALIASES = {
    "sh": "bash", "zsh": "bash", "ksh": "bash", "dash": "bash",
    "powershell": "pwsh",
    "py": "python",
    "js": "javascript", "node": "javascript", "nodejs": "javascript",
}
_PYTHON = re.compile(r"python[0-9]*(\.[0-9]+)*")


def canonical_language(name: object) -> str | None:
    """The canonical language ``name`` stands for; None for a name that is
    not one (or not a string)."""
    if not isinstance(name, str):
        return None
    folded = name.strip().casefold()
    folded = folded.removesuffix(".exe")
    if folded in CANONICAL:
        return folded
    if _PYTHON.fullmatch(folded):
        return "python"
    return ALIASES.get(folded)


def accepted(*, shells: bool = False) -> str:
    """The accepted names, for error messages; only the shells' with ``shells``."""
    names = CANONICAL[:3] if shells else CANONICAL
    aliases = [a for a, c in ALIASES.items() if c in names] + ([] if shells else ["python3"])
    return ", ".join(names) + " (also " + ", ".join(aliases) + ")"
