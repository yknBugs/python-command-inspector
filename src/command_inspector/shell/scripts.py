"""Code a command runs from a file: which shell reads it.

A POSIX kernel runs a text file by its ``#!`` line; a text file without one
is run by the calling shell as a shell script. Windows runs a file by its
extension. Only the three analyzed shells count: a Python script, say, is
code the analysis cannot read.
"""
from __future__ import annotations

import ntpath
import posixpath

POSIX_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh"})
POWERSHELL = frozenset({"pwsh", "powershell"})


def posix_language(code: str) -> str | None:
    """``bash`` or ``pwsh`` for a script by its ``#!`` line (none: bash), or None."""
    if not code.startswith("#!"):
        return "bash"
    words = code[2:].split("\n", 1)[0].split()
    if not words:
        return "bash"
    program = posixpath.basename(words[0])
    if program == "env":
        rest = [w for w in words[1:] if not w.startswith("-") and "=" not in w]
        program = posixpath.basename(rest[0]) if rest else ""
    if program in POSIX_SHELLS:
        return "bash"
    if program in POWERSHELL:
        return "pwsh"
    return None


def windows_language(name: str) -> str | None:
    """``cmd`` for a batch file, ``pwsh`` for a PowerShell script, else None."""
    extension = ntpath.splitext(name)[1].casefold()
    if extension in (".bat", ".cmd"):
        return "cmd"
    if extension == ".ps1":
        return "pwsh"
    return None


# Build tool wrappers a project keeps next to its build (gradlew.bat, mvnw.cmd):
# they only start the build tool, so the tool's model judges them, not their code.
WRAPPER_SCRIPTS = frozenset({"gradlew", "mvnw"})


def wrapper_name(name: str) -> str | None:
    """``gradlew`` for ``gradlew.bat``, ``mvnw`` for ``mvnw.cmd``; else None."""
    stem, extension = ntpath.splitext(ntpath.basename(name))
    if extension.casefold() in (".bat", ".cmd") and stem.casefold() in WRAPPER_SCRIPTS:
        return stem.casefold()
    return None


def program_name(name: str) -> str:
    """``/bin/bash`` and ``bash.exe`` are ``bash``."""
    base = name.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    lowered = base.casefold()
    return lowered[:-4] if lowered.endswith(".exe") else base
