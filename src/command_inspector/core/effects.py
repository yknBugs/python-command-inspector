"""Effects: an action applied to a target, the unit every command reduces to."""
from __future__ import annotations

from typing import Any
from dataclasses import dataclass
from enum import Enum

from .evidence import FileKind
from .targets import Target
from .values import Value


class Action(Enum):
    READ = "read"                 # read content (files, devices, URLs)
    LIST = "list"                 # read directory entries or metadata
    SEARCH = "search"             # find entries by pattern (a shell glob, grep -r, find)
    WRITE = "write"               # replace content, creating the target if needed
    APPEND = "append"             # add to the end of content
    CREATE = "create"             # create an empty file or a directory
    DELETE = "delete"
    EXECUTE = "execute"           # start a program
    SET = "set"                   # assign a variable or environment entry
    UNSET = "unset"
    SEND = "send"                 # transmit data to a network target
    RECEIVE = "receive"           # download data from a network target
    SIGNAL = "signal"             # signal or terminate a process
    POWER = "power"               # reboot, power off, halt, suspend the computer, or log off
    UNMOUNT = "unmount"           # detach a mounted filesystem
    MOUNT = "mount"               # attach a filesystem over a folder
    CONFIGURE = "configure"       # change a system setting that no path names (sysctl -w, date -s, ss -K)
    ELEVATE = "elevate"           # run as another user: root, an administrator (sudo, su, runas)
    AUTHENTICATE = "authenticate"  # give a credential to a program (sudo -S reading a password)
    SUPPRESS = "suppress"         # drop error output that would reach the caller (2>/dev/null)
    CHANGE_METADATA = "change_metadata"  # permissions, ownership, times
    OUTPUT = "output"             # show data on the caller's terminal
    REPOSITORY = "repository"     # change a version-control repository: commit, push, switch, discard
    DATABASE = "database"         # change a database through SQL, or SQL that cannot be inspected
    UNKNOWN = "unknown"           # anything may happen; see the UnknownTarget reason
    REJECT = "reject"             # the program rejects an incomplete command line; nothing happens


class Reach(Enum):
    """Whether the effect happens on every run, or only on some runs."""
    CERTAIN = "certain"
    POSSIBLE = "possible"

    def weaken(self, possible: bool) -> Reach:
        return Reach.POSSIBLE if possible else self


@dataclass(frozen=True, slots=True)
class Remote:
    """Another machine code runs on: ``kind`` is "ssh" (a host), "container"
    (a container, or one made from an image), "android" (a device through
    adb) or "wsl" (a distribution of the Windows Subsystem for Linux, whose
    view of the Windows drives is not known); ``target`` names it (the host,
    the container or image, the device serial, the distribution), None when
    the default one is meant."""
    kind: str
    target: str | None = None

    def describe(self) -> str:
        what = {"ssh": "the SSH host", "container": "the container", "android": "the Android device",
                "wsl": "the WSL distribution"}[self.kind]
        if self.target is None:
            return {"ssh": "an SSH host", "container": "a container",
                    "android": "the connected Android device", "wsl": "the default WSL distribution"}[self.kind]
        return f"{what} {self.target}"


@dataclass(frozen=True, slots=True)
class Span:
    """Character offsets in the analyzed source."""
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class Effect:
    """``action`` applied to ``target``.

    ``content`` is the data written, sent or shown; for CHANGE_METADATA,
    the new permission mode when known (``777``, ``o+w``). ``created`` says what a
    CREATE makes (a file or a directory), so later commands can rely on it.
    ``before`` is what the target was just before this effect, as seen
    through the evidence *and* every earlier change in the same command
    (``None`` when unknown). Rules use it, never the evidence source directly.
    ``found`` is, for a SEARCH, the paths the evidence says the pattern
    matched: their later use depends on the files present when it runs.
    ``original`` is what the evidence says the target was before the command
    started; ``None`` when unknown or when an earlier part of the same
    command already changed it (then it is not the user's file any more).
    ``clobbers`` marks a WRITE that creates its target when missing and
    replaces it whole when present (``>``, ``Set-Content``); a write that
    needs an existing target (``Clear-Content``) or refuses to replace one
    does not clobber.
    ``script`` marks what a script the command wrote would do when run
    (``echo 'rm -rf /' > a.sh``): its findings carry ``script: true``, and
    ``script_path`` names that script (as the machine it is on writes it:
    a remote script's path is the one there).
    ``remote`` marks what runs on another machine (``ssh HOST CMD``,
    ``docker exec C CMD``, ``adb shell CMD``): its findings carry
    ``remote_run: true`` and say where; no evidence was used for it.
    ``read_before`` marks a WRITE to a file the same command read before the
    write took hold, possibly (``cat f; cp g f``): its content was seen.
    """
    action: Action
    target: Target
    content: Value | None = None
    recursive: bool | None = False     # None: may or may not be recursive (unknown options)
    created: FileKind | None = None
    reach: Reach = Reach.CERTAIN
    command: str | None = None
    span: Span | None = None
    before: FileKind | None = None
    found: tuple[Target, ...] = ()
    force: bool | None = False         # deletion: errors ignored (rm -f); None when unknown
    original: FileKind | None = None
    clobbers: bool = True
    script: bool = False
    script_path: str | None = None
    read_before: bool = False
    remote: Remote | None = None
    # CREATE of a link (ln -s, mklink /J, New-Item -ItemType SymbolicLink): what it points to.
    # Paths under the link then name paths under it (State.links).
    link: Any = None
    # WRITE of an archive's entries by a command that does not refuse entries leaving the
    # target (tar -P, unzip -:, cpio -i): they may land anywhere (file.write.unresolved-extraction).
    extraction: bool = False
    # WRITE by a formatter (black, gofmt, prettier --write): the files change, the code does
    # the same: what is known of their content still holds.
    keeps_meaning: bool = False

    def describe(self) -> str:
        text = f"{self.action.value} {self.target.describe()}"
        if self.link is not None:
            text += f" -> {self.link.describe()}"
        if self.recursive:
            text += " (recursive)"
        elif self.recursive is None:
            text += " (maybe recursive)"
        if self.content is not None:
            text += f" <- {self.content.describe()!r}"
        if self.reach is Reach.POSSIBLE:
            text += " [possible]"
        if self.script:
            text += f" [script {self.script_path}]" if self.script_path else " [script]"
        if self.remote is not None:
            text += f" [remote: {self.remote.describe()}]"
        if self.extraction:
            text += " [entries may leave it]"
        if self.keeps_meaning:
            text += " [formatted]"
        return text
