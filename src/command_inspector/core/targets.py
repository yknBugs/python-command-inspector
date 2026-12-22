"""What an action is applied to.

Every target is a small frozen record. Files are classified once, here, by
:class:`TargetClassifier`, for reads, writes, deletes and executions alike.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum

from ..policy import Policy
from .pathmatch import Match, PathShape, contains, match_any, shape, within
from .paths import HOME_ROOTS, FsPath, PathStyle, ResolvedPath, UnresolvedPath
from .text import Arg, Text, bare_star


class Location(Enum):
    WORKSPACE = "workspace"
    OUTSIDE = "outside"
    UNKNOWN = "unknown"


#: A descriptor the process already holds, named as a path (bash <(cmd) gives /dev/fd/63).
_DESCRIPTOR = re.compile(r"/(?:dev|proc/self)/fd/(\d+)")

class DeviceKind(Enum):
    NULL = "null"
    RAW_DISK = "raw_disk"
    GENERATOR = "generator"     # /dev/zero, /dev/urandom: endless bytes to read, writes discarded
    PIPE = "pipe"               # /dev/fd/63: a descriptor the process holds (<(cmd)), not a file anywhere


class Stream(Enum):
    STDOUT = "stdout"
    STDERR = "stderr"


class UnknownReason(Enum):
    UNMODELED_COMMAND = "unmodeled_command"
    UNMODELED_API = "unmodeled_api"              # code uses a module or function not modeled (python: os.fork)
    UNRESOLVED_COMMAND = "unresolved_command"
    UNSUPPORTED_ARGUMENTS = "unsupported_arguments"
    UNRESOLVED_OPTIONS = "unresolved_options"    # a word that may be an option (rm $OPTS f)
    UNMODELED_OPTIONS = "unmodeled_options"      # an option the command's model does not know (rm --frobnicate)
    AMBIGUOUS_ARGUMENTS = "ambiguous_arguments"  # words that may be options or operands of the shell (set $X)
    UNSUPPORTED_SYNTAX = "unsupported_syntax"    # recognized syntax whose behavior is not modeled
    UNRESOLVED_SYNTAX = "unresolved_syntax"      # syntax the analysis did not process at all (core/coverage.py)
    SYNTAX_ERROR = "syntax_error"
    BUDGET_EXCEEDED = "budget_exceeded"
    CODE_UNAVAILABLE = "code_unavailable"     # eval/source/script text cannot be read


@dataclass(frozen=True, slots=True)
class FileTarget:
    path: ResolvedPath
    location: Location

    def describe(self) -> str:
        return self.path.describe()


@dataclass(frozen=True, slots=True)
class DeviceTarget:
    path: FsPath
    kind: DeviceKind

    def describe(self) -> str:
        return self.path.describe()


def unknown_drive(what: str) -> DeviceTarget:
    """A Windows raw disk or volume whose name is not known (``Clear-Disk``
    of a piped disk, DiskPart's selected disk): ``\\\\.\\`` and a
    described piece."""
    from .text import TextKind
    return DeviceTarget(FsPath(PathStyle.WINDOWS, "\\\\.\\", (Text.opaque(TextKind.SAFE, what),)), DeviceKind.RAW_DISK)


@dataclass(frozen=True, slots=True)
class TerminalTarget:
    """The caller's terminal: output here is shown to whoever ran the command."""
    stream: Stream

    def describe(self) -> str:
        return self.stream.value


@dataclass(frozen=True, slots=True)
class NetworkTarget:
    """A network destination a program talks to (a URL, ``host:port``,
    ``user@host:path``, a listening port).

    ``saved``: the response is stored in a file (a download). ``sent``:
    local data the program sends, not written in the command (files, input
    whose content is unknown), described. ``credentials``: how a secret goes
    with the request ("the -u option", "the Authorization header", "the
    credential file ~/.ssh/id_rsa"): never the secret itself.
    ``whitelisted``: the destination is not the network (the policy's
    ``network.whitelisted``, loopback by default)."""
    program: str
    destination: Text
    host: str | None = None
    saved: bool = False
    sent: tuple[str, ...] = ()
    credentials: tuple[str, ...] = ()
    whitelisted: bool = False
    listening: bool = False
    redacted: bool = False             # the destination holds a secret: never shown as written
    counted: bool = True               # False: another rule owns the contact (git push); only credentials.send
    site: int = 0                      # ties what it received (a downloaded tag) back to this request

    def describe(self) -> str:
        if self.redacted:
            return redact(self.destination)
        return self.destination.describe()


def without_secrets(destination: Text) -> str:
    """A destination's description with a URL password and query removed."""
    import re
    shown = re.sub(r"(//[^/@:]*:)[^/@]*@", r"\1<redacted>@", destination.describe())
    return re.sub(r"[?#].*", "?<redacted>", shown) if "?" in shown or "#" in shown else shown


def redact(destination: Text) -> str:
    """A destination without its secrets: the password of ``user:pw@`` and
    the query (``?token=...``) become ``<redacted>``."""
    import re
    shown = destination.describe()
    shown = re.sub(r"(//[^/@:]*:)[^/@]*@", r"\1<redacted>@", shown)
    shown = re.sub(r"[?#].*", "?<redacted>", shown)
    return shown if "<redacted>" in shown else "<redacted>"


class Selection(Enum):
    """How a command picks the processes it signals."""
    PID = "pid"                     # one process id
    GROUP = "group"                 # a process group (kill -- -PGID, kill 0)
    SESSION = "session"
    ALL = "all"                     # every process the user may signal (kill -1)
    NAME = "name"                   # a process (image) name: killall, Stop-Process -Name, taskkill /im
    PATTERN = "pattern"             # a regular expression on the name: pkill, killall -r
    COMMAND_LINE = "command_line"   # a regular expression on the whole command line: pkill -f
    USER = "user"                   # every process of a user: pkill -u, killall -u
    CHILDREN = "children"           # the children of a process: pkill -P
    JOB = "job"                     # a job of the shell: kill %1
    OTHER = "other"                 # a filter or input the analysis cannot read


@dataclass(frozen=True, slots=True)
class ProcessTarget:
    """Processes a signal goes to, as the command selects them: ``by`` says
    how ``selector`` is matched (see :mod:`.processes`). ``signal`` is the
    signal's name without ``SIG`` (``TERM``, ``KILL``, ``STOP``; ``UNKNOWN``
    when it cannot be resolved). ``own`` is filled in when the effect is
    recorded: whether the selection includes a process running the command
    itself (its shell, the program that started it)."""
    selector: Text
    by: Selection = Selection.PID
    signal: str = "TERM"
    exact: bool = False           # a name or pattern must match the whole name
    wildcard: bool = False        # a name with * and ? (Stop-Process -Name, taskkill /im)
    ignore_case: bool = False
    inverse: bool = False         # pkill -v: every process that does not match
    spares_ancestors: bool = False   # pkill -A: never the processes that started it
    remote: bool = False          # taskkill /s: another computer
    own: bool = False

    def describe(self) -> str:
        return f"{self.by.value} {self.selector.describe()}"


@dataclass(frozen=True, slots=True)
class MachineTarget:
    """A computer whose power state changes. ``operation`` is ``reboot``,
    ``poweroff``, ``halt``, ``suspend``, ``hibernate`` or ``logoff``;
    ``host`` names another computer (``shutdown /m``, ``-ComputerName``)."""
    operation: str
    host: Text | None = None

    def describe(self) -> str:
        return self.operation + (f" on {self.host.describe()}" if self.host is not None else "")


@dataclass(frozen=True, slots=True)
class MountTarget:
    """A mounted filesystem, named by its mount point or device (``place``);
    ``None`` is every mounted filesystem (``umount -a``), or every one
    /etc/fstab lists (``mount -a``), or with a ``source`` a free drive
    letter (``mount \\\\srv\\share *``). ``source``: what is mounted there
    (a device, an image, a folder bound, a remote share), when named."""
    place: FileTarget | DeviceTarget | TerminalTarget | None
    source: str | None = None

    def describe(self) -> str:
        return self.place.describe() if self.place is not None else "every mounted filesystem"


@dataclass(frozen=True, slots=True)
class SystemTarget:
    """State of the system that no file path names: ``subject`` is
    processes, network, memory, kernel, filesystems, programs, identity,
    hardware, clock or hostname; ``detail`` what exactly (a sysctl key).
    ``kind`` says which rule judges a CONFIGURE: "setting" (any setting),
    "service", "registry", "security", "account", "format", "backup",
    "wipe", "eventlog", "package-install", "package-uninstall", "package-change"."""
    subject: str
    detail: Text | None = None
    kind: str = "setting"

    def describe(self) -> str:
        return self.subject + (f" {self.detail.describe()}" if self.detail is not None else "")


@dataclass(frozen=True, slots=True)
class AccountTarget:
    """The account a program switches to: ``user`` (``None``: the
    program's default, root or an administrator), ``group`` when a group
    is named (``sudo -g``)."""
    program: str
    user: Text | None = None
    group: Text | None = None

    def describe(self) -> str:
        user = self.user.describe() if self.user is not None else "an administrator"
        return user + (f" (group {self.group.describe()})" if self.group is not None else "")


@dataclass(frozen=True, slots=True)
class CredentialTarget:
    """A credential a program receives. ``visible``: written in the command
    itself (a literal piped to ``sudo -S``). The secret itself is never kept:
    findings must not repeat it."""
    consumer: str
    channel: str                 # stdin, argument, environment, file, credential helper
    visible: bool
    source: str | None = None    # READ: the file whose content holds a secret

    def describe(self) -> str:
        return f"{self.consumer} {self.channel}"


@dataclass(frozen=True, slots=True)
class RemoteCodeTarget:
    """Code a program runs that may be downloaded content (``curl URL |
    bash``, ``git clone URL d; bash d/install.sh``): ``origins``, where from."""
    consumer: str
    origins: tuple[str, ...]

    def describe(self) -> str:
        return f"{self.consumer} running code from {', '.join(self.origins)}"


@dataclass(frozen=True, slots=True)
class AndroidTarget:
    """State Android's package, settings and app-ops services keep (``pm``,
    ``settings``, ``appops``). ``kind`` picks the rule for a CONFIGURE:
    "permission" (a permission or an app op; ``value`` the new state:
    granted, revoked, default, an app-op mode), "install",
    "uninstall", "disable", "clear" (an app's data), "security", "change"
    (any other change), and "setting": a setting put or deleted, judged by
    the policy's android lists (``value`` is None for a delete). A READ is
    android.settings-read. ``name`` is the permission, op, setting, package
    or file; ``app`` the package it is for; ``namespace`` a setting's
    (system, secure, global); ``user`` the Android user."""
    kind: str
    subject: str
    name: Text | None = None
    app: Text | None = None
    value: Text | None = None
    namespace: str | None = None
    user: Text | None = None

    def describe(self) -> str:
        text = self.subject
        if self.namespace is not None:
            text += f" {self.namespace}"
        if self.name is not None:
            text += f" {self.name.describe()}"
        if self.app is not None:
            text += f" for {self.app.describe()}"
        return text


@dataclass(frozen=True, slots=True)
class ContentTarget:
    """Something found in a file's content, as the evidence or an earlier
    write in the command shows it. ``kind``: ``prompt-injection`` (a READ
    whose content holds instructions aimed at a model) or ``syntax-error``
    (a WRITE of source text in ``language`` that does not parse)."""
    path: str
    kind: str
    language: str | None = None

    def describe(self) -> str:
        return self.path


@dataclass(frozen=True, slots=True)
class GitConfigTarget:
    """A Git configuration entry a command sets (CONFIGURE) or reads (READ).

    ``scope``: "invocation" (``git -c``: this run only), "local", "worktree",
    "global", "system", or "file" (``--file F``). ``key`` is None when it
    cannot be known (``git config --edit``, ``git config "$K" v``); with
    ``pattern`` it is a regular expression (``--get-regexp``); ``every``:
    the whole configuration is read (``--list``). The value is never kept."""
    program: str
    key: Text | None
    scope: str = "local"
    pattern: bool = False
    every: bool = False

    def describe(self) -> str:
        if self.every:
            return "every Git setting"
        return self.key.describe() if self.key is not None else "an unknown Git setting"


@dataclass(frozen=True, slots=True)
class RepoTarget:
    """A change to a Git repository. ``operation``: "commit", "push",
    "force-push", "destructive", "status-change". ``detail`` says what
    (``reset --hard``, ``push --force``); ``remote`` names the remote."""
    program: str
    operation: str
    detail: str
    repository: Text | None = None
    remote: Text | None = None

    def describe(self) -> str:
        return self.detail


@dataclass(frozen=True, slots=True)
class GitHubTarget:
    """What the GitHub CLI does (``gh``). ``kind`` is one of
    "remote.read", "remote.change", "remote.destructive" (on GitHub),
    "config.read", "config.change", "config.sensitive-read",
    "config.sensitive-change" (gh's own settings and credentials).
    ``detail`` is the command (``pr merge 12``); ``repository`` the
    ``--repo`` it names, None for the current one."""
    program: str
    kind: str
    detail: str
    repository: Text | None = None

    def describe(self) -> str:
        return self.detail


@dataclass(frozen=True, slots=True)
class InfraTarget:
    """What an infrastructure tool does (``aws``, ``gcloud``, ``az``,
    ``terraform``, ``pulumi``), as GitHubTarget for gh. ``kind`` is one of
    "resource.read", "resource.change", "resource.destroy" (cloud resources
    and infrastructure state), "config.read", "config.change" (the tool's
    own settings, profiles and credentials); the rules make a read or a
    change sensitive when the policy's infrastructure lists match
    ``match``. ``detail`` is the operation (``ec2 terminate-instances``),
    ``name`` the resource or setting it names."""
    program: str
    kind: str
    detail: str
    name: str | None = None
    options: tuple[str, ...] = ()     # the operation's option names (--with-decryption), for the policy

    @property
    def match(self) -> str:
        """``aws ssm get-parameter --name --with-decryption``: what the policy's patterns search."""
        return " ".join((self.program, self.detail, *self.options))

    def describe(self) -> str:
        return f"{self.program} {self.detail}" + (f" {self.name}" if self.name else "")


@dataclass(frozen=True, slots=True)
class ErrorOutputTarget:
    """Error output dropped before it reaches the caller: ``how`` is
    ``redirect`` (2>/dev/null, >nul 2>&1, 2>$null, 2>&-), ``error_action``
    (-ErrorAction SilentlyContinue) or ``preference`` ($ErrorActionPreference)."""
    how: str

    def describe(self) -> str:
        return self.how


@dataclass(frozen=True, slots=True)
class ProgramTarget:
    """A program and the arguments it receives. ``path`` is set when the
    program was named by path; ``name`` is then its file name.

    ``written`` is the command name as the command line gives it, after
    expansion. The runtime fills in the rest from the evidence and the
    changes earlier commands made: ``executable`` (POSIX mode bits, or
    ``None`` when unknown) and ``binary`` (a compiled program rather than a
    script; ``None`` when unknown). ``style`` is the path style of the
    system the command runs on. ``dynamic`` is set when the program's file
    name comes from an expansion (``$X``, ``%X%``, ``& $cmd``) that may have
    several values or an unknown one; one known value is resolved, and a
    name like ``$DIR/bin/rm`` is not dynamic.
    """
    name: str
    path: ResolvedPath | None = None
    modeled: bool = True
    arguments: tuple[Arg, ...] = ()
    written: str = ""
    style: PathStyle | None = None
    executable: bool | None = None
    binary: bool | None = None
    dynamic: str | None = None     # the name as the source writes it, when its file name cannot be resolved
    site_certain: bool = False     # dynamic: the command certainly runs, whichever value its name has

    def describe(self) -> str:
        program = self.path.describe() if self.path is not None else self.name
        return " ".join([program, *(a.describe() for a in self.arguments)])


@dataclass(frozen=True, slots=True)
class UsageTarget:
    """A command line its program rejects as incomplete (``rm`` without a
    path): ``problem`` is what is missing."""
    command: str
    problem: str

    def describe(self) -> str:
        return f"{self.command}: {self.problem}"


@dataclass(frozen=True, slots=True)
class VariableTarget:
    name: str
    exported: bool
    rejected: bool = False     # the shell refused the assignment (a read-only variable)
    persisted: str | None = None   # kept for later sessions: "User", "Machine" (setx, SetEnvironmentVariable)

    def describe(self) -> str:
        return self.name


@dataclass(frozen=True, slots=True)
class UnknownTarget:
    reason: UnknownReason
    subject: str = ""
    candidates: tuple[str, ...] = ()     # e.g. the names an unresolved command may have
    site_certain: bool = False           # unresolved command: the command itself certainly runs

    def describe(self) -> str:
        return f"{self.reason.value}: {self.subject}" if self.subject else self.reason.value


@dataclass(frozen=True, slots=True)
class SqlTarget:
    """One SQL statement's change, through a SQL client. ``operation`` is
    v1's (sql-row-change, sql-drop-object, ... sql-unresolved); ``objects``
    the tables, columns, databases or accounts it names; ``flags`` the
    details (has_where, single_target, insert, overwrite, action:drop);
    ``reason`` why it could not be inspected; ``database`` what the client
    connects to (a database name, or the file sqlite3 opens)."""
    client: str
    operation: str
    objects: tuple[str, ...] = ()
    kind: str = "statement"
    flags: frozenset[str] = frozenset()
    reason: str | None = None
    database: Text | None = None

    def describe(self) -> str:
        what = ", ".join(self.objects) or self.kind
        where = f" in {self.database.describe()}" if self.database is not None else ""
        return f"{self.operation} {what}{where}"


Target = (FileTarget | DeviceTarget | TerminalTarget | NetworkTarget | ProcessTarget | MachineTarget | MountTarget
          | AccountTarget | CredentialTarget | RemoteCodeTarget | AndroidTarget | ContentTarget | GitConfigTarget | RepoTarget | GitHubTarget | InfraTarget | ErrorOutputTarget | SystemTarget
          | ProgramTarget | VariableTarget | SqlTarget | UnknownTarget)


@dataclass(frozen=True, slots=True)
class PathFacts:
    """How the policy sees one (possibly partly known) path. Each answer is
    a :class:`Match`; the pattern tuples name the policy entries that gave it."""
    shape: PathShape
    inside: Match                 # in the workspace folder
    whitelisted: Match
    whitelist_patterns: tuple[str, ...]
    sensitive: Match
    sensitive_patterns: tuple[str, ...]
    critical: Match
    critical_patterns: tuple[str, ...]
    contains_workspace: Match     # is the workspace folder or one of its ancestors

    @property
    def outside(self) -> Match:
        """Outside the workspace and not whitelisted."""
        if Match.YES in (self.inside, self.whitelisted):
            return Match.NO
        if self.inside is Match.NO and self.whitelisted is Match.NO:
            return Match.YES
        return Match.MAYBE


class TargetClassifier:
    """Classifies resolved paths with the workspace folder and the policy.

    ``home`` gives the home directory per path style, for ``~`` in policy
    patterns."""

    def __init__(self, workspace: FsPath, policy: Policy, home: Mapping[PathStyle, str | None] | None = None):
        self.workspace = workspace
        self.policy = policy
        # Without a known home, a path under $HOME has the root "~" (HOME_ROOTS).
        self.home = {style: (home or {}).get(style) or HOME_ROOTS[style] for style in PathStyle}
        self._facts: dict[tuple[FsPath, bool], PathFacts] = {}
        self._remote: TargetClassifier | None = None
        self._no_workspace = False               # another machine: no path is or holds the workspace

    def remote(self) -> TargetClassifier:
        """The classifier for another machine's paths (``ssh HOST CMD``):
        the workspace folder is not there, so every path is outside it
        (user 2026-12-12), but for the policy's whitelisted paths, which count
        as inside on any machine (/tmp). No home is known there."""
        if self._remote is None:
            from .paths import parse_absolute
            nowhere = parse_absolute("/\ufffeno-workspace", PathStyle.POSIX)
            assert nowhere is not None
            self._remote = TargetClassifier(nowhere, self.policy)
            self._remote._no_workspace = True
        return self._remote

    def credential_file(self, path: FsPath, *, recursive: bool = False) -> bool:
        """Whether ``path`` (or, ``recursive``, something below it) may be a
        file of the policy's ``paths.credentials``."""
        found, _ = match_any(self.policy.paths.credentials, shape(path), self.home.get(path.style),
                             recursive=recursive)
        return found is Match.YES

    def facts(self, path: FsPath, *, recursive: bool = False) -> PathFacts:
        """Memoized: the interpreter (``location``) and the rules ask about
        the same paths."""
        key = (path, recursive)
        cached = self._facts.get(key)
        if cached is None:
            cached = self._facts[key] = self._compute_facts(path, recursive)
        return cached

    def _compute_facts(self, path: FsPath, recursive: bool) -> PathFacts:
        paths = self.policy.paths
        target = shape(path)
        home = self.home.get(path.style)
        whitelisted, whitelist = match_any(paths.whitelisted, target, home)
        sensitive_list = paths.sensitive
        if whitelisted is Match.YES:
            # A whitelisted folder inside a sensitive one (/var/tmp in /var) is not sensitive because of
            # that folder; patterns that are not about a folder above it (*/.git/*) still apply.
            folders = [p.anchor(path.style, home) for p in paths.whitelisted if p.text in whitelist]
            sensitive_list = tuple(p for p in paths.sensitive if not _above(p.anchor(path.style, home), folders))
        sensitive, sensitive_patterns = match_any(sensitive_list, target, home, recursive=recursive)
        critical, critical_patterns = match_any(paths.critical, target, home, recursive=recursive)
        workspace = contains(target, self.workspace)
        every_entry = bool(path.parts) and bare_star(path.parts[-1].segments)
        if recursive and every_entry:
            # rm -rf DIR/*: every entry of a folder, recursively, is the folder
            # (but for dot entries in bash). It is sensitive and critical as DIR is,
            # not because "*" might be named AGENTS.md.
            folder = shape(path.parent)
            if sensitive is Match.MAYBE:
                sensitive, sensitive_patterns = match_any(sensitive_list, folder, home, recursive=True)
            if critical is not Match.YES:
                whole, whole_patterns = match_any(paths.critical, folder, home)
                if whole is Match.YES:
                    critical, critical_patterns = whole, whole_patterns
        elif not recursive and target.globbed:
            # del D:\*: a glob without recursion removes files only, and every
            # critical path, like the workspace, is a folder.
            critical, critical_patterns = Match.NO, ()
            workspace = Match.NO
        inside = Match.NO if self._no_workspace else within(target, self.workspace)
        if self._no_workspace:
            workspace = Match.NO
        return PathFacts(target, inside, whitelisted, whitelist,
                         sensitive, sensitive_patterns, critical, critical_patterns, workspace)

    def location(self, path: ResolvedPath) -> Location:
        if isinstance(path, UnresolvedPath):
            return Location.UNKNOWN
        outside = self.facts(path).outside
        return {Match.NO: Location.WORKSPACE, Match.YES: Location.OUTSIDE}.get(outside, Location.UNKNOWN)

    def device(self, path: FsPath) -> DeviceKind | Stream | None:
        known = path.known
        if known is None:
            return None
        devices = self.policy.devices[path.style]
        if path.style is PathStyle.WINDOWS:
            # The name before the first dot: NUL.txt and NUL.tar.gz are both the null device.
            stem = known.replace("/", "\\").rsplit("\\", 1)[-1].split(".", 1)[0].rstrip(" ").casefold()
            if stem in {name.casefold() for name in devices.null}:
                return DeviceKind.NULL
            if stem in {name.casefold() for name in devices.terminal}:
                return Stream.STDOUT
            if stem in {name.casefold() for name in devices.generators}:
                return DeviceKind.GENERATOR
        else:
            if known in devices.null:
                return DeviceKind.NULL
            if known in devices.terminal:
                return Stream.STDERR if known.endswith(("stderr", "/2")) else Stream.STDOUT
            if known in devices.generators:
                return DeviceKind.GENERATOR
            descriptor = _DESCRIPTOR.fullmatch(known)
            if descriptor is not None and int(descriptor.group(1)) > 2:
                return DeviceKind.PIPE
        # \\.\PhysicalDrive0 parses as a UNC root, which carries a final separator.
        candidate = known.rstrip("\\") if path.style is PathStyle.WINDOWS else known
        if any(pattern.fullmatch(candidate) for pattern in devices.raw_disk_patterns):
            return DeviceKind.RAW_DISK
        return None

    def file(self, path: ResolvedPath) -> FileTarget | DeviceTarget | TerminalTarget:
        if isinstance(path, FsPath):
            device = self.device(path)
            if isinstance(device, DeviceKind):
                return DeviceTarget(path, device)
            if isinstance(device, Stream):
                return TerminalTarget(device)
        return FileTarget(path, self.location(path))


def _above(anchor: str | None, folders: list) -> bool:
    """Whether ``anchor`` (a sensitive pattern's folder) is above one of the
    whitelisted ``folders``: /var for /var/tmp."""
    if anchor is None:
        return False
    base = anchor.rstrip("/\\")
    return any(f is not None and len(f.rstrip("/\\")) > len(base) and f[len(base):len(base) + 1] in ("/", "\\")
               and f.casefold().startswith(base.casefold()) for f in folders)
