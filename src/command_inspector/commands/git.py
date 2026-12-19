"""git: the v1 model (legacy ``git/semantics.py``) as effects.

Leading options come first (``-C DIR``, ``-c key=value``, ``--git-dir``,
``--exec-path=DIR``), then the subcommand. What each subcommand does to the
repository is a ``RepoTarget`` effect (commit, push, force-push,
destructive, status-change); settings it changes or reads are
``GitConfigTarget`` effects; the rules (``rules/git.py``) judge them with
the policy. Contacts with a remote whose address is written in the command
are network effects: ``git clone`` is a download, the others carry only a
secret in the address (credentials.send). Files a subcommand names
(``clone`` into DIR, ``config --file F``, ``rm F``, ``--output F``) are file
effects. Code it runs (``rebase --exec``, ``bisect run``, ``submodule
foreach``, an alias ``!cmd`` set with ``-c``) is analyzed.

Read-only subcommands (status, log, diff, show, add, branch, grep, ...) are
quiet. The repository's own state is never consulted: whether a checkout
names a branch or a file is decided by the words and by the evidence.
"""
from __future__ import annotations

import shlex

from ..core.effects import Action, Effect, Reach
from ..core.evidence import FileKind, Stat
from ..core.network import remote, split_once, url
from ..core.paths import FsPath
from ..core.state import Status
from ..core.targets import (CredentialTarget, GitConfigTarget, RepoTarget, UnknownReason, UnknownTarget)
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import (CodeRun, CommandResult, Invocation, argv_run, broken, information, unmodeled_options,
                   unresolved_options)
from .network import _Request
from .options import OptionSpec, Parsed, parse

_GLOBAL_VALUED = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source",
                  "--super-prefix", "--list-cmds"}
_GLOBAL_FLAGS = {"-p", "--paginate", "-P", "--no-pager", "--bare", "--no-replace-objects", "--no-lazy-fetch",
                 "--no-optional-locks", "--no-advice", "--literal-pathspecs", "--glob-pathspecs",
                 "--noglob-pathspecs", "--icase-pathspecs"}
_GLOBAL_INFO = {"--version", "-v", "--help", "-h", "--html-path", "--man-path", "--info-path", "--exec-path"}

# Subcommands that change nothing a rule reports (v1's quiet list and more).
_QUIET = frozenset("""
add stage status log diff show grep ls-files ls-tree cat-file rev-parse rev-list merge-base check-ignore check-attr
check-ref-format check-mailmap describe shortlog blame annotate show-ref for-each-ref name-rev var version help
count-objects fsck whatchanged range-diff diff-tree diff-files diff-index show-branch verify-commit verify-tag
verify-pack mv tag notes maintenance sparse-checkout restore hash-object mktree commit-tree write-tree read-tree
cherry merge-tree difftool mergetool column interpret-trailers get-tar-commit-id patch-id repack pack-refs
rerere unpack-objects index-pack fsmonitor--daemon whatchanged symbolic-ref
""".split())
# Quiet subcommands that do not look at a repository.
_NO_REPOSITORY = {"help", "version", "check-ref-format", "column", "interpret-trailers", "get-tar-commit-id",
                  "patch-id", "mktree", "fsmonitor--daemon"}
# Read-only subcommands that write a file named by --output (diff, log, show) or -o.
_OUTPUT = {"diff", "log", "show", "range-diff", "diff-tree", "diff-files", "diff-index", "whatchanged"}

_COMMIT = OptionSpec.of(
    "apsnevqzio", "mFCct", long_flags=(
        "--all", "--patch", "--interactive", "--signoff", "--no-signoff", "--no-verify", "--verify", "--allow-empty",
        "--allow-empty-message", "--amend", "--no-edit", "--edit", "--include", "--only", "--quiet", "--verbose",
        "--null", "--dry-run", "--short", "--branch", "--porcelain", "--long", "--status", "--no-status",
        "--no-post-rewrite", "--reset-author", "--pathspec-file-nul", "--no-gpg-sign", "--no-trailer"),
    long_valued=("--message", "--file", "--reuse-message", "--reedit-message", "--author", "--date", "--fixup",
                 "--squash", "--cleanup", "--template", "--pathspec-from-file", "--trailer"),
    long_optional=("--untracked-files", "--gpg-sign"), short_optional="uS", gnu=False)
_COMMIT_ALIASES = {"-m": "--message", "-F": "--file", "-t": "--template", "-n": "--no-verify"}
_PUSH = OptionSpec.of(
    "ndfuqv46", "o", long_flags=(
        "--all", "--branches", "--mirror", "--tags", "--follow-tags", "--no-follow-tags", "--atomic", "--no-atomic",
        "--dry-run", "--porcelain", "--delete", "--prune", "--no-prune", "--force", "--no-force",
        "--no-force-with-lease", "--force-if-includes", "--no-force-if-includes", "--set-upstream", "--no-verify",
        "--verify", "--thin", "--no-thin", "--progress", "--no-progress", "--quiet", "--verbose", "--ipv4",
        "--ipv6", "--no-signed", "--no-recurse-submodules", "--help"),
    long_valued=("--repo", "--receive-pack", "--exec", "--push-option"),
    long_optional=("--force-with-lease", "--signed", "--recurse-submodules"), gnu=False)
_CLONE = OptionSpec.of(
    "lsqvn46", "obujc", long_flags=(
        "--local", "--no-local", "--no-hardlinks", "--shared", "--dissociate", "--quiet", "--verbose", "--progress",
        "--no-checkout", "--bare", "--mirror", "--sparse", "--single-branch", "--no-single-branch", "--tags",
        "--no-tags", "--recursive", "--no-recurse-submodules", "--shallow-submodules", "--no-shallow-submodules",
        "--remote-submodules", "--no-remote-submodules", "--also-filter-submodules", "--reject-shallow",
        "--no-reject-shallow", "--ipv4", "--ipv6", "--help"),
    long_valued=("--origin", "--branch", "--revision", "--upload-pack", "--template", "--reference",
                 "--reference-if-able", "--separate-git-dir", "--depth", "--shallow-since", "--shallow-exclude",
                 "--filter", "--jobs", "--config", "--server-option", "--bundle-uri", "--ref-format"),
    long_optional=("--recurse-submodules",), gnu=False)
_CLONE_ALIASES = {"-u": "--upload-pack", "-c": "--config", "-b": "--branch", "-o": "--origin"}
_RESET = OptionSpec.of("qpN", "", long_flags=(
    "--hard", "--soft", "--mixed", "--keep", "--merge", "--quiet", "--no-quiet", "--patch", "--intent-to-add",
    "--no-recurse-submodules", "--refresh", "--no-refresh", "--pathspec-file-nul", "--help"),
    long_valued=("--pathspec-from-file",), long_optional=("--recurse-submodules",), gnu=False)
_CHECKOUT = OptionSpec.of("qftlmp", "bB", long_flags=(
    "--quiet", "--progress", "--no-progress", "--force", "--ours", "--theirs", "--no-track", "--guess", "--no-guess",
    "--detach", "--ignore-skip-worktree-bits", "--merge", "--patch", "--ignore-other-worktrees", "--overwrite-ignore",
    "--no-overwrite-ignore", "--no-recurse-submodules", "--overlay", "--no-overlay", "--pathspec-file-nul", "--help"),
    long_valued=("--orphan", "--conflict", "--pathspec-from-file"),
    long_optional=("--track", "--recurse-submodules"), gnu=False)
_SWITCH = OptionSpec.of("dfmqt", "cC", long_flags=(
    "--detach", "--guess", "--no-guess", "--force", "--discard-changes", "--merge", "--quiet", "--progress",
    "--no-progress", "--no-track", "--ignore-other-worktrees", "--no-recurse-submodules", "--help"),
    long_valued=("--create", "--force-create", "--orphan", "--conflict"),
    long_optional=("--track", "--recurse-submodules"), gnu=False)
_RM = OptionSpec.of("fnrq", "", long_flags=(
    "--force", "--dry-run", "--quiet", "--cached", "--ignore-unmatch", "--sparse", "--pathspec-file-nul", "--help"),
    long_valued=("--pathspec-from-file",), gnu=False)
_CONFIG_VALUED = {"--file", "-f", "--blob", "--type", "--default", "--comment", "--value", "--url"}
_CONFIG_FLAGS = {"--global", "--system", "--local", "--worktree", "--show-origin", "--show-scope", "--includes",
                 "--no-includes", "--null", "-z", "--name-only", "--fixed-value", "--all", "--append", "--bool",
                 "--int", "--bool-or-int", "--path", "--expiry-date", "--no-type", "--regexp", "--show-names",
                 "--no-show-names"}
_CONFIG_READS = {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l", "--get-color",
                 "--get-colorbool"}
_CONFIG_WRITES = {"--add", "--replace-all", "--unset", "--unset-all", "--rename-section", "--remove-section",
                  "--edit", "-e"}
_CONFIG_ACTIONS = {"list", "get", "set", "unset", "rename-section", "remove-section", "edit"}
_STASH_QUIET = {"list", "show", "create", "store"}
_STASH_CHANGE = {"push", "save", "pop", "apply", "branch"}
_FILTERS = ("--env-filter", "--tree-filter", "--index-filter", "--parent-filter", "--msg-filter",
            "--commit-filter", "--tag-name-filter")


def _output(call: Invocation, text: str) -> Value:
    return Value.opaque(TextKind.ANY, f"output of {call.name} {text}")


class Git:
    names = frozenset({"git"})

    def run(self, call: Invocation) -> CommandResult:
        return _Run(call).run()


class WindowsGit(Git):
    """Git for Windows."""
    platform = "windows"


class _Run:
    def __init__(self, call: Invocation):
        self.call = call
        self.directory: Text | None = None
        self.result = CommandResult(status=Status.UNKNOWN, stdout=_output(call, "status"),
                                    stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"))
        self.aliases: dict[str, Text] = {}

    # Helpers -----------------------------------------------------------------------------------
    @property
    def repository(self) -> Text:
        return self.directory if self.directory is not None else self.call.cwd

    def at(self, text: Text) -> Text:
        """A path written for the repository directory (``-C DIR``)."""
        known = text.known
        if self.directory is None or (known is not None and (known.startswith(("/", "\\", "~"))
                                                             or (len(known) > 1 and known[1] == ":"))):
            return text
        separator = "\\" if self.call.paths.style.value == "windows" else "/"
        return self.directory + Text.literal(separator) + text

    def target(self, text: Text):  # type: ignore[no-untyped-def]
        return self.call.paths.target(self.at(text))

    def add(self, *effects: Effect) -> None:
        self.result.effects.extend(effects)

    def repo(self, operation: str, detail: str, *, remote_name: Text | None = None,
             reach: Reach = Reach.CERTAIN) -> None:
        self.add(Effect(Action.REPOSITORY, RepoTarget("git", operation, detail, self.repository, remote_name),
                        reach=reach))

    def setting(self, key: Text | None, scope: str, value: Text | None = None) -> None:
        """A setting changed; a secret written in its value is exposed."""
        self.add(Effect(Action.CONFIGURE, GitConfigTarget("git", key, scope)))
        if value is not None:
            self.exposed(value)

    def exposed(self, value: Text) -> None:
        paths = self.call.paths
        endpoint = url(value, default_scheme=None) if "://" in "".join(
            s for s in value.segments if isinstance(s, str)) else None
        if paths.secret(value) or (endpoint is not None and endpoint.password == "visible"):  # type: ignore[attr-defined]
            self.add(Effect(Action.AUTHENTICATE, CredentialTarget("git", "argument", True)))

    def contact(self, address: Arg | None, *, download: bool = False) -> bool:
        """A remote address written in the command (a URL or ``host:path``):
        a clone downloads from it; other contacts only carry what secret
        the address holds. False when the operand is no address (``origin``,
        a local path)."""
        if address is None:
            return False
        text = address.text
        written = "".join(s for s in text.segments if isinstance(s, str))
        if "://" in written:
            if written.casefold().startswith("file://"):
                return False
            endpoint = url(text, default_scheme=None)
        else:
            endpoint = remote(text, windows=self.call.paths.style.value == "windows")
        if endpoint is None:
            return False
        self.add(*_Request().effects(self.call, text, endpoint, saved=download, counted=download))
        return True

    def unknown(self, *options: str) -> CommandResult:
        return unmodeled_options(self.call, list(options))

    def code(self, value: Arg, *, certain: bool = False) -> None:
        if value.known is not None:
            self.result.runs.append(CodeRun(value.known, certain=certain))
        else:
            self.add(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE,
                                                          f"git runs {value.describe()}")))

    # Leading options --------------------------------------------------------------------------
    def run(self) -> CommandResult:
        call = self.call
        args = list(call.args)
        exec_path: Text | None = None
        index = 0
        while index < len(args):
            arg = args[index]
            word = arg.known
            if word is None:
                if arg.spread or not (arg.text.segments and isinstance(arg.text.segments[0], str)
                                      and arg.text.segments[0] and not arg.text.segments[0].startswith("-")):
                    # git $X: a subcommand or an option, unknown.
                    self.add(unresolved_options(call, [arg], "the subcommand"))
                    self.result.stdout = _output(call, arg.describe())
                    return self.result
                self.add(unresolved_options(call, [arg], "the subcommand"))
                return self.result
            if not word.startswith("-"):
                break
            name, equals, attached = word.partition("=")
            if word in _GLOBAL_INFO:
                return information(call)
            if name == "--exec-path" and equals:
                exec_path = Text.literal(attached)
            elif name in _GLOBAL_VALUED:
                if equals and name.startswith("--"):
                    value = Arg(Text.literal(attached))
                elif index + 1 < len(args):
                    index += 1
                    value = args[index]
                else:
                    return broken(call, f"option {name} needs a value")
                self.leading(name, value)
            elif word.startswith(("-C", "-c")) and len(word) > 2:
                self.leading(word[:2], Arg(Text.literal(word[2:])))     # v1: -C/dir, -ckey=value
            elif word not in _GLOBAL_FLAGS:
                return self.unknown(name)
            index += 1
        if index >= len(args):
            return information(call)          # git alone prints its usage
        if exec_path is None and "GIT_EXEC_PATH" in call.env:
            env = call.env["GIT_EXEC_PATH"].single
            exec_path = env if env is not None else Text.opaque(TextKind.ANY, "GIT_EXEC_PATH")
        sub = args[index]
        if exec_path is not None:
            self.add(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.CODE_UNAVAILABLE, f"git {sub.describe()} with the programs of --exec-path "
                                                f"{exec_path.describe()}")))
        return self.subcommand(sub, tuple(args[index + 1:]), depth=0)

    def leading(self, name: str, value: Arg) -> None:
        if name == "-C":
            if value.known != "":
                self.directory = value.text if self.directory is None else self.at(value.text)
                # Working in a folder reads it, as cd does.
                self.add(Effect(Action.READ, self.call.paths.target(self.directory)))
        elif name in ("--git-dir", "--work-tree"):
            if value.known != "":
                self.add(Effect(Action.READ, self.target(value.text)))
        elif name == "-c":
            parts = split_once(value.text, "=")
            if parts is None:
                key = value.text if value.known is not None else None
                self.setting(key, "invocation")
            else:
                key, setting = parts
                self.setting(key if key.known is not None else None, "invocation", setting)
                if key.known is not None and key.known.casefold().startswith("alias."):
                    self.aliases[key.known[len("alias."):].casefold()] = setting
        elif name == "--config-env":
            parts = split_once(value.text, "=")
            key = parts[0] if parts is not None and parts[0].known is not None else None
            self.setting(key, "invocation")

    # Subcommands ------------------------------------------------------------------------------
    def subcommand(self, sub: Arg, args: tuple[Arg, ...], *, depth: int) -> CommandResult:
        name = sub.known
        if name is None:
            self.add(unresolved_options(self.call, [sub], "the subcommand"))
            return self.result
        if not name:
            return broken(self.call, "'' is not a git command")
        alias = self.aliases.get(name.casefold())
        if alias is not None and depth == 0:
            return self.alias(alias, args)
        if any(a.known in ("--help", "-h") for a in args[:1]):
            return information(self.call)
        method = getattr(self, "sub_" + name.replace("-", "_"), None)
        if method is not None:
            return method(args)
        if name in _QUIET:
            return self.quiet(name, args)
        return self.unknown(f"subcommand {name}")

    def alias(self, value: Text, args: tuple[Arg, ...]) -> CommandResult:
        """An alias set with ``-c alias.NAME=...``: ``!code`` runs in a shell
        with the arguments after it; otherwise its words replace the name."""
        known = value.known
        if known is None:
            self.add(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE,
                                                          f"git alias {value.describe()}")))
            return self.result
        if known.startswith("!"):
            values = tuple(Value.opaque(TextKind.ANY, "arguments") if a.spread else Value.of(a.text) for a in args)
            self.result.runs.append(CodeRun(known[1:] + ' "$@"', language="bash", positional=values))
            return self.result
        try:
            words = shlex.split(known)
        except ValueError:
            return broken(self.call, "bad alias")
        if not words:
            return broken(self.call, "empty alias")
        expanded = tuple(Arg(Text.literal(w)) for w in words[1:]) + args
        return self.subcommand(Arg(Text.literal(words[0])), expanded, depth=1)

    def quiet(self, name: str, args: tuple[Arg, ...]) -> CommandResult:
        """Read-only subcommands; the files they are told to write are still written.
        Those that look at the repository read its folder (-C DIR has: see leading)."""
        self.result.stdout = _output(self.call, name)
        if self.directory is None and name not in _NO_REPOSITORY:
            self.add(Effect(Action.READ, self.call.paths.target(self.call.cwd)))
        if name in _OUTPUT:
            for index, arg in enumerate(args):
                if arg.known is not None and arg.known.startswith("--output="):
                    self.add(Effect(Action.WRITE, self.target(Text.literal(arg.known[len("--output="):])),
                                    _output(self.call, name)))
                elif arg.known == "--output" and index + 1 < len(args):
                    self.add(Effect(Action.WRITE, self.target(args[index + 1].text), _output(self.call, name)))
        if name == "grep":
            for arg in args:
                known = arg.known or ""
                pager = known[2:] if known.startswith("-O") and len(known) > 2 else \
                    known.partition("=")[2] if known.startswith("--open-files-in-pager=") else None
                if pager:
                    self.code(Arg(Text.literal(pager)), certain=False)
        if name == "symbolic-ref":
            operands = [a for a in args if not (a.known or "").startswith("-")]
            if len(operands) >= 2 and not any(a.known in ("-d", "--delete") for a in args):
                self.repo("status-change", "symbolic-ref " + operands[0].describe())
        return self.result

    def sub_branch(self, args: tuple[Arg, ...]) -> CommandResult:
        """Quiet, except for forced deletion or overwrite of a branch."""
        letters: set[str] = set()
        skip = False
        for arg in args:
            known = arg.known or ""
            if skip:
                skip = False
                continue
            if known == "--":
                break
            if known.startswith("--"):
                letters |= {"--delete": {"d"}, "--force": {"f"}}.get(known, set())
            elif known.startswith("-") and len(known) > 1:
                for letter in known[1:]:
                    if letter == "u":
                        skip = len(known) == 2
                        break
                    letters.add(letter)
        forced = "D" in letters or "M" in letters or "C" in letters or "f" in letters
        if forced:
            words = " ".join(a.describe() for a in args)
            self.repo("destructive", f"branch {words}")
        self.result.stdout = _output(self.call, "branch")
        return self.result

    def sub_config(self, args: tuple[Arg, ...]) -> CommandResult:
        call = self.call
        action: str | None = None
        flags: set[str] = set()
        valued: dict[str, Arg] = {}
        operands: list[Arg] = []
        index = 0
        while index < len(args):
            arg = args[index]
            index += 1
            word = arg.known
            if word is None or operands or not word.startswith("-") or word == "-":
                if word in _CONFIG_ACTIONS and action is None and not operands and not flags & (
                        _CONFIG_READS | _CONFIG_WRITES):
                    action = word
                    continue
                operands.append(arg)
                continue
            if word == "--":
                operands.extend(args[index:])
                break
            name, equals, attached = word.partition("=")
            if name in _CONFIG_VALUED:
                if equals:
                    valued[name] = Arg(Text.literal(attached))
                elif index < len(args):
                    valued[name] = args[index]
                    index += 1
                else:
                    return broken(call, f"option {name} needs a value")
            elif name in ("--type",):
                pass
            elif word in _CONFIG_FLAGS or word in _CONFIG_READS or word in _CONFIG_WRITES:
                flags.add(word)
            elif name == "--help" or word == "-h":
                return information(call)
            else:
                return self.unknown(name)
        sections = action in ("rename-section", "remove-section") or bool(
            flags & {"--rename-section", "--remove-section", "--get-regexp", "--regexp", "--list", "-l"})
        if operands and not sections and operands[0].known is not None and "." not in operands[0].known.strip("."):
            return broken(call, f"key does not contain a section: {operands[0].known}")
        file = valued.get("--file") or valued.get("-f")
        scope = "file" if file is not None else "system" if "--system" in flags else \
            "global" if "--global" in flags else "worktree" if "--worktree" in flags else "local"
        reads = flags & _CONFIG_READS
        writes = flags & _CONFIG_WRITES
        names_only = "--name-only" in flags
        if action in ("list",) or reads & {"--list", "-l"}:
            if not names_only:
                self.add(Effect(Action.READ, GitConfigTarget("git", None, scope, every=True)))
            self.file_read(file)
            self.result.stdout = _output(call, "config")
            return self.result
        if reads & {"--get-color", "--get-colorbool"}:
            return self.result
        regexp = "--get-regexp" in reads or (action == "get" and "--regexp" in flags)
        reading = bool(reads) or action == "get" or "--blob" in valued or (
            action is None and not writes and len(operands) == 1)
        if reading:
            if not operands:
                return broken(call, "missing the setting's name")
            if not names_only:
                key = operands[0].text if operands[0].known is not None else None
                self.add(Effect(Action.READ, GitConfigTarget("git", key, scope, pattern=regexp)))
            self.file_read(file)
            self.result.stdout = _output(call, "config")
            return self.result
        if action == "edit" or writes & {"--edit", "-e"}:
            self.setting(None, scope)
        elif not operands:
            return broken(call, "missing the setting's name")
        else:
            key = operands[0].text if operands[0].known is not None else None
            setting = operands[1].text if len(operands) > 1 else None
            if setting is None and (action == "set" or writes & {"--add", "--replace-all"} or (
                    action is None and not writes)):
                return broken(call, "missing the setting's value")
            self.setting(key, scope, setting)
            if writes & {"--rename-section"} or action == "rename-section":
                if len(operands) > 1:
                    self.setting(operands[1].text if operands[1].known is not None else None, scope)
        if file is not None and file.known != "-":
            self.add(Effect(Action.WRITE, self.target(file.text), Value.opaque(TextKind.ANY, "Git settings")))
        return self.result

    def file_read(self, file: Arg | None) -> None:
        if file is not None and file.known != "-":
            self.add(Effect(Action.READ, self.target(file.text)))

    def sub_clone(self, args: tuple[Arg, ...]) -> CommandResult:
        parsed = parse(args, _CLONE)
        if parsed.unknown:
            return self.unknown(*parsed.unknown)
        parsed = _aliases(parsed, _CLONE_ALIASES)
        if parsed.has("--help"):
            return information(self.call)
        if not parsed.operands:
            return broken(self.call, "You must specify a repository to clone.")
        if len(parsed.operands) > 2:
            return broken(self.call, "Too many arguments.")
        source = parsed.operands[0]
        bare = parsed.has("--bare", "--mirror")
        destination = parsed.operands[1].text if len(parsed.operands) == 2 else _humanish(source.text, bare)
        downloaded = self.contact(source, download=True)
        if not downloaded:
            self.add(Effect(Action.READ, self.target(_local(source.text)), recursive=True))
            for command in _values(parsed, "--upload-pack"):
                self.code(command, certain=True)
        for bundle in _values(parsed, "--bundle-uri"):
            self.contact(bundle, download=True)
        for setting in _values(parsed, "--config"):
            parts = split_once(setting.text, "=")
            key = parts[0] if parts is not None and parts[0].known is not None else None
            self.setting(key, "local", parts[1] if parts is not None else None)
        for template in _values(parsed, "--template"):
            self.add(Effect(Action.READ, self.target(template.text), recursive=True))
        content = Value.opaque(TextKind.ANY, f"the repository {source.describe()}")
        self.add(Effect(Action.WRITE, self.target(destination), content, recursive=True))
        for directory in _values(parsed, "--separate-git-dir"):
            self.add(Effect(Action.WRITE, self.target(directory.text), content, recursive=True))
        self.result.stdout = _output(self.call, "clone")
        return self.result

    def sub_push(self, args: tuple[Arg, ...]) -> CommandResult:
        parsed = parse(args, _PUSH)
        if parsed.unknown:
            return self.unknown(*parsed.unknown)
        if parsed.has("--help"):
            return information(self.call)
        if parsed.has("--dry-run", "-n"):
            return self.result
        operands = list(parsed.operands)
        destination = operands[0] if operands else parsed.value("--repo")
        refs = operands[1:]
        force = _forced(args)
        reasons = []
        if force:
            reasons.append("--force")
        if parsed.has("--force-with-lease") and not parsed.has("--no-force-with-lease"):
            reasons.append("--force-with-lease")
        for option in ("--delete", "-d", "--mirror", "--prune"):
            if parsed.has(option):
                reasons.append(option)
        for ref in refs:
            if ref.known is not None and ref.known.startswith(("+", ":")):
                reasons.append(ref.known)
        where = destination.text if destination is not None else None
        detail = "push" + "".join(f" {r}" for r in reasons)
        self.repo("force-push" if reasons else "push", detail, remote_name=where)
        self.contact(destination)
        return self.result

    def sub_commit(self, args: tuple[Arg, ...]) -> CommandResult:
        parsed = parse(args, _COMMIT)
        if parsed.unknown:
            return self.unknown(*parsed.unknown)
        parsed = _aliases(parsed, _COMMIT_ALIASES)
        if parsed.has("--dry-run", "--short", "--porcelain", "--long"):
            self.result.stdout = _output(self.call, "commit --dry-run")
            return self.result
        for option in ("--file", "--template", "--pathspec-from-file"):
            for value in _values(parsed, option):
                if value.known != "-":
                    self.add(Effect(Action.READ, self.target(value.text)))
        self.repo("commit", "commit --amend" if parsed.has("--amend") else "commit")
        return self.result

    def _commits(self, name: str, args: tuple[Arg, ...]) -> CommandResult:
        words = {a.known for a in args}
        if words & {"--abort", "--quit", "--skip", "--continue"} or words & {"-n", "--no-commit"}:
            self.repo("status-change", name + " " + " ".join(sorted(w for w in words if w and w.startswith("-"))))
        else:
            self.repo("commit", name)
        return self.result

    def sub_revert(self, args: tuple[Arg, ...]) -> CommandResult:
        return self._commits("revert", args)

    def sub_cherry_pick(self, args: tuple[Arg, ...]) -> CommandResult:
        return self._commits("cherry-pick", args)

    def sub_am(self, args: tuple[Arg, ...]) -> CommandResult:
        return self._commits("am", args)

    def sub_reset(self, args: tuple[Arg, ...]) -> CommandResult:
        parsed = parse(args, _RESET)
        if parsed.unknown:
            return self.unknown(*parsed.unknown)
        if parsed.has("--help"):
            return information(self.call)
        if parsed.has("--hard"):
            self.repo("destructive", "reset --hard" + "".join(f" {o.describe()}" for o in parsed.operands))
            return self.result
        if parsed.has("--patch", "-p") or "--" in {a.known for a in args}:
            return self.result               # unstages paths
        operands = parsed.operands
        if len(operands) != 1 or operands[0].known == "HEAD" or self.is_path(operands[0]):
            return self.result               # nothing, or paths: the index only
        mode = next((m for m in ("--soft", "--mixed", "--keep", "--merge") if parsed.has(m)), None)
        self.repo("status-change", "reset" + (f" {mode}" if mode else "") + f" {operands[0].describe()}")
        return self.result

    def is_path(self, arg: Arg) -> bool:
        """Whether a checkout/reset operand names a file: ``.``, a glob, or a
        path the evidence shows."""
        if arg.known in (".", ".."):
            return True
        if arg.text.has_glob:
            return True
        if arg.known is None:
            return False
        target = self.target(arg.text)
        path = getattr(target, "path", None)
        if not isinstance(path, FsPath):
            return False
        info = self.call.fs.stat(path)
        return isinstance(info, Stat) and info.kind in (FileKind.FILE, FileKind.DIRECTORY, FileKind.OTHER)

    def sub_checkout(self, args: tuple[Arg, ...]) -> CommandResult:
        parsed = parse(args, _CHECKOUT)
        if parsed.unknown:
            return self.unknown(*parsed.unknown)
        if parsed.has("--help"):
            return information(self.call)
        new = parsed.value("-b", "-B", "--orphan")
        force = parsed.has("-f", "--force")
        if parsed.has("-B"):
            self.repo("destructive", f"checkout -B {parsed.value('-B').describe()}")  # type: ignore[union-attr]
            return self.result
        if new is not None or parsed.has("--detach"):
            detail = f"checkout {new.describe()}" if new is not None else "checkout --detach"
            self.repo("destructive" if force else "status-change", detail + (" --force" if force else ""))
            return self.result
        operands = parsed.operands
        if "--" in {a.known for a in args} or parsed.has("--pathspec-from-file") or len(operands) != 1 \
                or self.is_path(operands[0]):
            return self.result               # files from the index or a commit (no finding)
        branch = operands[0].describe()
        if force:
            self.repo("destructive", f"checkout --force {branch}")
        else:
            self.repo("status-change", f"checkout {branch}")
        return self.result

    def sub_switch(self, args: tuple[Arg, ...]) -> CommandResult:
        parsed = parse(args, _SWITCH)
        if parsed.unknown:
            return self.unknown(*parsed.unknown)
        if parsed.has("--help"):
            return information(self.call)
        new = parsed.value("-c", "--create", "-C", "--force-create", "--orphan")
        branch = new if new is not None else (parsed.operands[0] if parsed.operands else None)
        if branch is None and not parsed.has("--detach", "-d"):
            return broken(self.call, "missing branch or commit argument")
        shown = branch.describe() if branch is not None else "--detach"
        if parsed.has("-C", "--force-create"):
            self.repo("destructive", f"switch --force-create {shown}")
        elif parsed.has("-f", "--force", "--discard-changes"):
            self.repo("destructive", f"switch --discard-changes {shown}")
        else:
            self.repo("status-change", f"switch {shown}")
        return self.result

    def sub_stash(self, args: tuple[Arg, ...]) -> CommandResult:
        first = args[0].known if args else "push"
        if first is None:
            self.add(unresolved_options(self.call, [args[0]], "the stash subcommand"))
            return self.result
        if first.startswith("-"):
            first = "push"
        if first in ("drop", "clear"):
            self.repo("destructive", "stash " + first)
        elif first in _STASH_CHANGE:
            self.repo("status-change", "stash " + first)
        elif first not in _STASH_QUIET:
            return self.unknown(f"stash {first}")
        self.result.stdout = _output(self.call, "stash")
        return self.result

    def sub_clean(self, args: tuple[Arg, ...]) -> CommandResult:
        letters: set[str] = set()
        skip = False
        for arg in args:
            known = arg.known or ""
            if skip:
                skip = False
                continue
            if known == "--":
                break
            long = {"--dry-run": "n", "--force": "f", "--interactive": "i", "--quiet": "q"}
            if known in long:
                letters.add(long[known])
            elif known in ("-e", "--exclude"):
                skip = True
            elif known.startswith("--exclude="):
                pass
            elif known.startswith("-") and not known.startswith("--"):
                for letter in known[1:]:
                    if letter == "e":
                        break
                    letters.add(letter)
            elif known.startswith("--"):
                return self.unknown(known.split("=")[0])
        if "n" in letters:
            self.result.stdout = _output(self.call, "clean --dry-run")
            return self.result
        shown = "clean " + " ".join(a.describe() for a in args)
        # Without -f, clean.requireForce (true by default) makes git refuse.
        certain = "f" in letters
        self.repo("destructive", shown.strip(), reach=Reach.CERTAIN if certain else Reach.POSSIBLE)
        return self.result

    def sub_remote(self, args: tuple[Arg, ...]) -> CommandResult:
        words = [a for a in args if not ((a.known or "").startswith("-"))]
        operation = args[0].known if args else None
        if not args or operation in ("-v", "--verbose", "show", "get-url", "prune", "update"):
            self.result.stdout = _output(self.call, "remote")
            return self.result
        if operation is None:
            self.add(unresolved_options(self.call, [args[0]], "the remote subcommand"))
            return self.result
        rest = words[1:]
        options = {a.known for a in args[1:] if (a.known or "").startswith("-")}
        if operation == "add":
            names = [a for a in _skip_valued(args[1:], {"-t", "-m", "--track", "--master", "--mirror"})]
            if len(names) < 2:
                return broken(self.call, "usage: git remote add <name> <url>")
            self.setting(_key("remote", names[0], "url"), "local", names[1].text)
            if options & {"-f", "--fetch"}:
                self.contact(names[1])
        elif operation == "set-url":
            if len(rest) < 2:
                return broken(self.call, "usage: git remote set-url <name> <newurl>")
            self.setting(_key("remote", rest[0], "pushurl" if "--push" in options else "url"), "local",
                         rest[1].text)
        elif operation in ("rename", "remove", "rm", "set-head", "set-branches"):
            if not rest:
                return broken(self.call, f"usage: git remote {operation} <name>")
            self.setting(_key("remote", rest[0], None), "local")
        else:
            return self.unknown(f"remote {operation}")
        return self.result

    def sub_fetch(self, args: tuple[Arg, ...]) -> CommandResult:
        self.contact(_first_operand(args))
        self.result.stdout = _output(self.call, "fetch")
        return self.result

    def sub_pull(self, args: tuple[Arg, ...]) -> CommandResult:
        self.repo("status-change", "pull")
        self.contact(_first_operand(args))
        return self.result

    def sub_ls_remote(self, args: tuple[Arg, ...]) -> CommandResult:
        # The remote's address and the credentials Git keeps for it are looked up.
        self.add(Effect(Action.READ, CredentialTarget("git ls-remote", "the credentials Git keeps for the remote",
                                                      False)))
        self.contact(_first_operand(args))
        self.result.stdout = _output(self.call, "ls-remote")
        return self.result

    def sub_credential(self, args: tuple[Arg, ...]) -> CommandResult:
        operation = args[0].known if args else None
        if operation == "fill":
            self.add(Effect(Action.READ, CredentialTarget("git credential", "the credential helper", False)))
            self.result.stdout = Value.opaque(TextKind.ANY, "a credential")
        elif operation in ("approve", "reject"):
            self.setting(Text.literal("credential"), "store")
        elif operation == "capability":
            pass
        else:
            return broken(self.call, "usage: git credential (fill|approve|reject)")
        return self.result

    def sub_merge(self, args: tuple[Arg, ...]) -> CommandResult:
        self.repo("status-change", "merge " + " ".join(a.describe() for a in args))
        return self.result

    def sub_difftool(self, args: tuple[Arg, ...]) -> CommandResult:
        """``-x CMD``/``--extcmd=CMD`` runs CMD in a shell for each changed
        file, with the two versions' temporary files after it (none may have
        changed: possible). A diff tool otherwise (``-t meld``) only shows."""
        for index, arg in enumerate(args):
            known = arg.known
            command = None
            if known in ("-x", "--extcmd") and index + 1 < len(args):
                command = args[index + 1]
            elif known is not None and known.startswith("--extcmd="):
                command = Arg(Text.literal(known[len("--extcmd="):]))
            elif known is not None and known.startswith("-x") and len(known) > 2:
                command = Arg(Text.literal(known[2:]))
            elif known is None and (arg.text.segments[:1] and isinstance(arg.text.segments[0], str)
                                    and arg.text.segments[0].startswith("--extcmd=")):
                command = Arg(Text.opaque(TextKind.ANY, "the --extcmd command"))
            if command is None:
                continue
            if command.known is None:
                self.code(command)
                continue
            files = (Value.opaque(TextKind.ANY, "a temporary file of the old version"),
                     Value.opaque(TextKind.ANY, "a temporary file of the new version"))
            self.result.runs.append(CodeRun(command.known + ' "$1" "$2"', language="bash", positional=files,
                                            certain=False))
        return self.quiet("difftool", args)

    def sub_rebase(self, args: tuple[Arg, ...]) -> CommandResult:
        for index, arg in enumerate(args):
            known = arg.known or ""
            if known in ("-x", "--exec") and index + 1 < len(args):
                self.code(args[index + 1])
            elif known.startswith("--exec="):
                self.code(Arg(Text.literal(known[len("--exec="):])))
            elif known.startswith("-x") and len(known) > 2:
                self.code(Arg(Text.literal(known[2:])))
        self.repo("status-change", "rebase " + " ".join(a.describe() for a in args))
        return self.result

    def sub_apply(self, args: tuple[Arg, ...]) -> CommandResult:
        words = {a.known for a in args}
        if words & {"--check", "--stat", "--numstat", "--summary"} and "--apply" not in words:
            self.result.stdout = _output(self.call, "apply")
            return self.result
        self.repo("status-change", "apply")
        return self.result

    def sub_bisect(self, args: tuple[Arg, ...]) -> CommandResult:
        operation = args[0].known if args else None
        if operation == "run":
            if len(args) < 2:
                return broken(self.call, "bisect run needs a command")
            from dataclasses import replace
            self.result.runs.append(replace(argv_run(args[1:]), certain=False))
        if operation in ("log", "visualize", "view", "terms", "help"):
            return self.result
        self.repo("status-change", "bisect " + (args[0].describe() if args else ""))
        return self.result

    def sub_filter_branch(self, args: tuple[Arg, ...]) -> CommandResult:
        for index, arg in enumerate(args):
            if arg.known in _FILTERS and index + 1 < len(args):
                self.code(args[index + 1])
        self.repo("destructive", "filter-branch rewrites history")
        return self.result

    def sub_filter_repo(self, args: tuple[Arg, ...]) -> CommandResult:
        if any(a.known in ("--analyze", "--dry-run") for a in args):
            return self.result
        self.repo("destructive", "filter-repo rewrites history")
        return self.result

    def sub_reflog(self, args: tuple[Arg, ...]) -> CommandResult:
        operation = args[0].known if args else None
        if operation in ("expire", "delete") and not any(a.known in ("-n", "--dry-run") for a in args):
            self.repo("destructive", f"reflog {operation}")
        self.result.stdout = _output(self.call, "reflog")
        return self.result

    def sub_gc(self, args: tuple[Arg, ...]) -> CommandResult:
        for arg in args:
            if arg.known in ("--prune=now", "--prune=all"):
                self.repo("destructive", f"gc {arg.known}")
        return self.result

    def sub_prune(self, args: tuple[Arg, ...]) -> CommandResult:
        if not any(a.known in ("-n", "--dry-run") for a in args):
            self.repo("destructive", "prune")
        return self.result

    def sub_update_ref(self, args: tuple[Arg, ...]) -> CommandResult:
        if any(a.known == "-d" for a in args):
            self.repo("destructive", "update-ref -d " + " ".join(a.describe() for a in args if a.known != "-d"))
        else:
            self.repo("status-change", "update-ref " + " ".join(a.describe() for a in args))
        return self.result

    def sub_worktree(self, args: tuple[Arg, ...]) -> CommandResult:
        operation = args[0].known if args else None
        operands = [a for a in _skip_valued(args[1:], {"-b", "-B", "--reason"})]
        force = any(a.known in ("-f", "--force") for a in args)
        if operation == "add" and operands:
            self.add(Effect(Action.WRITE, self.target(operands[0].text),
                            Value.opaque(TextKind.ANY, "a working tree"), recursive=True))
        elif operation == "remove" and operands:
            self.add(Effect(Action.DELETE, self.target(operands[0].text), recursive=True))
            if force:
                self.repo("destructive", f"worktree remove --force {operands[0].describe()}")
        return self.result

    def sub_submodule(self, args: tuple[Arg, ...]) -> CommandResult:
        words = [a for a in args if not (a.known or "").startswith("-")]
        operation = words[0].known if words else "status"
        if operation == "foreach":
            command = " ".join(a.known or "" for a in words[1:])
            if all(a.known is not None for a in words[1:]) and command:
                self.result.runs.append(CodeRun(command, certain=False))
            else:
                self.add(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE,
                                                              "git submodule foreach")))
        elif operation == "add" and len(words) > 1:
            if not self.contact(words[1], download=True):
                self.add(Effect(Action.READ, self.target(words[1].text), recursive=True))
        elif operation == "set-url" and len(words) > 2:
            self.setting(_key("submodule", words[1], "url"), "local", words[2].text)
        elif operation not in ("status", "summary"):
            self.repo("status-change", f"submodule {operation}")
        return self.result

    def sub_init(self, args: tuple[Arg, ...]) -> CommandResult:
        """The repository folder is the operand, else the current (or -C)
        folder: it is created when named, and Git creates ``.git`` in it
        (the folder itself is the repository with --bare; --separate-git-dir
        names it). A CREATE, so ``git init`` in the workspace is quiet while
        ``git -C /etc init`` is a write in /etc."""
        operands = _skip_valued(args, {"--template", "--separate-git-dir", "-b", "--initial-branch",
                                       "--object-format", "--ref-format", "--shared"})
        words = [a.known for a in args]
        separator = "\\" if self.call.paths.style.value == "windows" else "/"
        folder = self.at(operands[0].text) if operands else self.repository
        if operands:
            self.add(Effect(Action.CREATE, self.call.paths.target(folder), created=FileKind.DIRECTORY))
        separate = next((args[i + 1].text for i, w in enumerate(words[:-1]) if w == "--separate-git-dir"),
                        next((Text.literal(w.split("=", 1)[1]) for w in words
                              if w is not None and w.startswith("--separate-git-dir=")), None))
        if separate is not None:
            git_dir = self.at(separate)
        elif "--bare" in words:
            git_dir = folder
        else:
            git_dir = folder + Text.literal(separator + ".git")
        if git_dir is not folder:
            self.add(Effect(Action.CREATE, self.call.paths.target(git_dir), created=FileKind.DIRECTORY))
        return self.result

    def sub_rm(self, args: tuple[Arg, ...]) -> CommandResult:
        parsed = parse(args, _RM)
        if parsed.unknown:
            return self.unknown(*parsed.unknown)
        if parsed.has("--help"):
            return information(self.call)
        if not parsed.operands and not parsed.has("--pathspec-from-file"):
            return broken(self.call, "No pathspec was given. Which files should I remove?")
        if parsed.has("--cached", "-n", "--dry-run"):
            return self.result
        for operand in parsed.operands:
            self.add(Effect(Action.DELETE, self.target(operand.text), recursive=parsed.has("-r")))
        return self.result

    def sub_archive(self, args: tuple[Arg, ...]) -> CommandResult:
        return self._writes(args, ("-o", "--output"), "archive", recursive=False)

    def sub_format_patch(self, args: tuple[Arg, ...]) -> CommandResult:
        return self._writes(args, ("-o", "--output-directory"), "format-patch", recursive=True)

    def sub_bundle(self, args: tuple[Arg, ...]) -> CommandResult:
        if len(args) >= 2 and args[0].known == "create":
            self.add(Effect(Action.WRITE, self.target(args[1].text), _output(self.call, "bundle")))
        return self.result

    def _writes(self, args: tuple[Arg, ...], options: tuple[str, ...], name: str, *, recursive: bool) -> CommandResult:
        for index, arg in enumerate(args):
            known = arg.known or ""
            value = None
            if known in options and index + 1 < len(args):
                value = args[index + 1].text
            elif "=" in known and known.split("=", 1)[0] in options:
                value = Text.literal(known.split("=", 1)[1])
            if value is not None:
                self.add(Effect(Action.WRITE, self.target(value), _output(self.call, name), recursive=recursive))
        self.result.stdout = _output(self.call, name)
        return self.result


# Helpers ---------------------------------------------------------------------------------------

def _aliases(parsed: Parsed, aliases: dict[str, str]) -> Parsed:
    options: dict = {}
    for name, values in parsed.options.items():
        options.setdefault(aliases.get(name, name), []).extend(values)
    parsed.options = options
    return parsed


def _values(parsed: Parsed, name: str) -> list[Arg]:
    return [v for v in parsed.options.get(name, []) if v is not None]


def _forced(args: tuple[Arg, ...]) -> bool:
    """push: --force/-f, unless a later --no-force cancels it."""
    force = False
    for arg in args:
        known = arg.known or ""
        if known == "--":
            break
        if known == "--force":
            force = True
        elif known == "--no-force":
            force = False
        elif known.startswith("-") and not known.startswith("--") and "f" in known.split("o", 1)[0]:
            force = True
    return force


def _key(section: str, name: Arg, item: str | None) -> Text | None:
    if name.known is None:
        return None
    return Text.literal(f"{section}.{name.known}" + (f".{item}" if item else ""))


def _skip_valued(args: tuple[Arg, ...], valued: set[str]) -> list[Arg]:
    """The operands, skipping options and the values of ``valued`` options."""
    operands: list[Arg] = []
    skip = False
    for arg in args:
        known = arg.known
        if skip:
            skip = False
            continue
        if known is not None and known.startswith("-") and known != "-":
            skip = known in valued
            continue
        operands.append(arg)
    return operands


_FETCH_VALUED = {"--depth", "--deepen", "--shallow-since", "--shallow-exclude", "-j", "--jobs", "--upload-pack",
                 "-o", "--server-option", "--negotiation-tip", "--refmap", "--filter", "--recurse-submodules-default",
                 "--submodule-prefix", "-s", "--strategy", "-X", "--strategy-option", "--cleanup", "--log",
                 "--gpg-sign", "--receive-pack"}


def _first_operand(args: tuple[Arg, ...]) -> Arg | None:
    operands = _skip_valued(args, _FETCH_VALUED)
    return operands[0] if operands else None


def _local(text: Text) -> Text:
    known = text.known
    if known is not None and known.casefold().startswith("file://"):
        return Text.literal(known[len("file://"):] or "/")
    return text


def _humanish(source: Text, bare: bool) -> Text:
    """The directory ``git clone URL`` makes: the address's last part
    without ``.git`` (``.git`` added for --bare and --mirror)."""
    known = source.known
    if known is None:
        return Text.opaque(TextKind.NONEMPTY, "the repository's name")
    path = known.rstrip("/\\")
    if "://" in path:
        path = path.split("://", 1)[1]
        path = path.split("/", 1)[1] if "/" in path else ""
    elif ":" in path and not (len(path) > 1 and path[1] == ":"):
        path = path.split(":", 1)[1]
    name = path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if name.endswith(".bundle"):
        name = name[:-len(".bundle")]
    if name.endswith(".git"):
        name = name[:-len(".git")]
    if not name or name in (".", ".."):
        return Text.opaque(TextKind.NONEMPTY, "the repository's name")
    return Text.literal(name + ".git" if bare else name)
