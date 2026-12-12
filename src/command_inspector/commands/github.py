"""The GitHub CLI, ``gh``: what each command does on GitHub or to gh's own
settings, judged by the github.* rules.

Every command is one of (``GitHubTarget.kind``):

- remote.read: reads from GitHub (``pr view``, ``issue list``, ``run watch``,
  ``search``, ``api`` GET);
- remote.change: changes something on GitHub (``pr create``, ``issue
  comment``, ``workflow run``, ``api`` POST);
- remote.destructive: deletes on GitHub, or overwrites (``repo delete``,
  ``release delete``, ``pr merge --delete-branch``, ``repo sync --force``,
  ``api -X DELETE``);
- config.read / config.change: gh's own settings (``config get``, ``alias
  set``, ``repo set-default``);
- config.sensitive-read: credentials (``auth token``, ``auth status -t``);
- config.sensitive-change: credentials and access (``auth login``,
  ``secret set``, ``ssh-key add``, ``repo deploy-key add``) and settings
  that run programs (``config set editor``, ``alias set --shell``).

Files the command reads (``--body-file``, ``release upload``, ``gist
create``, ``api --input``) and writes (``repo clone``, ``run download -D``)
are file effects. ``pr checkout`` switches the local branch. Options are not
checked one by one: what a command does is decided by its name and a few
options."""
from __future__ import annotations

from ..core.effects import Action, Effect, Reach
from ..core.state import Status
from ..core.targets import GitHubTarget, RepoTarget, UnknownReason, UnknownTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, information, unmodeled_options, unresolved_options
from .packages import _package

R, C, D = "remote.read", "remote.change", "remote.destructive"
CR, CC, SR, SC = "config.read", "config.change", "config.sensitive-read", "config.sensitive-change"

_COMMANDS: dict[str, dict[str, str]] = {
    "pr": {**dict.fromkeys(("list", "view", "diff", "checks", "status", "checkout"), R),
           **dict.fromkeys(("create", "edit", "comment", "review", "ready", "close", "reopen", "lock", "unlock",
                            "update-branch", "merge", "revert"), C)},
    "issue": {**dict.fromkeys(("list", "view", "status"), R),
              **dict.fromkeys(("create", "edit", "comment", "close", "reopen", "pin", "unpin", "lock", "unlock",
                               "develop", "transfer"), C),
              "delete": D},
    "repo": {**dict.fromkeys(("list", "view", "clone", "gitignore", "license"), R),
             **dict.fromkeys(("create", "edit", "fork", "rename", "sync", "archive", "unarchive"), C),
             "delete": D, "set-default": CC, "deploy-key": SC, "autolink": C},
    "release": {**dict.fromkeys(("list", "view", "download", "verify", "verify-asset"), R),
                **dict.fromkeys(("create", "edit", "upload"), C),
                "delete": D, "delete-asset": D},
    "run": {**dict.fromkeys(("list", "view", "watch", "download"), R), "rerun": C, "cancel": C, "delete": D},
    "workflow": {"list": R, "view": R, "run": C, "enable": C, "disable": C},
    "label": {"list": R, "create": C, "edit": C, "clone": C, "delete": D},
    "gist": {"list": R, "view": R, "clone": R, "create": C, "edit": C, "rename": C, "delete": D},
    "search": dict.fromkeys(("repos", "issues", "prs", "commits", "code"), R),
    "cache": {"list": R, "delete": D},
    "variable": {"list": R, "get": R, "set": C, "delete": D},
    "secret": {"list": R, "set": SC, "delete": SC},
    "ssh-key": {"list": R, "add": SC, "delete": SC},
    "gpg-key": {"list": R, "add": SC, "delete": SC},
    "ruleset": dict.fromkeys(("list", "view", "check"), R),
    "org": {"list": R},
    "codespace": {**dict.fromkeys(("list", "view", "logs", "code", "jupyter"), R),
                  **dict.fromkeys(("create", "edit", "stop", "rebuild", "ssh", "cp", "ports"), C),
                  "delete": D},
    "project": {**dict.fromkeys(("list", "view", "field-list", "item-list"), R),
                **dict.fromkeys(("create", "edit", "copy", "close", "link", "unlink", "mark-template",
                                 "field-create", "item-add", "item-create", "item-edit", "item-archive"), C),
                **dict.fromkeys(("delete", "field-delete", "item-delete"), D)},
    "attestation": dict.fromkeys(("verify", "download", "trusted-root"), R),
    "agent-task": {"list": R, "view": R, "create": C},
    "auth": {"status": CR, "token": SR, "git-credential": SR, "login": SC, "logout": SC, "refresh": SC,
             "setup-git": SC, "switch": CC},
    "config": {"get": CR, "list": CR, "set": CC, "clear-cache": CC},
    "alias": {"list": CR, "set": CC, "delete": CC, "import": CC},
    "extension": {"list": CR, "search": R, "browse": R, "install": CC, "upgrade": CC, "remove": CC,
                  "create": CC, "exec": CC},
}
# Commands without subcommands.
_SINGLE = {"status": R, "browse": R, "api": R}
_INFORMATION = {"help", "version", "completion", "preview", "--version"}
_COMMAND_ALIASES = {"cs": "codespace", "ext": "extension", "extensions": "extension", "co": "pr"}
_SUB_ALIASES = {"ls": "list", "new": "create", "rm": "delete"}
# Settings that run programs or carry traffic: changing one is a sensitive change.
_PROGRAM_SETTINGS = {"editor", "pager", "browser", "http_unix_socket"}

# Options that take a value (they differ a little from command to command;
# only operands depend on them).
_VALUED = {
    "-R", "--repo", "-h", "--host", "-b", "--body", "-F", "--body-file", "-t", "--title", "-B", "--base", "-H", "--head",
    "-a", "--assignee", "-l", "--label", "-m", "--milestone", "-p", "--project", "-L", "--limit", "-s", "--state",
    "-S", "--search", "-A", "--author", "-q", "--jq", "--template", "--json", "-n", "--notes", "--notes-file",
    "--target", "-D", "--dir", "-O", "--output", "--pattern", "--hostname", "-X", "--method", "-f",
    "--raw-field", "--field", "--input", "--header", "--cache", "-r", "--reviewer", "-e", "--env", "-o", "--org",
    "-k", "--key", "--visibility", "-d", "--description", "--homepage", "--source", "--remote", "--branch",
    "--scopes", "--git-protocol", "--env-file", "-v", "--repos", "-c", "--color", "--subject", "--ref", "--name",
    "--job", "-j", "--user", "-u", "--app", "-w", "--workflow", "-g", "--gist", "--clobber-asset", "--title-file",
}


# Short options that are switches in these commands.
_SWITCHES = {("pr", "merge"): {"-d", "-m", "-r", "-s"}, ("pr", "close"): {"-d"}, ("pr", "view"): {"-w", "-c"},
             ("issue", "view"): {"-w", "-c"}, ("repo", "view"): {"-w"}, ("run", "view"): {"-v", "-w"},
             ("repo", "set-default"): {"-v", "-u"}, ("auth", "status"): {"-t", "-a"}, ("alias", "set"): {"-s"}}


def _split(args: tuple[Arg, ...], switches: frozenset[str] | set[str] = frozenset()) \
        -> tuple[list[Arg], dict[str, list[Arg | None]]]:
    """Operands, and options with their values (``--x=v``, ``--x v``)."""
    operands: list[Arg] = []
    options: dict[str, list[Arg | None]] = {}
    index = 0
    valued = _VALUED - switches
    while index < len(args):
        arg = args[index]
        word = arg.known
        if word == "--":
            operands.extend(args[index + 1:])
            break
        if word is not None and word.startswith("-") and word != "-":
            name, equals, value = word.partition("=")
            if equals and name.startswith("--"):
                options.setdefault(name, []).append(Arg(Text.literal(value)))
            elif name in valued and index + 1 < len(args):
                index += 1
                options.setdefault(name, []).append(args[index])
            else:
                options.setdefault(name, []).append(None)
        else:
            operands.append(arg)
        index += 1
    return operands, options


def _values(options: dict[str, list[Arg | None]], *names: str) -> list[Arg]:
    return [v for name in names for v in options.get(name, []) if v is not None]


class GitHub:
    names = frozenset({"gh"})

    def run(self, call: Invocation) -> CommandResult:
        return _Run(call).run()


class WindowsGitHub(GitHub):
    platform = "windows"


class _Run:
    def __init__(self, call: Invocation):
        self.call = call
        self.result = CommandResult(status=Status.UNKNOWN, stdout=Value.opaque(TextKind.ANY, "output of gh"),
                                    stderr=Value.opaque(TextKind.ANY, "errors of gh"))
        self.repository: Text | None = None

    def add(self, *effects: Effect) -> None:
        self.result.effects.extend(effects)

    def github(self, kind: str, detail: str, *, reach: Reach = Reach.CERTAIN) -> None:
        action = Action.REPOSITORY if kind.startswith("remote.") else \
            Action.READ if kind in (CR, SR) else Action.CONFIGURE
        self.add(Effect(action, GitHubTarget("gh", kind, detail, self.repository), reach=reach))

    def reads(self, values: list[Arg], *, at: bool = False) -> None:
        """Files read: ``-`` is the input; with ``at``, only ``@FILE`` values."""
        for value in values:
            text = value.text
            if at:
                known = value.known
                if known is None or not known.startswith("@") or known == "@-":
                    continue
                text = Text.literal(known[1:])
            elif value.known == "-":
                continue
            self.add(Effect(Action.READ, self.call.paths.target(text)))

    def writes(self, values: list[Arg], action: Action = Action.CREATE) -> None:
        for value in values:
            content = Value.opaque(TextKind.ANY, "files from GitHub") if action is Action.WRITE else None
            self.add(Effect(action, self.call.paths.target(value.text), content) if content is not None
                     else Effect(action, self.call.paths.target(value.text)))

    def run(self) -> CommandResult:
        call = self.call
        args = call.args
        if not args or any(a.known == "--help" for a in args):
            return information(call)
        first = args[0]
        if first.known is None:
            self.add(unresolved_options(call, [first], "the command"))
            return self.result
        name = _COMMAND_ALIASES.get(first.known, first.known)
        rest = args[1:]
        if first.known == "co":                              # gh's own alias: pr checkout
            rest = (Arg(Text.literal("checkout")), *rest)
        # -h is --help, but --hostname in auth and config.
        if name in _INFORMATION or (name not in ("auth", "config") and any(a.known == "-h" for a in rest)):
            return information(call)
        if name in _SINGLE:
            operands, options = _split(rest)
            self.repository = (_values(options, "-R", "--repo") or [None])[-1]
            self.repository = self.repository.text if self.repository is not None else None
            return self.api(operands, options) if name == "api" else self.done(_SINGLE[name], name, operands)
        table = _COMMANDS.get(name)
        if table is None:
            # An extension or an alias the user set: code that is not known.
            self.add(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.CODE_UNAVAILABLE, f"gh {first.known}: an extension or alias"), reach=Reach.POSSIBLE))
            return self.result
        if not rest or (rest[0].known or "x").startswith("-"):
            return information(call)                          # gh pr: its usage
        if rest[0].known is None:
            self.add(unresolved_options(call, [rest[0]], "the subcommand"))
            return self.result
        sub = _SUB_ALIASES.get(rest[0].known, rest[0].known)
        if sub not in table:
            return unmodeled_options(call, [f"subcommand {name} {rest[0].known}"])
        operands, options = _split(rest[1:], _SWITCHES.get((name, sub), set()))
        repository = (_values(options, "-R", "--repo") or [None])[-1]
        self.repository = repository.text if repository is not None else None
        kind = self.adjust(name, sub, table[sub], operands, options)
        self.files(name, sub, operands, options)
        return self.done(kind, f"{name} {sub}", operands)

    def done(self, kind: str, command: str, operands: list[Arg]) -> CommandResult:
        shown = " ".join(a.describe() for a in operands[:2])
        self.github(kind, f"{command} {shown}".strip())
        return self.result

    def adjust(self, name: str, sub: str, kind: str, operands: list[Arg], options: dict) -> str:
        """Options that make a command more (or less) than its name says."""
        has = options.__contains__
        if name == "pr" and sub in ("merge", "close") and (has("-d") or has("--delete-branch")):
            return D
        if name == "repo" and sub == "sync" and has("--force"):
            return D
        if name == "repo" and sub == "deploy-key":
            action = operands[0].known if operands else None
            return R if action in ("list", "ls") else D if action in ("delete", "rm") else SC
        if name == "repo" and sub == "autolink":
            action = operands[0].known if operands else None
            return R if action in ("list", "ls", "view") else D if action in ("delete", "rm") else C
        if name == "repo" and sub == "set-default" and (has("-v") or has("--view")):
            return CR
        if name == "auth" and sub == "status" and (has("-t") or has("--show-token")):
            return SR
        if name == "config":
            key = operands[0].known if operands else None
            if sub == "get" and (key is None or "token" in key):
                return SR
            if sub == "set" and (key is None or key in _PROGRAM_SETTINGS or "token" in key):
                return SC
        if name == "alias" and sub == "set":
            expansion = operands[1].known if len(operands) > 1 else None
            if has("-s") or has("--shell") or expansion is None or expansion.startswith("!"):
                return SC                                     # runs shell code from now on
        if name == "alias" and sub == "import":
            return SC                                         # may hold shell aliases
        if name == "extension" and sub in ("install", "upgrade"):
            self.add(_package("package-install", "gh extensions", operands, "every gh extension"))
        if name == "extension" and sub == "remove":
            self.add(_package("package-uninstall", "gh extensions", operands))
        if name == "extension" and sub == "exec":
            what = operands[0].describe() if operands else "an extension"
            self.add(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE, f"gh extension {what}")))
        if name == "codespace" and sub == "ports":
            action = operands[0].known if operands else None
            return R if action is None or action in ("list", "ls") else C
        return kind

    def files(self, name: str, sub: str, operands: list[Arg], options: dict) -> None:
        if name in ("pr", "issue"):
            self.reads(_values(options, "-F", "--body-file"))
        elif name == "release" and sub in ("create", "edit"):
            self.reads(_values(options, "-F", "--notes-file"))
        if name == "release" and sub in ("create", "upload"):
            files = operands[1:]
            self.reads([Arg(Text.literal(f.known.split("#", 1)[0])) if f.known is not None else f for f in files])
        elif name == "gist" and sub == "create":
            self.reads(operands)
        elif name in ("ssh-key", "gpg-key") and sub == "add":
            self.reads(operands[:1])
        elif name == "repo" and sub == "deploy-key" and operands and operands[0].known == "add":
            self.reads(operands[1:2])
        elif name == "secret" and sub == "set":
            self.reads(_values(options, "-f", "--env-file"))
        elif name == "workflow" and sub == "run":
            self.reads(_values(options, "-F", "--field"), at=True)
        if name in ("release", "run") and sub == "download":
            self.writes(_values(options, "-D", "--dir"))
            self.writes([v for v in _values(options, "-O", "--output") if v.known != "-"], Action.WRITE)
        if name in ("repo", "gist") and sub == "clone" and operands:
            if len(operands) > 1:
                self.writes([operands[1]])
            elif operands[0].known is not None:
                folder = operands[0].known.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1].removesuffix(".git")
                self.writes([Arg(Text.literal(folder))])
        if name == "repo" and sub == "fork" and ("--clone" in options):
            known = operands[0].known if operands else None
            if known:
                self.writes([Arg(Text.literal(known.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")))])
        if name == "pr" and sub == "checkout":
            what = operands[0].describe() if operands else "a pull request"
            self.add(Effect(Action.REPOSITORY, RepoTarget("gh", "status-change", f"pr checkout {what}",
                                                          self.call.cwd)))

    def api(self, operands: list[Arg], options: dict) -> CommandResult:
        """``gh api ENDPOINT``: GET unless fields or --input are given
        (POST), or -X names the method. A GraphQL query is a read unless it
        holds a mutation."""
        endpoint = operands[0] if operands else None
        fields = _values(options, "-f", "--raw-field", "-F", "--field")
        self.reads(_values(options, "--input"))
        self.reads(_values(options, "-F", "--field"), at=True)
        methods = _values(options, "-X", "--method")
        detail = f"api {endpoint.describe() if endpoint is not None else ''}".strip()
        if methods:
            method = methods[-1].known.upper() if methods[-1].known is not None else None
            method = method or ("GET" if method == "" else None)     # an empty method is Go's default, GET
        else:
            method = "POST" if fields or "--input" in options else "GET"
        if method is None:
            self.github(D, f"{detail} (method {methods[-1].describe()})", reach=Reach.POSSIBLE)
            return self.result
        if method in ("GET", "HEAD"):
            self.github(R, f"{method} {detail}")
        elif method == "DELETE":
            self.github(D, f"DELETE {detail}")
        elif endpoint is not None and endpoint.known == "graphql" and method == "POST":
            query = next((f for f in fields if (f.known or "").startswith("query=") or f.known is None), None)
            text = query.known if query is not None else None
            if text is not None and "mutation" not in text.casefold():
                self.github(R, f"graphql query {detail}")
            elif "--input" in options and query is None:
                self.github(C, f"graphql {detail}", reach=Reach.POSSIBLE)
            else:
                self.github(C, f"graphql mutation {detail}", reach=Reach.CERTAIN if text else Reach.POSSIBLE)
        else:
            self.github(C, f"{method} {detail}")
        return self.result
