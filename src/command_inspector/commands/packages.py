"""Package managers and task runners: v1's ``misc/packages.py`` (pacman,
paru, conda, dotnet) and the task programs of ``misc/common.py`` (npm,
npx, pnpm, yarn, pip, pip3, twine, pytest, make).

- Installing is a CONFIGURE effect on a ``SystemTarget`` of kind
  ``package-install`` (system.package-install); removing, updating and
  changing configuration is ``package-change``.
- Publishing (``npm publish``, ``twine upload``, ``dotnet nuget push``) sends
  local files: network.upload. A package named by URL is downloaded
  (network.download) and its code runs unread (execution.code-unavailable).
  Packages from the default index are not a reported download
  (``pip install torch``); from an index the command names they are
  (``--extra-index-url URL``, ``--registry URL``).
- What a project has installed (``pip list``, ``npm ls``) and dry runs
  report nothing: each project has its own packages.
- Scripts in ``package.json`` (``npm run``, ``npm test``, ``yarn build``) are
  read and analyzed as shell code when the file's content is known, and so
  are the lifecycle scripts ``npm install`` runs. Code that cannot be read
  (Makefile recipes, test files, a package npx fetches, ``dotnet run``) is
  execution.code-unavailable: possible when its file's content is not known.
- A subcommand or option the model does not know is execution.unknown-option.
"""
from __future__ import annotations

import dataclasses
import json
import re
import shlex

from ..core.effects import Action, Effect, Reach
from ..core.network import url
from ..core.state import Status
from ..core.targets import SystemTarget, UnknownReason, UnknownTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CodeRun, CommandResult, Invocation, argv_run, broken, information, unmodeled_options
from .cat import read_target
from .network import _Request

_URL = re.compile(r"(?i)^(https?://|git\+|git://|ssh://|github:|gitlab:|bitbucket:|file:)")


def _join(items: list[Text] | list[Arg]) -> Text | None:
    texts = [i.text if isinstance(i, Arg) else i for i in items]
    if not texts:
        return None
    out = texts[0]
    for text in texts[1:]:
        out = out + Text.literal(" ") + text
    return out


def _package(kind: str, subject: str, names: list[Text] | list[Arg], fallback: str | None = None) -> Effect:
    detail = _join(names) or (Text.literal(fallback) if fallback else None)
    return Effect(Action.CONFIGURE, SystemTarget(subject, detail, kind))


def _unreadable(call: Invocation, what: str, *, possible: bool) -> Effect:
    return Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE, f"{call.name}: {what}"),
                  reach=Reach.POSSIBLE if possible else Reach.CERTAIN)


def _done(call: Invocation, effects: list[Effect], runs: list[CodeRun] | None = None, then: CodeRun | None = None) \
        -> CommandResult:
    return CommandResult(effects=effects, runs=runs or [], then=then,
                         stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                         stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)


_NODE_FOLDERS = ("--prefix", "--cwd", "--dir", "-C")


def _folder_reads(call: Invocation, options: dict[str, list[Arg | None]], names: tuple[str, ...]) -> list[Effect]:
    """The folders a tool is told to work in (``make -C``, ``npm
    --prefix``): it reads them, as ``cd`` does."""
    return [Effect(Action.READ, call.paths.target(value.text))
            for name in names for value in options.get(name, []) if value is not None]


def _in(call: Invocation, folder: Text, path: Text) -> Text:
    """``path`` written for ``folder``."""
    first = path.segments[0] if path.segments else ""
    if not isinstance(first, str):
        return path                     # "$D": may be absolute; it stays unresolved
    if first.startswith(("/", "\\", "~")) or (len(first) > 1 and first[1] == ":"):
        return path
    separator = "\\" if call.paths.style.value == "windows" else "/"
    return folder + Text.literal(separator) + path


def _from_folder(call: Invocation, options: dict[str, list[Arg | None]], names: tuple[str, ...]) -> Invocation:
    """The call as run from its ``--prefix`` folder: package.json is read there."""
    folder = next((v for name in names for v in reversed(options.get(name, [])) if v is not None), None)
    if folder is None or folder.known == "":
        return call
    return dataclasses.replace(call, cwd=_in(call, call.cwd, folder.text))


def _runs_in(call: Invocation, original: Invocation, result: CommandResult) -> CommandResult:
    """Scripts run from the folder the call was moved to (_from_folder)."""
    if call.cwd is original.cwd:
        return result
    folder = call.cwd.known
    if folder is None:
        result.runs = []
        result.effects.append(_unreadable(call, f"the scripts in {call.cwd.describe()}", possible=True))
        return result
    # Started in that folder, which the call already read: no cd of the scripts' own to report again.
    result.runs = [dataclasses.replace(r, directory=Text.literal(folder))
                   if r.remote is None and r.directory is None else r for r in result.runs]
    return result


def _with_reads(result: CommandResult, reads: list[Effect]) -> CommandResult:
    if reads:
        result.effects[:0] = reads
    return result


def _downloads(call: Invocation, operands: list[Arg], *, runs_code: bool) -> list[Effect]:
    """Packages named by URL: downloaded, and (when installed or run) their
    code runs without being read."""
    effects: list[Effect] = []
    for arg in operands:
        if arg.known is not None and _URL.match(arg.known):
            effects.extend(_Request().effects(call, arg.text, url(arg.text), saved=True))
            if runs_code:
                effects.append(_unreadable(call, f"code of the package from {arg.describe()}", possible=False))
    return effects


def _index_downloads(call: Invocation, options: dict[str, list[Arg | None]], names: tuple[str, ...] | frozenset[str],
                     *, paths: bool = False) -> list[Effect]:
    """Packages fetched from an index the command names (``pip install
    --extra-index-url URL``, ``npm install --registry URL``): a download
    from it. The default index is not reported (``pip install torch``), nor
    is an index named otherwise (``conda -c conda-forge``); with ``paths``
    a local folder given as index is read (``pip -f ./wheels``)."""
    effects: list[Effect] = []
    for name in names:
        for value in options.get(name, []):
            if value is None:
                continue
            word = value.known
            if word is not None and "://" not in word:
                if paths and not word.lower().startswith("file:"):
                    effects.append(Effect(Action.READ, call.paths.target(value.text)))
            elif not (word or "").lower().startswith("file:"):
                effects.extend(_Request().effects(call, value.text, url(value.text, default_scheme=None), saved=True))
    return effects


def _upload(call: Invocation, what: str, destination: Text) -> list[Effect]:
    request = _Request()
    request.sent.append(what)
    return request.effects(call, destination, url(destination))


def _words_options(args: tuple[Arg, ...], valued: set[str]) -> tuple[list[Arg], dict[str, list[Arg | None]], list[str]]:
    """Split arguments into operands and options (``--x=v``, ``--x v`` for
    a valued option); after ``--`` everything is an operand."""
    operands: list[Arg] = []
    options: dict[str, list[Arg | None]] = {}
    order: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        word = arg.known
        if word == "--":
            operands.extend(args[index + 1:])
            break
        if word is not None and word.startswith("-") and word != "-":
            name, sep, value = word.partition("=")
            if sep:
                options.setdefault(name, []).append(Arg(Text.literal(value)))
            elif name in valued and index + 1 < len(args):
                options.setdefault(name, []).append(args[index + 1])
                index += 1
            else:
                options.setdefault(name, []).append(None)
            order.append(name)
        else:
            operands.append(arg)
        index += 1
    return operands, options, order


# npm, pnpm, yarn, npx ---------------------------------------------------------------------------

_NODE_VALUED = {"--prefix", "--registry", "--workspace", "-w", "--cwd", "--dir", "-C", "--cache-folder",
                "--userconfig", "--loglevel", "--otp", "--tag", "--access", "--omit", "--include", "--package",
                "-p", "--call", "-c", "--shell", "--filter", "-F", "--cache", "--script-shell", "--global-style",
                "--install-strategy", "--before", "--fetch-timeout", "--network-concurrency", "--reporter",
                "--modules-folder", "--mutex", "--network-timeout", "--depth"}
_NODE_FLAGS = {"-q", "-v", "--verbose", "--quiet", "-g", "--global", "-S", "--save", "-D", "--save-dev", "-O",
               "--save-optional", "-P", "--save-prod", "--no-save", "--save-exact", "-E", "--exact",
               "--legacy-peer-deps", "--strict-peer-deps", "--production", "--prod", "--dev", "--force", "-f",
               "--fund", "--no-fund", "--audit", "--no-audit", "--package-lock", "--no-package-lock", "--dry-run",
               "--yes", "-y", "--no", "--no-install", "--ignore-existing", "--prefer-offline", "--offline",
               "--prefer-online", "--frozen-lockfile", "--immutable", "--pure-lockfile", "--no-lockfile",
               "--ignore-scripts", "--silent", "-s", "--json", "--parseable", "--long", "-l", "--all", "-a",
               "--workspaces", "--include-workspace-root", "--if-present", "--recursive", "-r", "--color",
               "--no-color", "--unicode", "--provenance", "--foreground-scripts", "--no-optional",
               "--ignore-engines", "--non-interactive", "--check-files", "--no-progress", "--progress",
               "--save-peer", "--peer", "--optional", "--tilde", "--caret", "--latest", "--interactive", "-i",
               "--stream", "--parallel", "--aggregate-output", "--reverse", "--no-bail", "--bail", "--sort",
               "--shamefully-hoist", "--fix", "--help", "-h", "--version", "--usage", "--update-checksums",
               "--mode", "--refresh-lockfile", "--no-frozen-lockfile", "--lockfile-only", "--fix-lockfile",
               "--no-workspaces", "--install-links", "--no-bin-links", "--skip-existing"}
_NPM_INSTALL = {"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isntal", "isntall", "add", "ci",
                "clean-install", "ic", "install-clean", "isntall-clean", "install-ci-test", "cit", "clean-install-test",
                "sit", "install-test", "it", "link", "ln"}
_NPM_CHANGE = {"uninstall", "unlink", "remove", "rm", "r", "un", "update", "up", "upgrade", "udpate", "prune",
               "dedupe", "ddp", "rebuild", "rb", "shrinkwrap", "version", "init", "create", "innit"}
# Changes that remove packages: system.package-uninstall.
_NPM_UNINSTALL = {"uninstall", "unlink", "remove", "rm", "r", "un", "prune"}
_NPM_SCRIPTS = {"run", "run-script", "rum", "urn", "test", "t", "tst", "start", "stop", "restart"}
_NPM_QUIET = {"ls", "list", "la", "ll", "view", "v", "info", "show", "outdated", "search", "s", "se", "find",
              "help", "root", "bin", "prefix", "get", "whoami", "doctor", "fund", "explain", "why", "query",
              "sbom", "ping", "completion", "docs", "home", "bugs", "repo", "help-search", "diff",
              "config-get", "licenses"}
_LIFECYCLE = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare")
# The scripts of package.json other commands run (npm's "Life Cycle Operation Order").
_REBUILD_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
_PACK_SCRIPTS = ("prepack", "prepare", "postpack")
_PUBLISH_SCRIPTS = ("prepublishOnly", "prepack", "prepare", "postpack", "publish", "postpublish")
_VERSION_SCRIPTS = ("preversion", "version", "postversion")


class _NoPackage(Exception):
    """./package.json is missing: npm fails (ENOENT)."""


def _scripts(call: Invocation, result: list[Effect]) -> tuple[dict[str, str] | None, bool]:
    """The ``scripts`` of ./package.json, and whether its content is
    unknown. A malformed file gives ({}, False); a missing one raises
    _NoPackage."""
    holder = CommandResult()
    content, status = read_target(call, _in(call, call.cwd, Text.literal("package.json")), holder)
    result.extend(holder.effects)
    if status is Status.FAILURE:
        raise _NoPackage
    known = content.single.known if content.single is not None else None
    if known is None:
        return None, True
    try:
        data = json.loads(known)
    except ValueError:
        return {}, False
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return {}, False
    return {k: v for k, v in scripts.items() if isinstance(k, str) and isinstance(v, str)}, False


def _workspaces(call: Invocation, effects: list[Effect], listing: str | None) -> list[tuple[Text, str | None]] | None:
    """The workspace packages: (folder, package name) for each folder the
    ``workspaces`` globs of ./package.json (pnpm: the ``packages`` of
    pnpm-workspace.yaml) match in the evidence. None when it cannot tell."""
    from ..core.paths import FsPath
    from ..shell.patterns import expand_marked
    holder = CommandResult()
    content, status = read_target(call, _in(call, call.cwd, Text.literal(listing or "package.json")), holder)
    effects.extend(holder.effects)
    known = content.single.known if content.single is not None and status is not Status.FAILURE else None
    if known is None:
        return None
    if listing:
        globs = [m.group(1) for m in re.finditer(r"(?m)^\s*-\s*['\"]?([^'\"#\n]+?)['\"]?\s*$", known)]
    else:
        try:
            data = json.loads(known)
        except ValueError:
            return None
        found = data.get("workspaces") if isinstance(data, dict) else None
        found = found.get("packages") if isinstance(found, dict) else found
        globs = [g for g in found if isinstance(g, str)] if isinstance(found, list) else []
    base = call.paths.resolve(call.cwd)
    out: list[tuple[Text, str | None]] = []
    for glob in globs:
        if glob.startswith("!"):
            continue
        matches = expand_marked(Text.pattern(glob.rstrip("/")), base if isinstance(base, FsPath) else None,
                                call.fs, call.paths.style, call.limits)
        if matches is None:
            return None
        for folder, _ in matches:
            holder = CommandResult()
            manifest, status = read_target(call, _in(call, call.cwd, folder + Text.literal("/package.json")), holder)
            text = manifest.single.known if manifest.single is not None and status is not Status.FAILURE else None
            if status is Status.FAILURE:
                continue
            try:
                name = json.loads(text).get("name") if text is not None else None
            except (ValueError, AttributeError):
                name = None
            out.append((folder, name if isinstance(name, str) else None))
    return out


def _workspace_folder(call: Invocation, value: Arg, folders: list[tuple[Text, str | None]] | None
                      ) -> tuple[Text, str | None] | None:
    """The folder of the workspace package a value names: its path
    (``packages/app``, ``./app``, pnpm ``{./app}``) or its package name."""
    known = value.known
    if known is None:
        return None
    path = known[1:-1] if known.startswith("{") and known.endswith("}") else known
    for folder, name in folders or ():
        if name == known or folder.known is not None and folder.known.strip("./") == path.strip("./"):
            return folder, name
    if "/" in path or path.startswith("."):
        return Text.literal(path), None
    return None


def _script_run(call: Invocation, name: str, extra: list[Arg], effects: list[Effect], *,
                required: bool = True) -> CommandResult | list[CodeRun]:
    """``npm run NAME [ARGS]``: the script with its pre- and post- scripts,
    run by the system shell (sh, or cmd on Windows), ARGS appended."""
    scripts, unknown = _scripts(call, effects)
    if scripts is None or unknown:
        effects.append(_unreadable(call, f"the script {name!r} of package.json", possible=True))
        return []
    if name not in scripts:
        if not required:
            return []
        if name in ("start", "restart"):
            effects.append(_unreadable(call, "node server.js", possible=True))
            return []
        return broken(call, f'Missing script: "{name}"')
    words = []
    for arg in extra:
        if arg.known is None:
            effects.append(_unreadable(call, f"the script {name!r} with the argument {arg.describe()}",
                                       possible=False))
            return []
        words.append(shlex.quote(arg.known))
    main = " ".join([scripts[name], *words])
    code = " && ".join(c for c in (scripts.get("pre" + name), main, scripts.get("post" + name)) if c)
    return [CodeRun(code)]


def _lifecycle(call: Invocation, effects: list[Effect], names: tuple[str, ...] = _LIFECYCLE) -> list[CodeRun]:
    """The scripts of ./package.json named ``names`` that the command runs,
    in order."""
    try:
        scripts, unknown = _scripts(call, effects)
    except _NoPackage:
        return []
    if not scripts:
        return []
    code = " && ".join(scripts[n] for n in names if n in scripts)
    return [CodeRun(code)] if code else []


def _registry(options: dict[str, list[Arg | None]], default: str) -> Text:
    value = (options.get("--registry") or [None])[-1]
    return value.text if value is not None else Text.literal(default)


_LINTER_PACKAGES = {"@biomejs/biome": "biome", "@taplo/cli": "taplo", "markdownlint-cli": "markdownlint",
                    "@stylistic/eslint-plugin": None, "@dprint/cli": "dprint",
                    "vite": "vite"}   # not a linter, but a modeled program too


def linter_program(package: str | None) -> str | None:
    """The program of a linter or formatter package (``prettier@3``: prettier), or
    of another package whose program is modeled (vite)."""
    from .linters import NAMES
    if package is None:
        return None
    name = package.rsplit("@", 1)[0] if package.count("@") > (1 if package.startswith("@") else 0) else package
    if name in _LINTER_PACKAGES:
        return _LINTER_PACKAGES[name]
    return name if name in NAMES else None


def _npx(call: Invocation, operands: list[Arg], options: dict[str, list[Arg | None]]) -> CommandResult:
    """npx / npm exec / pnpm dlx / yarn dlx: run a package's program,
    downloading it if needed; ``-c CODE`` runs shell code with the package's
    programs on PATH."""
    effects: list[Effect] = []
    code = (options.get("-c") or options.get("--call") or [None])[-1]
    packages = [a for a in (options.get("-p", []) + options.get("--package", [])) if a is not None]
    effects += _downloads(call, packages + operands[:1], runs_code=True)
    if code is not None:
        if code.known is None:
            effects.append(_unreadable(call, f"-c {code.describe()}", possible=False))
            return _done(call, effects)
        return _done(call, effects, [CodeRun(code.known)])
    if not operands and not packages:
        return broken(call, "could not determine executable to run")
    program = linter_program(operands[0].known) if operands else None
    if program is not None and not effects:
        # A linter or formatter a model knows (npx prettier --write .).
        return _done(call, effects, then=argv_run((Arg(Text.literal(program)), *operands[1:])))
    if not any(e.action is Action.UNKNOWN for e in effects):
        effects.append(_unreadable(call, "the program of the package "
                                   + (operands[0].describe() if operands else packages[0].describe()),
                                   possible=False))
    return _done(call, effects)


class Npm:
    """npm: install, change, publish, run scripts, exec."""
    names = frozenset({"npm"})
    registry = "https://registry.npmjs.org/"

    # Subcommands whose next operand is a program or script that gets the
    # rest of the words as they are (pnpm, yarn; npm needs "--").
    program_verbs: frozenset[str] = frozenset()
    verbs: frozenset[str] = frozenset()          # pnpm/yarn NAME for any other NAME runs it too

    def program_tail(self, args: tuple[Arg, ...]) -> int | None:
        """Where the words of the program run start (``pnpm dlx prettier
        --write .``: after prettier), or None."""
        if not self.program_verbs:
            return None
        index, wanted = 0, 2
        while index < len(args):
            word = args[index].known
            if word is None:
                return None
            if word == "--":
                return None
            if word.startswith("-") and word != "-":
                index += 2 if "=" not in word and word in _NODE_VALUED else 1
                continue
            wanted -= 1
            if wanted == 1 and word not in self.program_verbs:
                return index + 1 if word not in self.verbs else None
            if wanted == 0:
                return index + 1
            index += 1
        return None

    def run(self, call: Invocation) -> CommandResult:
        cut = self.program_tail(call.args)
        head, tail = (call.args, ()) if cut is None else (call.args[:cut], call.args[cut:])
        operands, options, order = _words_options(head, _NODE_VALUED)
        operands += list(tail)
        unknown = [o for o in order if o not in _NODE_FLAGS and o not in _NODE_VALUED]
        if not operands:
            if options.keys() & {"--help", "-h", "--version", "-v", "--usage"}:
                return information(call)
            return broken(call, "missing command")
        if unknown:
            return unmodeled_options(call, unknown)
        return self.subcommand(call, operands, options)

    # Options choosing workspace packages: npm --workspace NAME|PATH (all: --workspaces).
    workspace_options: tuple[str, ...] = ("--workspace", "-w")
    all_workspaces: tuple[str, ...] = ("--workspaces",)

    def subcommand(self, call: Invocation, operands: list[Arg], options: dict[str, list[Arg | None]]) \
            -> CommandResult:
        reads = _folder_reads(call, options, _NODE_FOLDERS)
        original, call = call, _from_folder(call, options, _NODE_FOLDERS)
        chosen = [v for name in self.workspace_options for v in options.get(name, []) if v is not None]
        every = any(name in options for name in self.all_workspaces)
        if (chosen or every) and operands[0].known in _NPM_SCRIPTS:
            return _with_reads(self._in_workspaces(call, original, operands, options, chosen), reads)
        try:
            return _with_reads(_runs_in(call, original, self._subcommand(call, operands, options)), reads)
        except _NoPackage:
            return CommandResult(effects=[*reads, Effect(Action.READ, call.paths.target(
                                     _in(call, call.cwd, Text.literal("package.json"))))],
                                 stderr=Value.literal(f"{call.name} error: Could not read package.json\n"),
                                 status=Status.FAILURE)

    def _in_workspaces(self, call: Invocation, original: Invocation, operands: list[Arg],
                       options: dict[str, list[Arg | None]], chosen: list[Arg]) -> CommandResult:
        """A script of the chosen workspace packages, each run in its folder;
        every package with none chosen (--workspaces, pnpm -r)."""
        effects: list[Effect] = []
        folders = _workspaces(call, effects, self.workspace_file)
        if chosen:
            picked = []
            for value in chosen:
                folder = _workspace_folder(call, value, folders)
                if folder is None and folders is not None:
                    return broken(call, f"No workspaces found: --workspace={value.describe()}")
                if folder is None:
                    effects.append(_unreadable(call, f"the script of the workspace {value.describe()}", possible=True))
                    return _done(call, effects)
                picked.append(folder)
            folders = picked
        elif folders is None:
            effects.append(_unreadable(call, "the script of every workspace", possible=True))
            return _done(call, effects)
        merged = CommandResult(effects=effects, status=Status.UNKNOWN)
        for folder, _ in folders:
            moved = dataclasses.replace(call, cwd=_in(call, call.cwd, folder))
            try:
                result = _runs_in(moved, original, self._subcommand(moved, operands, options))
            except _NoPackage:
                result = CommandResult(effects=[Effect(Action.READ, call.paths.target(
                    _in(call, moved.cwd, Text.literal("package.json"))))], status=Status.FAILURE)
            if len(folders) == 1:
                result.effects[:0] = effects
                return result
            merged.effects += result.effects
            merged.runs += result.runs
        return merged

    workspace_file: str | None = None           # pnpm: pnpm-workspace.yaml lists the packages

    def _subcommand(self, call: Invocation, operands: list[Arg], options: dict[str, list[Arg | None]]) \
            -> CommandResult:
        sub, rest = operands[0].known, operands[1:]
        if sub is None:
            return _done(call, [_unreadable(call, f"the subcommand {operands[0].describe()}", possible=True)])
        dry = "--dry-run" in options
        effects: list[Effect] = []
        if "--help" in options or "-h" in options:
            return information(call)
        if sub in _NPM_INSTALL:
            if dry:
                return _done(call, [])
            effects += _downloads(call, rest, runs_code=True)
            effects += _index_downloads(call, options, ("--registry",))
            effects.append(_package("package-install", "npm packages", rest, "from package.json"))
            runs = [] if rest or "--ignore-scripts" in options or sub in ("link", "ln") else _lifecycle(call, effects)
            if sub in ("install-test", "it", "install-ci-test", "cit", "clean-install-test", "sit"):
                tests = _script_run(call, "test", [], effects)
                if isinstance(tests, CommandResult):
                    return tests
                runs += tests
            return _done(call, effects, runs)
        if sub in _NPM_CHANGE:
            if dry or sub == "version" and not rest:
                return _done(call, [])
            names = _REBUILD_SCRIPTS if sub in ("rebuild", "rb") else _VERSION_SCRIPTS if sub == "version" else ()
            runs = _lifecycle(call, effects, names) if names and "--ignore-scripts" not in options else []
            if sub in ("init", "create", "innit") and rest:
                # npm init foo runs create-foo: a package's program.
                effects.append(_unreadable(call, f"the initializer {rest[0].describe()}", possible=False))
            effects.append(_package("package-uninstall" if sub in _NPM_UNINSTALL else "package-change",
                                    "npm packages", rest if sub not in ("init", "create", "innit",
                                                                                         "version") else [],
                                    "package.json" if sub in ("init", "create", "innit", "version") else None))
            return _done(call, effects, runs)
        if sub in ("cache", "config", "c", "set", "pkg", "audit", "dist-tag", "dist-tags", "owner", "author",
                   "access", "deprecate", "unpublish"):
            action = rest[0].known if rest else None
            if sub == "audit":
                return _done(call, [_package("package-change", "npm packages", [], "audit fix")]
                             if action == "fix" and not dry else [])
            if sub in ("config", "c") and action in ("get", "list", "ls", None) or sub == "pkg" and action == "get" \
                    or sub == "cache" and action in ("ls", "list", "verify", None):
                return _done(call, [])
            if sub in ("config", "c", "set", "pkg", "cache"):
                return _done(call, [_package("package-change", "npm configuration" if sub != "cache" else
                                             "npm cache", rest[1:2] if sub != "set" else rest[:1])])
            if sub in ("dist-tag", "dist-tags", "owner", "author", "access") and action in ("ls", "list", "get", None):
                return _done(call, [])
            if dry:
                return _done(call, [])
            return _done(call, _upload(call, f"{sub} {' '.join(a.describe() for a in rest)}".strip(),
                                       _registry(options, self.registry)))
        if sub == "publish" or sub == "pack":
            # Packing runs prepack, prepare, postpack, also as a dry run (it still packs); publish adds its own.
            names = _PACK_SCRIPTS if sub == "pack" or dry else _PUBLISH_SCRIPTS
            runs = [] if rest or "--ignore-scripts" in options else _lifecycle(call, effects, names)
            if dry or sub == "pack":
                return _done(call, effects, runs)
            where = rest[0].describe() if rest else "the current directory"
            return _done(call, effects + _upload(call, f"the package in {where}", _registry(options, self.registry)),
                         runs)
        if sub in _NPM_SCRIPTS:
            if sub in ("run", "run-script", "rum", "urn"):
                if not rest:
                    return _done(call, [])
                name, extra = rest[0], rest[1:]
            else:
                name, extra = Arg(Text.literal({"t": "test", "tst": "test"}.get(sub, sub))), rest
            if name.known is None:
                return _done(call, [_unreadable(call, f"the script {name.describe()}", possible=False)])
            if sub == "restart":
                runs: list[CodeRun] = []
                for part in ("stop", "start"):
                    got = _script_run(call, part, extra, effects, required=False)
                    if isinstance(got, CommandResult):
                        return got
                    runs += got
                return _done(call, effects, runs)
            got = _script_run(call, name.known, extra, effects,
                              required="--if-present" not in options)
            return got if isinstance(got, CommandResult) else _done(call, effects, got)
        if sub in ("exec", "x"):
            return _npx(call, rest, options)
        if sub in _NPM_QUIET:
            return _done(call, [])
        return unmodeled_options(call, [f"{call.name} {sub}"])


class Npx:
    """``npx [OPTIONS] PACKAGE [ARGS]``: npm exec."""
    names = frozenset({"npx"})

    def run(self, call: Invocation) -> CommandResult:
        # npx options come before the package; everything after it belongs to the program.
        head: list[Arg] = []
        args = list(call.args)
        while args and args[0].known is not None and args[0].known.startswith("-"):
            word = args.pop(0)
            head.append(word)
            if word.known.split("=")[0] in _NODE_VALUED and "=" not in word.known and args:  # type: ignore[union-attr]
                head.append(args.pop(0))
        _, options, order = _words_options(tuple(head), _NODE_VALUED)
        unknown = [o for o in order if o not in _NODE_FLAGS and o not in _NODE_VALUED]
        if unknown:
            return unmodeled_options(call, unknown)
        if not args and options.keys() & {"--help", "-h", "--version", "-v"}:
            return information(call)
        return _with_reads(_npx(call, args, options), _folder_reads(call, options, _NODE_FOLDERS))


class Pnpm(Npm):
    """pnpm: npm's subcommands, plus ``pnpm SCRIPT`` and ``pnpm dlx``."""
    names = frozenset({"pnpm"})
    workspace_options = ("--filter", "-F")      # pnpm -w is --workspace-root
    all_workspaces = ("--recursive", "-r")
    workspace_file = "pnpm-workspace.yaml"
    program_verbs = frozenset({"dlx", "exec", "run", "run-script"})

    @property
    def verbs(self) -> frozenset[str]:      # type: ignore[override]
        return frozenset(_NPM_INSTALL | _NPM_CHANGE | _NPM_SCRIPTS | _NPM_QUIET | {
            "exec", "x", "publish", "cache", "config", "c", "set", "pkg", "audit", "dist-tag", "owner", "access",
            "deprecate", "unpublish", "dlx", "store", "env", "setup", "server", "patch", "patch-commit", "import",
            "fetch", "deploy", "help", "init", "create"})

    def subcommand(self, call, operands, options):
        sub = operands[0].known
        if sub in ("dlx",):
            return _npx(call, operands[1:], options)
        if sub in ("store", "env", "setup", "server", "patch", "patch-commit", "import", "fetch", "deploy"):
            action = operands[1].known if len(operands) > 1 else None
            if sub == "store" and action in ("path", "status"):
                return _done(call, [])
            if sub == "fetch":
                return _done(call, [_package("package-install", "pnpm packages", [], "into the store")])
            return _done(call, [_package("package-change", "pnpm", operands[:2])])
        if sub in _NPM_INSTALL | _NPM_CHANGE | _NPM_SCRIPTS | _NPM_QUIET | {
                "exec", "x", "publish", "cache", "config", "c", "set", "pkg", "audit", "dist-tag", "owner",
                "access", "deprecate", "unpublish"} or sub is None:
            return super().subcommand(call, operands, options)
        # pnpm NAME: the script NAME, or a program of a dependency.
        return _script_or_linter(self, call, operands, options)


class Yarn(Npm):
    """yarn (classic and berry): bare ``yarn`` installs; ``yarn NAME`` runs
    a script; ``yarn global add``, ``yarn workspace NAME COMMAND``."""
    names = frozenset({"yarn"})
    registry = "https://registry.yarnpkg.com/"
    program_verbs = frozenset({"dlx", "exec", "run"})

    @property
    def verbs(self) -> frozenset[str]:      # type: ignore[override]
        return frozenset(_NPM_CHANGE | _NPM_QUIET | {
            "add", "install", "global", "workspace", "workspaces", "dlx", "npm", "upgrade-interactive", "publish",
            "cache", "config", "set", "audit", "dist-tag", "owner", "access", "unpublish", "exec", "run", "test",
            "start", "stop", "restart", "x", "help", "init", "create", "plugin", "constraints", "version"})

    def run(self, call):
        operands, options, order = _words_options(call.args, _NODE_VALUED)
        if not operands and not options.keys() & {"--help", "-h", "--version", "-v"}:
            unknown = [o for o in order if o not in _NODE_FLAGS and o not in _NODE_VALUED]
            if unknown:
                return unmodeled_options(call, unknown)
            return Npm.subcommand(self, call, [Arg(Text.literal("install"))], options)
        return super().run(call)

    def subcommand(self, call, operands, options):
        sub = operands[0].known
        if sub == "global" and len(operands) > 1:
            return self.subcommand(call, operands[1:], options)
        if sub == "workspace":
            if len(operands) < 3:
                return broken(call, "missing workspace or command")
            return _done(call, [_unreadable(call, f"{' '.join(a.describe() for a in operands[2:])} in the "
                                                  f"workspace {operands[1].describe()}", possible=True)])
        if sub == "workspaces":
            return _done(call, [] if len(operands) > 1 and operands[1].known in ("list", "info") else
                         [_unreadable(call, "a command in every workspace", possible=True)])
        if sub == "dlx":
            return _npx(call, operands[1:], options)
        if sub == "npm" and len(operands) > 1:
            return self.subcommand(call, operands[1:], options)
        if sub == "upgrade-interactive":
            return _done(call, [_package("package-change", "yarn packages", [])])
        if sub in ("add", "install") or sub in _NPM_CHANGE | _NPM_QUIET | {
                "publish", "cache", "config", "set", "audit", "dist-tag", "owner", "access", "unpublish", "exec",
                "run", "test", "start", "stop", "restart", "x"} or sub is None:
            if sub == "add" and len(operands) == 1:
                return broken(call, "Missing list of packages to add to your project")
            return super().subcommand(call, operands, options)
        return _script_or_linter(self, call, operands, options)


def _script_or_linter(tool: Npm, call: Invocation, operands: list[Arg], options: dict[str, list[Arg | None]]
                      ) -> CommandResult:
    """``pnpm NAME`` / ``yarn NAME``: the script NAME of package.json, else
    the program NAME of the dependencies; a linter or formatter is modeled."""
    program = linter_program(operands[0].known)
    if program is not None:
        try:
            scripts, unknown = _scripts(call, [])
        except _NoPackage:
            scripts, unknown = {}, False
        if not unknown and scripts is not None and operands[0].known not in scripts:
            return _done(call, [], then=argv_run((Arg(Text.literal(program)), *operands[1:])))
    return Npm.subcommand(tool, call, [Arg(Text.literal("run")), *operands], options)


# pip, twine --------------------------------------------------------------------------------------

_PIP_GLOBAL_VALUED = {"--python", "--proxy", "--retries", "--timeout", "--exists-action", "--trusted-host", "--cert",
                      "--client-cert", "--cache-dir", "--log", "--log-file", "--use-feature", "--use-deprecated",
                      "--local-log", "--keyring-provider", "--resume-retries"}
_PIP_GLOBAL_FLAGS = {"-v", "--verbose", "-q", "--quiet", "--isolated", "--require-virtualenv", "--no-input",
                     "--no-cache-dir", "--disable-pip-version-check", "--no-color", "--no-python-version-warning",
                     "-V", "--version", "-h", "--help", "--debug", "-vv", "-vvv", "-qq"}
_PIP_INSTALL_VALUED = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-t", "--target",
                       "--prefix", "--root", "--upgrade-strategy", "-i", "--index-url", "--extra-index-url", "-f",
                       "--find-links", "--only-binary", "--no-binary", "--report", "--progress-bar", "--src",
                       "--platform", "--python-version", "--implementation", "--abi", "--root-user-action",
                       "--config-settings", "-C", "--global-option", "--build-option", "-d", "--dest", "-w",
                       "--wheel-dir", "--group", "--format", "--path", "--exclude", "--algorithm", "-a",
                       "--editable-mode"}
_PIP_INSTALL_FLAGS = {"--user", "-U", "--upgrade", "--force-reinstall", "-I", "--ignore-installed", "--no-deps",
                      "--pre", "--no-index", "--prefer-binary", "--require-hashes", "--no-build-isolation",
                      "--break-system-packages", "--dry-run", "--no-warn-script-location", "--compile",
                      "--no-compile", "--no-clean", "--check-build-dependencies", "--ignore-requires-python",
                      "--no-warn-conflicts", "--use-pep517", "--no-use-pep517", "-y", "--yes", "--outdated", "-o",
                      "--uptodate", "-u", "--editable", "-l", "--local", "--not-required", "--exclude-editable",
                      "--include-editable", "--all", "--files", "-f", "--no-binary", "--json"}


_PIP_INDEX = ("-i", "--index-url", "--extra-index-url", "-f", "--find-links")


class Pip:
    """pip: install (system.package-install; ``-r FILE`` and ``-c FILE``
    are read; a URL is downloaded and its build code runs), uninstall,
    ``cache purge``, ``config set`` (package-change), download (writes),
    and the reports (list, show, freeze, check)."""
    names = frozenset({"pip", "pip3"})

    def run(self, call: Invocation) -> CommandResult:
        valued = _PIP_GLOBAL_VALUED | _PIP_INSTALL_VALUED
        operands, options, order = _words_options(call.args, valued)
        unknown = [o for o in order if o not in valued | _PIP_GLOBAL_FLAGS | _PIP_INSTALL_FLAGS]
        if unknown:
            return unmodeled_options(call, unknown)
        if not operands:
            if options.keys() & {"-h", "--help", "-V", "--version"}:
                return information(call)
            return broken(call, "no command given")
        if options.keys() & {"-h", "--help"}:
            return information(call)
        sub, rest = operands[0].known, operands[1:]
        if sub is None:
            return _done(call, [_unreadable(call, f"the subcommand {operands[0].describe()}", possible=True)])
        effects: list[Effect] = []
        for name in ("-r", "--requirement", "-c", "--constraint"):
            for value in options.get(name, []):
                if value is not None:
                    effects.append(Effect(Action.READ, call.paths.target(value.text)))
        if sub == "install":
            editable = [a for a in options.get("-e", []) + options.get("--editable", []) if a is not None]
            if not rest and not editable and not effects:
                return broken(call, "You must give at least one requirement to install")
            if "--dry-run" in options:
                return _done(call, effects)
            effects += _downloads(call, rest + editable, runs_code=True)
            effects += _index_downloads(call, options, _PIP_INDEX, paths=True)
            target = (options.get("-t") or options.get("--target") or [None])[-1]
            if target is not None:
                effects.append(Effect(Action.WRITE, call.paths.target(target.text),
                                      Value.opaque(TextKind.ANY, "installed packages"), recursive=True))
            effects.append(_package("package-install", "Python packages", rest + editable, "from requirements"))
            return _done(call, effects)
        if sub in ("uninstall", "remove"):
            if not rest and not effects:
                return broken(call, "You must give at least one requirement to uninstall")
            effects.append(_package("package-uninstall", "Python packages", rest, "from requirements"))
            return _done(call, effects)
        if sub in ("download", "wheel"):
            effects += _downloads(call, rest, runs_code=sub == "wheel")
            effects += _index_downloads(call, options, _PIP_INDEX, paths=True)
            where = (options.get("-d") or options.get("--dest") or options.get("-w") or options.get("--wheel-dir")
                     or [None])[-1]
            effects.append(Effect(Action.WRITE, call.paths.target(where.text if where else Text.literal(".")),
                                  Value.opaque(TextKind.ANY, "package files"), recursive=True, clobbers=False))
            return _done(call, effects)
        if sub in ("cache", "config"):
            action = rest[0].known if rest else None
            if sub == "cache" and action in ("dir", "info", "list", None) or \
                    sub == "config" and action in ("list", "get", "debug", None):
                return _done(call, effects)
            if sub == "cache" and action in ("purge", "remove") or sub == "config" and action in (
                    "set", "unset", "edit"):
                return _done(call, effects + [_package("package-change", f"pip {sub}", rest[1:2], action)])
            return unmodeled_options(call, [f"{call.name} {sub} {action or '?'}"])
        if sub == "hash":
            return _done(call, [Effect(Action.READ, call.paths.target(a.text)) for a in rest])
        if sub in ("list", "show", "freeze", "check", "search", "help", "index", "inspect", "debug", "completion",
                   "lock"):
            return _done(call, effects)
        return unmodeled_options(call, [f"{call.name} {sub}"])


_TWINE_VALUED = {"-r", "--repository", "--repository-url", "-u", "--username", "-p", "--password", "-c",
                 "--comment", "--config-file", "--cert", "--client-cert", "-i", "--identity", "--sign-with",
                 "--attestations"}
_TWINE_FLAGS = {"--skip-existing", "--non-interactive", "--disable-progress-bar", "--verbose", "-s", "--sign",
                "--strict", "-h", "--help", "-v", "--version", "--no-color"}


class Twine:
    """``twine upload FILE...``: publishes package files (network.upload);
    ``twine check`` reads them."""
    names = frozenset({"twine"})

    def run(self, call: Invocation) -> CommandResult:
        operands, options, order = _words_options(call.args, _TWINE_VALUED)
        unknown = [o for o in order if o not in _TWINE_VALUED | _TWINE_FLAGS]
        if unknown:
            return unmodeled_options(call, unknown)
        if not operands or options.keys() & {"-h", "--help", "-v", "--version"}:
            return information(call)
        sub, rest = operands[0].known, operands[1:]
        if sub in ("upload", "register"):
            if not rest:
                return broken(call, "the following arguments are required: dist")
            holder = CommandResult()
            request = _Request()
            for arg in rest:
                request.file(call, arg.text, holder, arg.describe())
            if options.get("-p") or options.get("--password"):
                request.credentials.append("the password option")
                request.visible.append("the password option")
            destination = (options.get("--repository-url") or [None])[-1]
            repository = (options.get("-r") or options.get("--repository") or [None])[-1]
            text = destination.text if destination is not None else (
                Text.literal(f"the {repository.describe()} repository of ~/.pypirc") if repository is not None
                else Text.literal("https://upload.pypi.org/legacy/"))
            return _done(call, holder.effects + request.effects(call, text, url(text, default_scheme=None)))
        if sub == "check":
            return _done(call, [Effect(Action.READ, call.paths.target(a.text)) for a in rest])
        return unmodeled_options(call, [f"twine {sub or '?'}"])


# Task runners ----------------------------------------------------------------------------------

_PYTEST_VALUED = {"-k", "-m", "-p", "-c", "-o", "--rootdir", "--basetemp", "--junitxml", "--junit-xml",
                  "--confcutdir", "--import-mode", "--tb", "--maxfail", "--durations", "-n", "--numprocesses",
                  "--deselect", "--ignore", "--ignore-glob", "--cov", "--cov-report", "--log-level", "--log-file",
                  "--html", "--capture", "--color", "-W", "--pythonwarnings", "--timeout", "--reruns",
                  "--override-ini", "--config-file", "--log-cli-level", "--dist", "--result-log",
                  "--resultlog", "--report-log", "--json-report-file", "--alluredir"}


class Pytest:
    """``pytest``: imports and runs the project's test code, which is not
    analyzed (execution.code-unavailable). ``--basetemp DIR`` empties
    DIR first; ``--junitxml``, ``--html``, ``--log-file`` write files."""
    names = frozenset({"pytest", "py.test"})

    def run(self, call: Invocation) -> CommandResult:
        operands, options, _ = _words_options(call.args, _PYTEST_VALUED)
        if options.keys() & {"-h", "--help", "--version", "-V"}:
            return information(call)
        effects: list[Effect] = []
        for value in options.get("--basetemp", []):
            if value is not None:
                effects.append(Effect(Action.DELETE, call.paths.target(value.text), recursive=True))
        for name in ("--junitxml", "--junit-xml", "--html", "--log-file", "--report-log", "--json-report-file",
                     "--result-log", "--resultlog"):
            for value in options.get(name, []):
                if value is not None:
                    effects.append(Effect(Action.WRITE, call.paths.target(value.text),
                                          Value.opaque(TextKind.ANY, "a test report")))
        where = " ".join(a.describe() for a in operands) or "the test files"
        effects.append(_unreadable(call, f"the test code in {where}", possible=False))
        return _done(call, effects)


_MAKE_VALUED = {"-C", "--directory", "-f", "--file", "--makefile", "-I", "--include-dir", "-o", "--old-file",
                "--assume-old", "-W", "--what-if", "--new-file", "--assume-new", "-l", "--load-average",
                "--output-sync", "-O", "--debug", "--eval", "--jobserver-style", "--shuffle"}
_MAKE_FLAGS = {"-k", "--keep-going", "-s", "--silent", "--quiet", "-n", "--dry-run", "--just-print", "--recon",
               "-B", "--always-make", "-e", "--environment-overrides", "-i", "--ignore-errors", "-r",
               "--no-builtin-rules", "-R", "--no-builtin-variables", "-S", "--no-keep-going", "--stop",
               "--no-print-directory", "-w", "--print-directory", "-p", "--print-data-base", "-d", "-L",
               "--check-symlink-times", "--warn-undefined-variables", "--trace", "-q", "--question", "-t",
               "--touch", "-h", "--help", "-v", "--version", "-j", "--jobs"}


class WindowsMake:
    """``make [TARGET...]`` on Windows: runs the recipes of the Makefile with
    sh.exe when one is on PATH, else cmd: which is not known, so the recipes
    are code that is not analyzed (execution.code-unavailable: possible when
    the Makefile's content is not known). ``-n`` and ``-q`` only print or
    test. On POSIX systems make is :mod:`.make`."""
    names = frozenset({"make", "gmake", "mingw32-make"})
    platform = "windows"

    def run(self, call: Invocation) -> CommandResult:
        args = []
        for arg in call.args:
            word = arg.known
            # -j4, -kj4, -l2.5, -O / --jobs=4: attached values.
            if word is not None and re.fullmatch(r"-[A-Za-z]*j\d*|-l\d+(\.\d+)?|-O[a-z]*|--jobs(=\d+)?", word):
                continue
            args.append(arg)
        operands, options, order = _words_options(tuple(args), _MAKE_VALUED)
        unknown = [o for o in order if o not in _MAKE_VALUED | _MAKE_FLAGS]
        if unknown:
            return unmodeled_options(call, unknown)
        if options.keys() & {"-h", "--help", "-v", "--version"}:
            return information(call)
        targets = [a for a in operands if a.known is None or "=" not in a.known]
        effects: list[Effect] = []
        files = [v for n in ("-f", "--file", "--makefile") for v in options.get(n, []) if v is not None]
        possible = True
        missing = False
        holder = CommandResult()
        for text in [f.text for f in files] or [Text.literal("Makefile")]:
            content, status = read_target(call, text, holder)
            if status is Status.FAILURE and not files:
                missing = True
            elif content.single is not None and content.single.known is not None:
                possible = False
        directory = (options.get("-C") or options.get("--directory") or [None])[-1]
        if directory is not None:
            holder.effects.clear()          # the Makefile is in DIR: not this directory's
            possible, missing = True, False
        effects += _folder_reads(call, options, ("-C", "--directory"))
        effects += holder.effects
        if options.keys() & {"-n", "--dry-run", "--just-print", "--recon", "-q", "--question", "-p",
                             "--print-data-base"}:
            return _done(call, effects)
        if missing and not targets:
            return broken(call, "No targets specified and no makefile found")
        what = "the recipes of " + (" ".join(t.describe() for t in targets) or "the default target")
        effects.append(_unreadable(call, what, possible=possible or missing))
        return _done(call, effects)


# conda, dotnet, pacman, paru ---------------------------------------------------------------------

_CONDA_ACCEPTED = {"--envs", "--all", "--json", "--offline", "--override-channels", "--show", "--show-sources",
                   "--describe", "--get", "--validate", "--set", "--add", "--append", "--prepend", "--remove",
                   "--remove-key", "--write-default", "--file", "--name", "--prefix", "--channel", "--yes",
                   "--quiet", "--verbose", "--dry-run", "--force", "--force-reinstall", "--no-deps",
                   "--update-deps", "--freeze-installed", "--revision", "--solver", "--repodata-fn", "--clobber",
                   "--insecure", "--copy", "--download-only", "--explicit", "--export", "--revisions",
                   "--packages", "--tarballs", "--index-cache", "--tempfiles", "--logfiles", "--force-pkgs-dirs",
                   "--system", "--env", "--help", "--version", "--clone", "--no-capture-output", "--live-stream",
                   "--cwd", "--dev"}
_CONDA_VALUED = {"-n", "--name", "-p", "--prefix", "-c", "--channel", "--file", "--solver", "--revision",
                 "--repodata-fn", "--clone", "--cwd", "--set", "--add", "--append", "--prepend", "--remove",
                 "--remove-key", "--get", "--describe", "--env"}


class Conda:
    """conda: install/create/update (package-install), remove, clean,
    config, activate (package-change), ``conda run`` (runs its command)."""
    names = frozenset({"conda", "mamba", "micromamba"})

    def run(self, call: Invocation) -> CommandResult:
        words = [a.known for a in call.args]
        if words[:1] and words[0] in ("--help", "-h", "--version", "-V"):
            return information(call)
        operation = next((w for w in words if w is None or not w.startswith("-")), None)
        if operation == "run":
            index = words.index("run") + 1
            return self.run_command(call, call.args[index:])
        operands, options, order = _words_options(call.args, _CONDA_VALUED)
        unknown = [o for o in order if o not in _CONDA_ACCEPTED and not (
            not o.startswith("--") and all(c in "npyqvcfkdh" for c in o[1:]))]
        if unknown:
            return unmodeled_options(call, unknown)
        if options.keys() & {"--help", "-h"}:
            return information(call)
        rest = [w.known for w in operands[1:]]
        names = [a for a in operands[1:]]
        dry = "--dry-run" in options
        if operation is None and operands:
            return _done(call, [_unreadable(call, f"the subcommand {operands[0].describe()}", possible=True)])
        if operation in ("list", "info", "search", "help", "doctor", "compare", "notices") or \
                operation == "env" and "list" in rest:
            return _done(call, [])
        if operation == "config" and options.keys() & {"--show", "--show-sources", "--describe", "--get",
                                                        "--validate"} and not options.keys() & {
                "--set", "--add", "--append", "--prepend", "--remove", "--remove-key", "--write-default"}:
            return _done(call, [])
        if operation == "env" and rest[:1] == ["export"]:
            return _done(call, [])
        effects: list[Effect] = []
        for value in options.get("--file", []):
            if value is not None:
                effects.append(Effect(Action.READ, call.paths.target(value.text)))
        if operation in ("install", "create", "update", "upgrade") or operation == "env" and \
                set(rest) & {"create", "update"}:
            if dry:
                return _done(call, effects)
            effects += _index_downloads(call, options, ("-c", "--channel"))
            effects.append(_package("package-install", "conda packages",
                                    [n for n in names if n.known not in ("create", "update")],
                                    "from the environment file"))
            return _done(call, effects)
        if operation in ("remove", "uninstall", "clean", "config", "activate", "deactivate", "init", "rename") or \
                operation == "env" and "remove" in rest:
            if dry:
                return _done(call, effects)
            if operation in ("remove", "uninstall") or operation == "env":
                environment = [v for v in options.get("-n", []) + options.get("--name", []) if v is not None]
                effects.append(_package("package-uninstall", "conda packages or environments",
                                        ([n for n in names if n.known not in ("env", "remove")] + environment)[:3]))
            else:
                effects.append(_package("package-change", "conda packages, environments or configuration",
                                        names[:3]))
            return _done(call, effects)
        return unmodeled_options(call, [f"conda {operation}"])

    def run_command(self, call: Invocation, args: tuple[Arg, ...]) -> CommandResult:
        valued = {"-n", "--name", "-p", "--prefix", "--cwd"}
        index, directory = 0, None
        while index < len(args) and args[index].known is not None and args[index].known.startswith("-"):
            word = args[index].known
            name, sep, value = word.partition("=")
            if name in ("--help", "-h"):
                return information(call)
            if name in valued:
                if sep:
                    found = Text.literal(value)
                elif index + 1 < len(args):
                    index += 1
                    found = args[index].text
                else:
                    return broken(call, f"argument {name}: expected one argument")
                if name == "--cwd":
                    directory = found
            elif name not in ("-v", "--no-capture-output", "--live-stream", "--dev", "-vv"):
                return unmodeled_options(call, [name])
            index += 1
        tail = args[index:]
        if not tail:
            return broken(call, "the command to run is missing")
        return CommandResult(status=Status.UNKNOWN, then=argv_run(tuple(tail), directory=directory))


_DOTNET_ACCEPTED = {"--clear", "--list", "--info", "--list-sdks", "--list-runtimes", "--configuration", "--framework", "--runtime",
                    "--output", "--verbosity", "--no-restore", "--no-build", "--force", "--interactive", "--no-logo",
                    "--nologo", "--source", "--version", "--global", "--local", "--tool-path", "--tool-manifest",
                    "--add-source", "--ignore-failed-sources", "--prerelease", "--api-key", "--symbol-api-key",
                    "--symbol-source", "--skip-duplicate", "--disable-buffering", "--timeout", "--serviceable",
                    "--self-contained", "--no-self-contained", "--use-current-runtime", "--use-lock-file",
                    "--locked-mode", "--configfile", "--name", "--include-source", "--include-symbols", "--filter",
                    "--logger", "--results-directory", "--collect", "--settings", "--arch", "--os",
                    "--verify-no-changes", "--help", "--project", "--package"}
_DOTNET_VALUED = {"-c", "--configuration", "-f", "--framework", "-r", "--runtime", "-o", "--output", "-v",
                  "--verbosity", "-s", "--source", "--version", "--tool-path", "--tool-manifest", "--add-source",
                  "-k", "--api-key", "--symbol-api-key", "-ss", "--symbol-source", "-t", "--timeout",
                  "--configfile", "-n", "--name", "--filter", "-l", "--logger", "--results-directory",
                  "--collect", "--settings", "-a", "--arch", "--os", "--project", "--package"}


class Dotnet:
    """dotnet: build, test, msbuild, pack, publish run the project's build
    code and tests (execution.code-unavailable); list, sln list report; restore,
    add, remove, tool install/update/uninstall, nuget sources, workload
    changes are package-change; ``run``, ``exec``, ``tool run`` run code that
    is not analyzed; ``nuget push`` uploads; publish, pack, new, format write."""
    names = frozenset({"dotnet"})

    def run(self, call: Invocation) -> CommandResult:
        words = [a.known for a in call.args]
        if not words or words[0] in ("--help", "-h", "-?", "--version", "--info", "--list-sdks", "--list-runtimes"):
            return information(call)
        operands, options, order = _words_options(call.args, _DOTNET_VALUED)
        unknown = [o for o in order if o not in _DOTNET_ACCEPTED and not re.match(
            r"(?i)^-(?:p|property|m|maxcpucount|bl|binarylogger|t|target|verbosity|v)(?:[:=]|$)", o) and not (
            not o.startswith("--") and all(c in "cfrovnsaklgd" for c in o[1:]))]
        operation = operands[0].known if operands else None
        rest = [a.known for a in operands[1:]]
        if operation in ("run", "exec") or operation == "tool" and "run" in rest:
            # Arguments after the project are the program's: not dotnet options.
            return _done(call, [_unreadable(call, "the .NET program", possible=False)])
        if unknown:
            return unmodeled_options(call, unknown)
        if options.keys() & {"--help", "-h", "-?"}:
            return information(call)
        if operation is None:
            return _done(call, [_unreadable(call, f"the subcommand {operands[0].describe()}", possible=True)]
                         if operands else [])
        if operation in ("build", "test", "msbuild"):
            # MSBuild targets of the project, and its tests: code that cannot be read (as javac, pytest).
            return _done(call, [_unreadable(call, f"the project's build and test code (dotnet {operation})",
                                            possible=False)])
        if operation in ("help", "list", "clean", "sdk", "--info"):
            return _done(call, [])
        if operation == "sln":
            return _done(call, [] if "list" in rest else [_package("package-change", "solution membership", [])])
        if operation == "remove" or operation == "tool" and "uninstall" in rest:
            return _done(call, [_package("package-uninstall", ".NET packages or tools", operands[1:4])])
        if operation in ("restore", "add") or operation == "tool" and set(rest) & {"install", "update", "restore"}:
            return _done(call, [_package("package-change", ".NET packages or tools", operands[1:4])])
        clears = options.keys() & {"--clear"} or "-c" in options and operation == "nuget" and "locals" in rest
        if operation in ("tool", "nuget", "workload") and set(rest) & {"list", "search", "locals"} and not \
                set(rest) & {"clear"} and not clears:
            return _done(call, [])
        if operation == "nuget" and "push" in rest:
            files = [a for a in operands[2:]]
            source = (options.get("-s") or options.get("--source") or [None])[-1]
            destination = source.text if source is not None else Text.literal("https://api.nuget.org/v3/index.json")
            holder = CommandResult()
            request = _Request()
            for arg in files:
                request.file(call, arg.text, holder, arg.describe())
            if options.get("-k") or options.get("--api-key"):
                request.credentials.append("the API key option")
                request.visible.append("the API key option")
            return _done(call, holder.effects + request.effects(call, destination, url(destination)))
        if operation == "workload" and "uninstall" in rest:
            return _done(call, [_package("package-uninstall", ".NET workloads", operands[2:4])])
        if operation == "nuget" and set(rest) & {"add", "remove", "update", "enable", "disable", "delete",
                                                 "locals"} or operation == "workload" and set(rest) & {
                "install", "uninstall", "update", "restore", "repair", "clean"}:
            return _done(call, [_package("package-change", ".NET package sources, packages or workloads", [])])
        if operation in ("publish", "pack"):
            built = _unreadable(call, f"the project's build code (dotnet {operation})", possible=False)
            output = (options.get("-o") or options.get("--output") or [None])[-1]
            if output is None:
                return _done(call, [built])
            return _done(call, [built, Effect(Action.CREATE, call.paths.target(output.text))])
        if operation in ("new", "format"):
            if operation == "format" and "--verify-no-changes" in options:
                return _done(call, [])
            return _done(call, [Effect(Action.WRITE, call.paths.target(Text.literal(".")),
                                       Value.opaque(TextKind.ANY, "generated files" if operation == "new" else
                                                    "formatted files"), recursive=True, clobbers=False)])
        return unmodeled_options(call, [f"dotnet {operation}"])


_PACMAN_LONG = {"--query": "Q", "--sync": "S", "--remove": "R", "--upgrade": "U", "--search": "s", "--info": "i",
                "--list": "l", "--refresh": "y", "--sysupgrade": "u", "--clean": "c", "--database": "D",
                "--files": "F", "--deptest": "T"}
_PACMAN_ACCEPTED = {'--query', '--sync', '--remove', '--upgrade', '--database', '--files', '--deptest', '--refresh',
                    '--sysupgrade', '--search', '--info', '--list', '--groups', '--check', '--owns', '--clean',
                    '--recursive', '--nosave', '--unneeded', '--noconfirm', '--needed', '--downloadonly', '--print',
                    '--print-format', '--quiet', '--verbose', '--dbpath', '--root', '--sysroot', '--config',
                    '--cachedir', '--gpgdir', '--logfile', '--overwrite', '--ignore', '--ignoregroup', '--color',
                    '--noprogressbar', '--nodeps', '--assume-installed', '--asdeps', '--asexplicit', '--help',
                    '--version', '--confirm', '--explicit', '--deps', '--foreign', '--native', '--upgrades'}
_PACMAN_VALUED = {"--dbpath", "--root", "--sysroot", "--config", "--cachedir", "--gpgdir", "--logfile",
                  "--overwrite", "--ignore", "--ignoregroup", "--color", "--assume-installed", "--print-format",
                  "-b", "-r"}


class Pacman:
    """pacman/paru (v1's contract): -R and -Sc change packages; -U, -S
    (without -s, -i, -l), -Sy, -Su install; -Q, -T and -D checks read what is
    installed (system.read); -Ss, -Si, -Sl, -Sg and -F look up the
    repositories' catalog (nothing); ``--print`` simulates (system.read). Bare paru is
    ``paru -Syu``."""
    names = frozenset({"pacman", "paru", "yay"})
    platform = "posix"

    def run(self, call: Invocation) -> CommandResult:
        words = [a.known for a in call.args]
        if any(w in ("--help", "-h", "--version", "-V") for w in words):
            return information(call)
        accepted = _PACMAN_ACCEPTED | ({'--devel', '--skipreview', '--norebuild', '--rebuild', '--sudoloop', '--aur',
                                        '--repo', '--gendb', '--cleanafter'} if call.name != "pacman" else set())
        shorts = "QSRUDFTVsyuilqcgkpobdnrvhemtwa" if call.name != "pacman" else "QSRUDFTVsyuilqcgkpobdnrvhemtw"
        operands, options, order = _words_options(call.args, _PACMAN_VALUED)
        unknown = [o for o in order if o not in accepted and not (not o.startswith("--") and all(
            c in shorts for c in o[1:]))]
        if unknown:
            return unmodeled_options(call, unknown)
        if None in words:
            return _done(call, [_unreadable(call, "an operation that is not known", possible=True)])
        flags = "".join(o[1:] for o in order if not o.startswith("--")) + "".join(
            _PACMAN_LONG.get(o, "") for o in order)
        if not flags and call.name != "pacman" and not operands:
            flags = "Syu"
        if "--print" in options or "p" in flags and ("S" in flags or "U" in flags):
            # What would be downloaded and installed: a simulation, more than a probe.
            return _done(call, [Effect(Action.READ, SystemTarget("packages"))])
        packages = [a for a in operands]
        if "R" in flags:
            return _done(call, [_package("package-uninstall", "packages", packages)])
        if "S" in flags and "c" in flags:
            return _done(call, [_package("package-change", "packages", packages, "cached packages")])
        if "U" in flags or "S" in flags and (not set(flags) & {"s", "i", "l", "g"} or "y" in flags or "u" in flags):
            effects = [Effect(Action.READ, call.paths.target(a.text)) for a in packages if "U" in flags and not (
                a.known or "").startswith(("http://", "https://"))]
            effects += _downloads(call, packages if "U" in flags else [], runs_code=False)
            effects.append(_package("package-install", "packages", packages, "system upgrade" if "u" in flags else
                                    None))
            return _done(call, effects)
        if "D" in flags and options.keys() & {"--asdeps", "--asexplicit"}:
            return _done(call, [_package("package-change", "packages", packages)])
        if "Q" in flags or "T" in flags or "D" in flags:
            # What is installed here: system information, as which reads the PATH.
            return _done(call, [Effect(Action.READ, SystemTarget("packages"))])
        if "S" in flags or "F" in flags and "y" not in flags:
            return _done(call, [])          # the repositories' catalog (-Ss, -Si, -Sl, -Sg, -F): nothing of this machine
        if "F" in flags:
            return _done(call, [_package("package-change", "package file database", [])])
        return unmodeled_options(call, [f"{call.name} {' '.join(order) or '(no operation)'}"])


# Windows variants --------------------------------------------------------------------------------

class WindowsNpm(Npm):
    platform = "windows"


class WindowsNpx(Npx):
    platform = "windows"


class WindowsPnpm(Pnpm):
    platform = "windows"


class WindowsYarn(Yarn):
    platform = "windows"


class WindowsPip(Pip):
    platform = "windows"


class WindowsTwine(Twine):
    platform = "windows"


class WindowsPytest(Pytest):
    platform = "windows"


class WindowsConda(Conda):
    platform = "windows"


class WindowsDotnet(Dotnet):
    platform = "windows"


WINDOWS = (WindowsNpm(), WindowsNpx(), WindowsPnpm(), WindowsYarn(), WindowsPip(), WindowsTwine(), WindowsPytest(),
           WindowsMake(), WindowsConda(), WindowsDotnet())
POSIX = (Npm(), Npx(), Pnpm(), Yarn(), Pip(), Twine(), Pytest(), Conda(), Dotnet(), Pacman())
