"""Programming-language package managers and build tools, judged as pip
(``packages.py``):

- adding and installing packages is system.package-install, removing them
  system.package-uninstall, updating the lock file, caches, configuration
  and the project's manifest system.package-change;
- packages from the default index are no reported download (``cargo
  install ripgrep``, ``go get example.com/m``); an index or registry the
  command names is (``--index URL``, ``-Source URL``), and a package named
  by URL is downloaded and its code runs unread;
- what the project has installed (``cargo tree``, ``gem list``) and dry runs
  report nothing: each project has its own packages;
- building and testing runs the project's code (build scripts, procedural
  macros, plugins, tests: ``cargo build``, ``gradle build``, ``mvn package``,
  ``go test``), and so does a task, script or goal the project or a plugin
  defines (``gradlew custom``, ``composer run lint``, ``mvn exec:java``) and
  a program it runs (``cargo run``, ``go run``): code that cannot be read
  (execution.code-unavailable), as pytest and make. Information tasks
  (``gradle tasks``, ``mvn dependency:tree``, ``cargo tree``) and dry runs
  report nothing; ``go build`` runs no project code; a command run in the project's environment
  (``poetry run pytest``, ``uv run x.py``, ``bundle exec rake``) is
  analyzed as that command;
- publishing sends the package (network.upload).

Models: mvn/mvnw, gradle/gradlew, cargo, go, gem, bundle/bundler, poetry,
uv/uvx, composer, bun/bunx, nuget (POSIX and Windows). Rare verbs and
options are execution.unknown-option.
"""
from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass, field

from ..core.effects import Action, Effect
from ..core.network import url
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import ARGV, CommandResult, Invocation, argv_run, broken, information, unmodeled_options
from .network import _Request
from .packages import _PUBLISH_SCRIPTS, _done, _downloads, _folder_reads, _in, _index_downloads, _lifecycle, \
    _NoPackage, _npx, _package, _runs_in, _script_run, _unreadable

INSTALL, UNINSTALL, CHANGE, QUIET, RUN, EXEC, PUBLISH, FORMAT, SELF, DELEGATE, BUILD = (
    "install", "uninstall", "change", "quiet", "run", "exec", "publish", "format", "self", "delegate", "build")


def _flags(text: str) -> frozenset[str]:
    return frozenset(text.split())


@dataclass(frozen=True)
class Tool:
    """A verb-driven language package manager (``cargo VERB``). ``verbs``
    maps a verb to its kind or to a table of second words (``"": `` the verb
    alone). ``custom``: what an unknown verb is (a task or script of the
    project: code that cannot be read), or None (execution.unknown-option)."""
    names: tuple[str, ...]
    subject: str                                  # "Rust packages"
    manifest: str                                 # "Cargo.toml"
    verbs: dict[str, object]
    flags: frozenset[str]
    valued: frozenset[str] = frozenset()
    dry: frozenset[str] = frozenset()
    index: tuple[str, ...] = ()                   # options naming an index or registry
    reads: tuple[str, ...] = ()
    writes: tuple[str, ...] = ()
    folders: tuple[str, ...] = ()                 # -C DIR: works there (reads it, as cd)
    moves: tuple[str, ...] = ()                   # of folders, those that change the working directory
    requires: dict[str, tuple[str, ...]] = field(default_factory=dict)  # verb needing packages -> options instead
    custom: str | None = None                     # "script", "task"
    registry: str = ""                            # where publish sends by default
    secrets: tuple[str, ...] = ()                 # options holding a token or password
    fold: bool = False                            # case-insensitive options (nuget -Source)
    attached: str | None = None                   # regex of options with attached values (-Dk=v)
    clusters: str = ""                            # short flags that may be clustered (-vv)
    help_words: frozenset[str] = frozenset({"-h", "--help", "help", "-V", "--version", "version"})
    platform: str = "posix"


def _parse(call: Invocation, tool: Tool, args: tuple[Arg, ...]) \
        -> tuple[list[Arg], dict[str, list[Arg | None]], list[str]]:
    operands: list[Arg] = []
    options: dict[str, list[Arg | None]] = {}
    unknown: list[str] = []
    accepted = tool.flags | tool.valued | tool.dry
    folded = {o.casefold(): o for o in accepted} if tool.fold else {}
    index = 0
    while index < len(args):
        arg = args[index]
        word = arg.known
        index += 1
        if word == "--":
            operands.extend(args[index - 1:])        # kept: the program's arguments follow
            break
        if word is None or not word.startswith("-") or word == "-":
            operands.append(arg)
            continue
        if tool.attached and re.fullmatch(tool.attached, word):
            options.setdefault(word.split("=")[0][:2], []).append(Arg(Text.literal(word[2:])))
            continue
        name, equals, value = word.partition("=")
        known = folded.get(name.casefold()) if tool.fold else (name if name in accepted else None)
        if known is None and tool.clusters and re.fullmatch(f"-[{tool.clusters}]+", name):
            for c in name[1:]:
                options.setdefault(f"-{c}", []).append(None)
            continue
        if known is None:
            unknown.append(name)
            continue
        if known in tool.valued and not equals:
            if index < len(args):
                options.setdefault(known, []).append(args[index])
                index += 1
            else:
                unknown.append(name)
            continue
        options.setdefault(known, []).append(Arg(Text.literal(value)) if equals else None)
    return operands, options, unknown


def _moving_folder(tool: Tool, args: tuple[Arg, ...]) -> Arg | None:
    """The last folder option that changes the working directory, among the
    options before the verb."""
    found = None
    index = 0
    while index < len(args):
        word = args[index].known
        if word is None or not word.startswith("-") or word == "--":
            break
        name, equals, value = word.partition("=")
        if name in tool.moves:
            if equals:
                found = Arg(Text.literal(value))
            elif index + 1 < len(args):
                found = args[index + 1]
        index += 2 if name in tool.valued and not equals else 1
    return None if found is None or found.known == "" else found


class _MovedPaths:
    """Paths of a call moved to another folder: relative ones are in it."""
    def __init__(self, call: Invocation, cwd: Text):
        self.outer, self._call, self._cwd = call.paths, call, cwd
        self.style = call.paths.style

    def resolve(self, text: Text):  # type: ignore[no-untyped-def]
        return self.outer.resolve(_in(self._call, self._cwd, text))

    def target(self, text: Text):  # type: ignore[no-untyped-def]
        return self.outer.target(_in(self._call, self._cwd, text))

    # The rest is about content and secrets, not where a path is.
    def secret(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.outer.secret(*args, **kwargs)

    def holds_secret(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.outer.holds_secret(*args, **kwargs)

    def written_secret(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.outer.written_secret(*args, **kwargs)

    def written(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.outer.written(*args, **kwargs)

    def credential_file(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.outer.credential_file(*args, **kwargs)

    def credential_header(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.outer.credential_header(*args, **kwargs)

    def credentials_below(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.outer.credentials_below(*args, **kwargs)

    def file_holds_secret(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.outer.file_holds_secret(*args, **kwargs)

    def whitelisted(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.outer.whitelisted(*args, **kwargs)

    def remote_target(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.outer.remote_target(*args, **kwargs)

    def code_policy(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.outer.code_policy(*args, **kwargs)


def moved_call(call: Invocation, folder: Arg) -> Invocation:
    """The call as run from ``folder`` (relative to its working directory)."""
    cwd = _in(call, call.cwd, folder.text)
    return dataclasses.replace(call, cwd=cwd, paths=_MovedPaths(call, cwd))


def runs_moved(moved: Invocation, original: Invocation, result: CommandResult) -> CommandResult:
    """What the moved call runs starts in its folder too."""
    result = _runs_in(moved, original, result)
    then = result.then
    if then is not None and then.code == ARGV and then.remote is None and then.directory is None:
        # Started in the folder the call already read: no cd of its own to report again.
        result.then = dataclasses.replace(then, directory=moved.cwd)
    elif then is not None and then.language is None and moved.cwd.known is not None:
        result.then = _runs_in(moved, original, CommandResult(runs=[then])).runs[0]
    return result


def _program_args(operands: list[Arg]) -> list[Arg]:
    """Operands without the ``--`` that separates a program's arguments."""
    return [a for a in operands if a.known != "--"]


def _publish(call: Invocation, tool: Tool, options: dict[str, list[Arg | None]], what: str) -> list[Effect]:
    request = _Request()
    request.sent.append(what)
    for name in tool.secrets:
        if options.get(name):
            request.credentials.append(f"the {name} option")
            request.visible.append(f"the {name} option")
    destination = next((v.text for n in tool.index for v in reversed(options.get(n, [])) if v is not None), None)
    text = destination if destination is not None else Text.literal(tool.registry or f"the registry of {call.name}")
    return request.effects(call, text, url(text, default_scheme=None))


class ToolModel:
    def __init__(self, tool: Tool):
        self.tool = tool
        self.names = frozenset(tool.names)
        self.platform = tool.platform

    def run(self, call: Invocation) -> CommandResult:
        folder = _moving_folder(self.tool, call.args)
        if folder is None:
            return self.run_here(call)
        # uv --directory DIR, bun --cwd DIR, cargo -C DIR: the tool works in DIR, and so does what it runs.
        moved = moved_call(call, folder)
        return runs_moved(moved, call, self.run_here(moved))

    def run_here(self, call: Invocation) -> CommandResult:
        t = self.tool
        args = call.args
        norm = (lambda w: w.casefold()) if t.fold else (lambda w: w)
        helps = {norm(h) for h in t.help_words}
        if len(args) == 1 and args[0].known is not None and norm(args[0].known) in helps:
            return information(call)
        operands, options, unknown = _parse(call, t, args)
        if not operands or operands[0].known == "--":
            if unknown:
                return unmodeled_options(call, unknown)
            if options.keys() & helps or not t.verbs.get(""):
                return information(call)
            return self.kind(call, t.verbs[""], "", [], options)  # type: ignore[arg-type]
        verb_arg, rest = operands[0], operands[1:]
        if verb_arg.known is None:
            return _done(call, [_unreadable(call, f"the subcommand {verb_arg.describe()}", possible=True)])
        verb = norm(verb_arg.known)
        if verb in helps:
            return information(call)
        kind = t.verbs.get(verb)
        last = verb_arg
        if isinstance(kind, dict):
            second = rest[0].known if rest else ""
            if second is None:
                return _done(call, [_unreadable(call, f"{verb} {rest[0].describe()}", possible=True)])
            sub = kind.get(norm(second))
            if sub is None:
                return unmodeled_options(call, [*unknown, f"{call.name} {verb} {second}"])
            kind, verb = sub, f"{verb} {second}".strip()
            if second:
                last, rest = rest[0], rest[1:]
        if kind is None and t.custom is None:
            return unmodeled_options(call, [*unknown, f"{call.name} {verb_arg.known}"])
        if kind in (RUN, EXEC, DELEGATE) or kind is None:
            # What follows the verb is the program's or the script's: its own words.
            position = next(i for i, a in enumerate(args) if a is last)
            _, options, unknown = _parse(call, t, args[:position])
            if unknown:
                return unmodeled_options(call, unknown)
            rest = list(args[position + 1:])
            if kind is not None:
                rest = self._leading(call, rest, options)
            if kind is None:
                return self.custom_verb(call, verb_arg, rest, options)
            return self.kind(call, kind, verb, rest, options)  # type: ignore[arg-type]
        if unknown:
            return unmodeled_options(call, unknown)
        if options.keys() & helps:
            return information(call)
        return self.kind(call, kind, verb, [a for a in rest if a.known != "--"], options)  # type: ignore[arg-type]

    def _leading(self, call: Invocation, rest: list[Arg], options: dict[str, list[Arg | None]]) -> list[Arg]:
        """The verb's own options before the program (``uv run --with X
        CMD``): moved into ``options``; the program's words stay."""
        t = self.tool
        index = 0
        while index < len(rest):
            word = rest[index].known
            if word is None or not word.startswith("-") or word == "--":
                break
            name, equals, value = word.partition("=")
            if name not in t.flags | t.valued | t.dry:
                break
            if name in t.valued and not equals:
                if index + 1 >= len(rest):
                    break
                options.setdefault(name, []).append(rest[index + 1])
                index += 2
                continue
            options.setdefault(name, []).append(Arg(Text.literal(value)) if equals else None)
            index += 1
        return rest[index:]

    def custom_verb(self, call: Invocation, verb: Arg, rest: list[Arg], options) -> CommandResult:
        """A verb the tool does not have: the project's task or script."""
        return self.done(call, options, [_unreadable(
            call, f"the {self.tool.custom} {verb.describe()} of {self.tool.manifest}", possible=True)])

    def done(self, call: Invocation, options: dict[str, list[Arg | None]], effects: list[Effect],
             runs=None, then=None) -> CommandResult:
        t = self.tool
        head = _folder_reads(dataclasses.replace(call, paths=getattr(call.paths, "outer", call.paths)), options,
                             t.folders)
        for name in t.reads:
            head += [Effect(Action.READ, call.paths.target(v.text)) for v in options.get(name, []) if v is not None]
        for name in t.writes:
            head += [Effect(Action.WRITE, call.paths.target(v.text), Value.opaque(TextKind.ANY, f"output of {call.name}"))
                     for v in options.get(name, []) if v is not None]
        return _done(call, head + effects, runs, then)

    def kind(self, call: Invocation, kind: str, verb: str, rest: list[Arg],
             options: dict[str, list[Arg | None]]) -> CommandResult:
        t = self.tool
        if options.keys() & t.dry and kind not in (RUN, EXEC, DELEGATE):
            return self.done(call, options, [])
        packages = [a for a in rest if a.known is None or not a.known.startswith("-")]
        if verb in t.requires and not packages and not options.keys() & set(t.requires[verb]):
            return broken(call, f"the following required arguments were not provided: packages ({verb})")
        if kind == QUIET:
            return self.done(call, options, [])
        if kind == BUILD:
            return self.done(call, options, [_unreadable(call, f"the project's build and test code ({call.name} "
                                                               f"{verb})", possible=False)])
        if kind == INSTALL:
            effects = _downloads(call, packages, runs_code=True) + _index_downloads(call, options, t.index)
            return self.done(call, options, effects + [_package("package-install", t.subject, packages,
                                                                  f"from {t.manifest}")])
        if kind == SELF:
            return self.done(call, options, [_package("package-install", call.name, [], "a new version")])
        if kind == UNINSTALL:
            return self.done(call, options, [_package("package-uninstall", t.subject, packages,
                                                      "packages not needed")])
        if kind == CHANGE:
            effects = _index_downloads(call, options, t.index)
            return self.done(call, options, effects + [_package("package-change", t.subject, packages[:3],
                                                                  verb or t.manifest)])
        if kind == FORMAT:
            # fmt keeps what the code does; fix (cargo fix, go fix) changes it.
            return self.done(call, options, [Effect(Action.WRITE, call.paths.target(Text.literal(".")),
                                                    Value.opaque(TextKind.ANY, "formatted files"), recursive=True,
                                                    clobbers=False, keeps_meaning=verb == "fmt")])
        if kind == PUBLISH:
            where = packages[0].describe() if packages else "the current directory"
            return self.done(call, options, _publish(call, t, options, f"the package in {where}"))
        if kind == RUN:
            program = [a for a in _program_args(rest) if a.known is None or not a.known.startswith("-")]
            what = f"{verb} {program[0].describe()}" if program else verb
            return self.done(call, options, [_unreadable(call, what, possible=False)])
        if kind == EXEC:
            program = _program_args(rest)
            if not program:
                return broken(call, "no command given")
            return self.done(call, options, [], then=argv_run(tuple(program)))
        if kind == DELEGATE:
            return self.delegate(call, verb, rest, options)
        raise AssertionError(kind)

    def delegate(self, call: Invocation, verb: str, rest: list[Arg], options) -> CommandResult:
        raise AssertionError(verb)


# cargo -------------------------------------------------------------------------------------------

_CARGO_VERBS: dict[str, object] = {
    **dict.fromkeys(("build", "b", "check", "c", "test", "t", "bench", "doc", "d", "clippy", "package"), BUILD),
    **dict.fromkeys(("clean", "tree", "metadata", "search", "info", "pkgid", "locate-project", "verify-project",
                     "read-manifest", "version", "report", "--list"), QUIET),
    "run": RUN, "r": RUN, "install": INSTALL, "add": INSTALL, "uninstall": UNINSTALL, "remove": UNINSTALL,
    "rm": UNINSTALL, "update": CHANGE, "fetch": CHANGE, "generate-lockfile": CHANGE, "vendor": CHANGE,
    "new": CHANGE, "init": CHANGE, "fix": FORMAT, "fmt": FORMAT, "publish": PUBLISH, "yank": PUBLISH,
    "owner": PUBLISH, "login": CHANGE, "logout": CHANGE,
}
_CARGO = Tool(
    ("cargo",), "Rust packages", "Cargo.toml", _CARGO_VERBS,
    _flags("-v --verbose -q --quiet --frozen --locked --offline --release -r --all-features --no-default-features "
           "--workspace --all --lib --bins --examples --tests --benches --all-targets --no-run --no-fail-fast "
           "--keep-going --timings --dev -D --build --force -f --allow-dirty --allow-staged --no-verify --no-deps "
           "--document-private-items --open --check --edges --duplicates -d --invert -i --prefix --depth --undo "
           "--aggressive --recursive --locked --list --debug --no-track --all-targets --broken-code --edition "
           "--edition-idioms --vcs-ignore --bin-only -Zunstable-options --ignore-rust-version --optional "
           "--no-optional --tests"),
    _flags("--color --config -Z -C --manifest-path --target --features -F -p --package --bin --example --test "
           "--bench -j --jobs --target-dir --profile --message-format --git --branch --tag --rev --path --root "
           "--index --registry --vers --version --token --name --vcs --precise --format --exclude --rename "
           "--target-triple --rustc --toolchain -e --exclude-dev --filter-platform"),
    dry=_flags("--dry-run -n"),
    index=("--index", "--registry", "--git"), reads=("--manifest-path", "--path"), folders=("-C",), moves=("-C",),
    custom="subcommand", registry="https://crates.io/", secrets=("--token",), clusters="vq",
    requires={"add": ("--git", "--path"), "remove": (), "rm": ()},
)


class CargoModel(ToolModel):
    def run(self, call):
        if call.args and call.args[0].known is not None and call.args[0].known.startswith("+"):
            call = dataclasses.replace(call, args=call.args[1:])      # cargo +nightly build: the toolchain
        return super().run(call)

    def custom_verb(self, call, verb, rest, options):
        # cargo NAME runs the program cargo-NAME.
        return self.done(call, options, [_unreadable(call, f"the program cargo-{verb.describe()}", possible=False)])


# go ----------------------------------------------------------------------------------------------

_GO_MOD = {"tidy": CHANGE, "download": CHANGE, "init": CHANGE, "edit": CHANGE, "vendor": CHANGE, "graph": QUIET,
           "why": QUIET, "verify": QUIET}
_GO_WORK = {"init": CHANGE, "use": CHANGE, "sync": CHANGE, "edit": CHANGE, "vendor": CHANGE}
_GO_TOOLS = frozenset("addr2line asm buildid cgo compile covdata cover dist doc fix link nm objdump pack pprof "
                      "test2json trace vet".split())
_GO_VERBS: dict[str, object] = {
    **dict.fromkeys(("build", "vet", "list", "doc", "version", "help", "bug", "telemetry", "clean"), QUIET),
    "test": BUILD,
    "run": RUN, "generate": RUN, "install": INSTALL, "get": INSTALL, "fmt": FORMAT, "fix": FORMAT, "mod": _GO_MOD,
    "work": _GO_WORK, "env": DELEGATE, "tool": DELEGATE,
}
_GO = Tool(
    ("go",), "Go packages", "go.mod", _GO_VERBS,
    _flags("-v -x -a -race -msan -asan -cover -trimpath -linkshared -modcacherw -short -failfast -benchmem -json "
           "-u -t -d -i -l -w -m -e -deps -test -export -find -compiled -fuzzminimizetime -cache -modcache "
           "-testcache -fuzzcache -work -fix -json -r -s -insecure -buildvcs -unset -changed -n -retracted "
           "-reuse -go"),
    _flags("-o -C -p -tags -ldflags -gcflags -asmflags -mod -modfile -buildmode -compiler -installsuffix -pkgdir "
           "-toolexec -exec -overlay -pgo -covermode -coverpkg -coverprofile -cpuprofile -memprofile -blockprofile "
           "-mutexprofile -trace -outputdir -run -skip -bench -benchtime -count -cpu -timeout -parallel -fuzz "
           "-fuzztime -f -require -droprequire -replace -dropreplace -exclude -dropexclude -module -godebug "
           "-toolchain -vet -shuffle -list"),
    index=(), writes=("-o", "-coverprofile", "-cpuprofile", "-memprofile", "-trace"), folders=("-C",), moves=("-C",),
)


class GoModel(ToolModel):
    def kind(self, call, kind, verb, rest, options):
        if verb in ("build", "test", "install", "get", "run", "generate") and "-n" in options or \
                verb == "test" and "-list" in options:          # lists the tests, runs none
            return self.done(call, options, [])         # prints the commands only
        if verb == "generate":
            return self.done(call, options, [_unreadable(call, "the //go:generate commands", possible=True)])
        if verb == "clean" and options.keys() & {"-cache", "-modcache", "-testcache", "-fuzzcache"} \
                and "-n" not in options:
            # Empties Go's caches (the module cache: every downloaded module), as pip cache purge.
            caches = sorted(options.keys() & {"-cache", "-modcache", "-testcache", "-fuzzcache"})
            return self.done(call, options, [_package("package-change", "Go caches",
                                                      [Arg(Text.literal(c)) for c in caches])])
        if verb == "run":
            program = [a for a in rest if a.known is None or not a.known.startswith("-")]
            if not program:
                return broken(call, "no go files listed")
            return self.done(call, options, [_unreadable(call, f"the program {program[0].describe()}",
                                                         possible=False)])
        return super().kind(call, kind, verb, rest, options)

    def delegate(self, call, verb, rest, options):
        if verb == "env":
            if options.keys() & {"-w", "-u"} or any(a.known in ("-w", "-u") for a in rest):
                return self.done(call, options, [_package("package-change", "Go environment", rest[:2])])
            return self.done(call, options, [])
        name = next((a for a in rest if a.known is None or not a.known.startswith("-")), None)
        if name is None or name.known in _GO_TOOLS:
            return self.done(call, options, [])
        return self.done(call, options, [_unreadable(call, f"the tool {name.describe()}", possible=True)])


# gem, bundle -------------------------------------------------------------------------------------

_GEM_VERBS: dict[str, object] = {
    **dict.fromkeys(("list", "search", "info", "query", "specification", "spec", "contents", "dependency",
                     "environment", "env", "which", "outdated", "help", "build", "check", "stale", "lock",
                     "open", "rdoc"), QUIET),
    "install": INSTALL, "i": INSTALL, "update": INSTALL, "uninstall": UNINSTALL, "cleanup": UNINSTALL,
    "pristine": CHANGE, "fetch": CHANGE, "unpack": CHANGE, "sources": DELEGATE, "push": PUBLISH, "yank": PUBLISH,
    "owner": PUBLISH, "signin": CHANGE, "signout": CHANGE, "cert": CHANGE, "exec": RUN, "rebuild": QUIET,
}
_GEM = Tool(
    ("gem",), "Ruby gems", "the gem list", _GEM_VERBS,
    _flags("-N --no-document --document --user-install --no-user-install --conservative --pre --prerelease "
           "--force -f --local -l --remote -r --both -b -E --env-shebang -V --verbose -q --quiet "
           "--ignore-dependencies --development --development-all --minimal-deps --default --system --clear-sources "
           "--no-http-proxy -d --details -a --all -e --exact --no-versions --versions --installed --format "
           "--no-format-executable --wrappers --no-wrappers --vendor --post-install-message --explain --dryrun "
           "--no-ri --no-rdoc --add --remove -l --list -c --clear-all -u --update --executables -x --lock "
           "--no-lock --suggestions --no-suggestions --conservative"),
    _flags("-v --version -i --install-dir -n --bindir --platform -s --source -p --http-proxy --key --host --otp "
           "-g --file --build-root --target-version --target -a --add --remove --only --without --with"),
    dry=_flags("--explain --dryrun -d"),
    index=("-s", "--source", "--host"), writes=("-i", "--install-dir", "-n", "--bindir"),
    registry="https://rubygems.org/", secrets=("--key", "--otp"),
    help_words=_flags("-h --help help --version"),
)


class GemModel(ToolModel):
    def kind(self, call, kind, verb, rest, options):
        if verb == "update" and "--system" in options:
            return self.done(call, options, [_package("package-install", "RubyGems", [], "a new version")])
        if verb == "update" and not rest and not options.keys() & self.tool.dry:
            return self.done(call, options, _index_downloads(call, options, self.tool.index) + [
                _package("package-install", self.tool.subject, [], "installed gems")])
        if verb in ("install", "i") and not rest:
            return broken(call, "Please specify at least one gem name")
        return super().kind(call, kind, verb, rest, options)

    def delegate(self, call, verb, rest, options):
        changes = [v for n in ("-a", "--add", "--remove", "-r") for v in options.get(n, []) if v is not None]
        if changes or options.keys() & {"-c", "--clear-all", "-u", "--update"}:
            return self.done(call, options, [_package("package-change", "gem sources", changes[:2], "gem sources")])
        return self.done(call, options, [])


_BUNDLE_VERBS: dict[str, object] = {
    "": INSTALL,
    **dict.fromkeys(("check", "list", "show", "info", "outdated", "version", "platform", "doctor", "help",
                     "licenses", "viz"), QUIET),
    "install": INSTALL, "i": INSTALL, "add": INSTALL, "update": INSTALL, "remove": UNINSTALL, "clean": UNINSTALL,
    "lock": CHANGE, "init": CHANGE, "package": CHANGE, "pack": CHANGE, "cache": CHANGE, "binstubs": CHANGE,
    "gem": CHANGE, "config": DELEGATE, "exec": EXEC, "e": EXEC, "console": RUN, "open": RUN,
}
_BUNDLE = Tool(
    ("bundle", "bundler"), "Ruby gems", "Gemfile", _BUNDLE_VERBS,
    _flags("--deployment --frozen --local --prefer-local --full-index --quiet --verbose --retry --no-cache "
           "--standalone --system --redownload --force --conservative --all --strict --minor --major --patch "
           "--pre --ruby --bundler --local --parseable --porcelain --only-explicit --paths --keep-source "
           "--skip-install --optional --require --strict --dry-run --no-color --no-install --update --global "
           "--delete --list --verbose -V --no-prune --keep-file-descriptors --version"),
    _flags("--path --gemfile --jobs -j --without --with --binstubs --trust-policy --shebang --source --group -g "
           "--version -v --git --branch --ref --glob --github --gemspec --retry --target-rbconfig"),
    dry=_flags("--dry-run"), index=("--source",), reads=("--gemfile",),
    help_words=_flags("-h --help help --version -v"),
)


class BundleModel(ToolModel):
    def delegate(self, call, verb, rest, options):
        action = rest[0].known if rest else None
        if action in ("set", "unset") or "--delete" in options or len(rest) >= 2 and action not in ("get", "list"):
            return self.done(call, options, [_package("package-change", "bundler configuration", rest[1:2])])
        return self.done(call, options, [])


# poetry, uv --------------------------------------------------------------------------------------

_POETRY_VERBS: dict[str, object] = {
    **dict.fromkeys(("show", "check", "search", "about", "list", "debug", "help"), QUIET), "build": BUILD,
    "install": INSTALL, "add": INSTALL, "update": INSTALL, "sync": INSTALL, "remove": UNINSTALL, "lock": CHANGE,
    "new": CHANGE, "init": CHANGE, "version": DELEGATE, "config": DELEGATE, "export": QUIET, "publish": PUBLISH,
    "run": EXEC, "shell": RUN,
    "env": {"info": QUIET, "list": QUIET, "use": CHANGE, "remove": UNINSTALL, "activate": QUIET},
    "cache": {"list": QUIET, "clear": CHANGE},
    "source": {"add": CHANGE, "remove": CHANGE, "show": QUIET},
    "self": {"update": SELF, "add": INSTALL, "remove": UNINSTALL, "install": INSTALL, "show": QUIET, "lock": CHANGE,
             "sync": INSTALL},
    "python": {"install": INSTALL, "remove": UNINSTALL, "list": QUIET},
}
_POETRY = Tool(
    ("poetry",), "Python packages", "pyproject.toml", _POETRY_VERBS,
    _flags("-n --no-interaction -q --quiet -v -vv -vvv --verbose --ansi --no-ansi --no-plugins --no-cache "
           "--no-root --no-directory --sync --all-extras --all-groups --compile --only-root --dev -D --editable -e "
           "--allow-prereleases --lock --no-update --latest -l --outdated -o --top-level -T --tree -t --why "
           "--without-hashes --without-urls --with-credentials --all --unset --local --list --skip-existing "
           "--build --check --regenerate --next-phase --short -s --full-path --strict --optional --version -V"),
    _flags("-C --directory -P --project --only --with --without -E --extras -G --group --source --python "
           "--platform -o --output -f --format -r --repository -u --username -p --password --cert --client-cert "
           "--dist-dir --name --description --author --license --dependency --dev-dependency --readme "
           "--markers --priority"),
    dry=_flags("--dry-run"), writes=("-o", "--output"), folders=("-C", "--directory", "-P", "--project"), moves=("-C", "--directory"),
    index=("-r", "--repository"), secrets=("-p", "--password"), registry="https://upload.pypi.org/legacy/",
    clusters="v", help_words=_flags("-h --help help -V --version"),
    requires={"add": (), "remove": ()},
)


class PoetryModel(ToolModel):
    def delegate(self, call, verb, rest, options):
        if verb == "version":
            return self.done(call, options, [] if not rest else [_package("package-change", "pyproject.toml",
                                                                            rest[:1])])
        if rest and len(rest) >= 2 or "--unset" in options:
            return self.done(call, options, [_package("package-change", "poetry configuration", rest[:1])])
        return self.done(call, options, [])


_UV_VERBS: dict[str, object] = {
    **dict.fromkeys(("tree", "help", "version", "export"), QUIET), "build": BUILD,
    "add": INSTALL, "sync": INSTALL, "remove": UNINSTALL, "lock": CHANGE, "init": CHANGE, "venv": CHANGE,
    "publish": PUBLISH, "run": DELEGATE, "pip": DELEGATE,
    "tool": {"install": INSTALL, "upgrade": INSTALL, "uninstall": UNINSTALL, "list": QUIET, "dir": QUIET,
             "run": DELEGATE, "update-shell": CHANGE},
    "python": {"install": INSTALL, "uninstall": UNINSTALL, "list": QUIET, "find": QUIET, "dir": QUIET,
               "pin": CHANGE, "upgrade": INSTALL},
    "cache": {"clean": CHANGE, "prune": CHANGE, "dir": QUIET},
    "self": {"update": SELF, "version": QUIET},
}
_UV_FLAGS = _flags(
    "-q --quiet -v --verbose --no-cache -n --offline --frozen --locked --no-sync --native-tls --no-progress "
    "--no-config --all-extras --no-dev --dev --only-dev --all-groups --no-default-groups -U --upgrade --refresh "
    "--reinstall --editable --no-editable --inexact --exact --script --no-project --isolated --all-packages "
    "--no-install-project --no-install-workspace --seed --system --break-system-packages --managed-python "
    "--no-managed-python --no-python-downloads --pre --prerelease --raw --no-build --no-binary --no-deps "
    "--outdated --invert --universal --no-hashes --short -h --help -V --version --compile-bytecode --check "
    "--relocatable --clear --allow-existing --force --no-workspace --bare --lib --app --package --no-package "
    "--no-readme --vcs --strict --user --require-hashes --show-version-specifiers --wheel --sdist")
_UV_VALUED = _flags(
    "--directory --project -p --python --color --extra --group --only-group --no-group --with --with-editable "
    "--with-requirements -P --upgrade-package --refresh-package --reinstall-package -i --index-url "
    "--extra-index-url --index --default-index -f --find-links --index-strategy --keyring-provider "
    "--resolution --exclude-newer --link-mode --env-file --from --package -o --output-file --format --depth "
    "--prune --token --publish-url -u --username --password --trusted-publishing --cache-dir --config-file "
    "-r --requirements --constraints -c --overrides --name --build-backend --bump --out-dir --python-platform "
    "--prompt --module -m --bounds --rev --tag --branch --tool --path --install-dir -e --target --prefix "
    "--python-version")
_UV = Tool(
    ("uv",), "Python packages", "pyproject.toml", _UV_VERBS, _UV_FLAGS, _UV_VALUED,
    dry=_flags("--dry-run"), index=("-i", "--index-url", "--extra-index-url", "--index", "--default-index", "-f",
                                    "--find-links", "--publish-url"),
    reads=("--env-file", "-r", "--requirements", "--with-requirements", "--constraints", "-c", "--overrides"),
    writes=("-o", "--output-file"), folders=("--directory", "--project"), moves=("--directory",), secrets=("--token", "--password"),
    registry="https://upload.pypi.org/legacy/", clusters="vq", help_words=_flags("-h --help help -V --version"),
    requires={"add": ("-r", "--requirements"), "remove": ()},
)


class UvModel(ToolModel):
    def delegate(self, call, verb, rest, options):
        if verb == "pip":
            from .packages import Pip
            words = [a for a in rest if a.known not in ("--system", "--break-system-packages", "--strict")]
            first = words[0].known if words else None
            if first == "compile":
                # uv pip compile INPUT... [-o OUTPUT]: reads the inputs, writes the output (else prints it).
                effects, index, tail = [], 0, words[1:]
                valued = {"-o", "--output-file", "-c", "--constraint", "--constraints", "--override", "--overrides",
                          "-p", "--python", "--python-version", "-i", "--index-url", "--extra-index-url", "-f",
                          "--find-links", "-P", "--upgrade-package", "--extra", "--group", "--resolution",
                          "--exclude-newer", "--python-platform", "--annotation-style", "--custom-compile-command"}
                while index < len(tail):
                    word = tail[index].known
                    name, equals, value = (word or "").partition("=")
                    if word is not None and word.startswith("-") and name in valued:
                        target = Arg(Text.literal(value)) if equals else (tail[index + 1] if index + 1 < len(tail)
                                                                          else None)
                        index += 1 if equals else 2
                        if target is None:
                            return broken(call, f"a value is required for '{name}'")
                        if name in ("-o", "--output-file"):
                            effects.append(Effect(Action.WRITE, call.paths.target(target.text),
                                                  Value.opaque(TextKind.ANY, "pinned requirements")))
                        elif name in ("-c", "--constraint", "--constraints", "--override", "--overrides"):
                            effects.append(Effect(Action.READ, call.paths.target(target.text)))
                        continue
                    if word is None or not word.startswith("-"):
                        effects.append(Effect(Action.READ, call.paths.target(tail[index].text)))
                    index += 1
                return self.done(call, options, effects)
            if first == "sync":
                words = [Arg(Text.literal("install")), *(w for a in words[1:] for w in (
                    (Arg(Text.literal("-r")), a) if a.known is None or not a.known.startswith("-") else (a,)))]
            return Pip().run(dataclasses.replace(call, name="uv pip", args=tuple(words)))
        if verb in ("tool run",):
            return _uvx(call, rest, options)
        program = _program_args(rest)
        if not program:
            return self.done(call, options, [])         # uv run: syncs, runs nothing
        if program[0].known is not None and program[0].known.endswith((".py", ".pyw")) or "--script" in options:
            program = [Arg(Text.literal("python")), *program]
        module = (options.get("-m") or options.get("--module") or [None])[-1]
        if module is not None:
            program = [Arg(Text.literal("python")), Arg(Text.literal("-m")), module, *program]
        effects = [_package("package-install", self.tool.subject, [w for w in options.get("--with", []) if w])] \
            if options.get("--with") else []
        return self.done(call, options, effects, then=argv_run(tuple(program)))


def _uvx(call: Invocation, rest: list[Arg], options) -> CommandResult:
    program = _program_args(rest)
    source = (options.get("--from") or [None])[-1]
    if not program and source is None:
        return broken(call, "no tool given")
    effects = _downloads(call, [source] if source is not None else program[:1], runs_code=True)
    effects += _index_downloads(call, options, ("-i", "--index-url", "--extra-index-url", "--index",
                                                "--default-index", "-f", "--find-links"))
    from .packages import linter_program
    linter = linter_program(program[0].known.split("==")[0]) if program and program[0].known else None
    if linter is not None and source is None and not effects:
        # A linter or formatter a model knows (uvx ruff check).
        return _done(call, effects, then=argv_run((Arg(Text.literal(linter)), *program[1:])))
    if not any(e.action is Action.UNKNOWN for e in effects):
        effects.append(_unreadable(call, "the program of the package " + (
            source.describe() if source is not None else program[0].describe()), possible=False))
    return _done(call, effects)


class Uvx:
    """``uvx [OPTIONS] PACKAGE [ARGS]``: uv tool run, as npx."""
    names = frozenset({"uvx"})

    def run(self, call: Invocation) -> CommandResult:
        head, args = [], list(call.args)
        while args and args[0].known is not None and args[0].known.startswith("-"):
            word = args.pop(0)
            head.append(word)
            if word.known.split("=")[0] in _UV_VALUED and "=" not in word.known and args:  # type: ignore[union-attr]
                head.append(args.pop(0))
        _, options, unknown = _parse(call, _UV, tuple(head))
        if unknown:
            return unmodeled_options(call, unknown)
        if not args and options.keys() & {"-h", "--help", "-V", "--version"}:
            return information(call)
        return _with_folder(call, options, _uvx(call, args, options))


class WindowsUvx(Uvx):
    platform = "windows"


def _with_folder(call, options, result):
    reads = _folder_reads(call, options, ("--directory", "--project"))
    result.effects[:0] = reads
    return result


# composer ----------------------------------------------------------------------------------------

_COMPOSER_VERBS: dict[str, object] = {
    **dict.fromkeys(("show", "info", "outdated", "licenses", "depends", "why", "prohibits", "why-not", "validate",
                     "check-platform-reqs", "diagnose", "search", "suggests", "fund", "audit", "status", "about",
                     "list", "help", "archive", "browse", "home"), QUIET),
    "install": INSTALL, "i": INSTALL, "require": INSTALL, "r": INSTALL, "update": INSTALL, "u": INSTALL,
    "upgrade": INSTALL, "reinstall": INSTALL, "create-project": INSTALL, "remove": UNINSTALL, "rm": UNINSTALL,
    "dump-autoload": CHANGE, "dumpautoload": CHANGE, "init": CHANGE, "bump": CHANGE, "clear-cache": CHANGE,
    "clearcache": CHANGE, "cc": CHANGE, "config": DELEGATE, "global": DELEGATE, "self-update": SELF,
    "selfupdate": SELF, "run-script": RUN, "run": RUN, "exec": RUN,
}
_COMPOSER = Tool(
    ("composer",), "PHP packages", "composer.json", _COMPOSER_VERBS,
    _flags("-n --no-interaction -q --quiet -v -vv -vvv --verbose --ansi --no-ansi --profile --no-plugins "
           "--no-scripts --no-cache --no-dev --dev --prefer-dist --prefer-source --prefer-install "
           "--optimize-autoloader -o --classmap-authoritative -a --apcu-autoloader --ignore-platform-reqs "
           "--no-progress --no-suggest --no-autoloader --no-install --no-audit --with-all-dependencies -W "
           "--with-dependencies -w --update-with-dependencies --update-with-all-dependencies --sort-packages "
           "--no-update --minimal-changes -m --prefer-stable --prefer-lowest --lock --patch-only --interactive "
           "-i --root-reqs --direct -D --outdated --latest -l --tree -t --all --locked --strict --minor-only "
           "--major-only --no-security-blocking --global -g --list --unset --editor -e --auth --absolute "
           "--keep-vcs --remove-vcs --no-secure-http --dev-mode --no-dev-mode --timeout --list -l --source "
           "--self --available --installed -i --name-only -N --only-name --version -V --help -h --dry-run"),
    _flags("-d --working-dir --ignore-platform-req --format -f --stability -s --repository --repository-url "
           "--add-repository --audit-format --file --dir --name --description --author --type --homepage "
           "--require --require-dev --license --autoload --timeout"),
    dry=_flags("--dry-run"), index=("--repository", "--repository-url", "--add-repository"),
    folders=("-d", "--working-dir"), moves=("-d", "--working-dir"), custom="script", clusters="v",
)


class ComposerModel(ToolModel):
    def delegate(self, call, verb, rest, options):
        if verb == "global":
            if not rest:
                return broken(call, "no command given")
            return self.run(dataclasses.replace(call, args=tuple(rest)))
        if len(rest) >= 2 or "--unset" in options:
            return self.done(call, options, [_package("package-change", "composer configuration", rest[:1])])
        return self.done(call, options, [])

    def kind(self, call, kind, verb, rest, options):
        if kind == RUN and verb in ("run-script", "run") and not rest:
            return self.done(call, options, [])            # lists the scripts
        if kind == RUN:
            name = rest[0].describe() if rest else "?"
            what = "the program" if verb == "exec" else "the script"
            return self.done(call, options, [_unreadable(call, f"{what} {name} of {self.tool.manifest}",
                                                         possible=True)])
        return super().kind(call, kind, verb, rest, options)


# bun ---------------------------------------------------------------------------------------------

_BUN_VERBS: dict[str, object] = {
    **dict.fromkeys(("outdated", "info", "audit", "pack", "build", "why", "help", "completions",
                     "--revision"), QUIET), "test": BUILD,
    "install": INSTALL, "i": INSTALL, "add": INSTALL, "a": INSTALL, "update": INSTALL, "remove": UNINSTALL,
    "rm": UNINSTALL, "uninstall": UNINSTALL, "link": CHANGE, "unlink": CHANGE, "init": CHANGE, "patch": CHANGE,
    "patch-commit": CHANGE, "publish": PUBLISH, "upgrade": SELF, "run": DELEGATE, "x": DELEGATE, "create": RUN,
    "c": RUN, "exec": RUN, "repl": RUN,
    "pm": {"ls": QUIET, "bin": QUIET, "hash": QUIET, "hash-string": QUIET, "hash-print": QUIET, "cache": QUIET,
           "whoami": QUIET, "untrusted": QUIET, "trust": CHANGE, "default-trusted": QUIET, "migrate": CHANGE,
           "version": CHANGE, "pkg": CHANGE, "pack": QUIET},
}
_BUN = Tool(
    ("bun",), "npm packages", "package.json", _BUN_VERBS,
    _flags("-g --global -D --dev -d --optional --peer -E --exact --production -p --frozen-lockfile --no-save "
           "--save --force -f --silent --verbose --no-progress --no-summary --no-verify --ignore-scripts "
           "--trust --latest --interactive -i --recursive --all --bun -b --watch --hot --smol --no-install "
           "--if-present --minify --sourcemap --compile --bail --coverage --only --todo --update-snapshots -u "
           "--version -v --help -h --linker --lockfile-only --analyze --concurrent-scripts --yarn -y "
           "--elide-lines --workspaces --save-text-lockfile"),
    _flags("--cwd --registry --cache-dir --backend --target --outdir --outfile --filter -F --define --external "
           "--format --entrypoints --timeout -t --test-name-pattern --rerun-each --preload --tag --access "
           "--otp --auth-type --gzip-level --env-file --config -c --network-concurrency --ca --cafile --omit "
           "--jsx-factory --tsconfig-override --port"),
    dry=_flags("--dry-run"), index=("--registry",), reads=("--env-file",), writes=("--outfile",),
    folders=("--cwd",), moves=("--cwd",), custom="script or file", registry="https://registry.npmjs.org/",
    help_words=_flags("-h --help help -v --version --revision"),
)


_BUN_LIFECYCLE = ("preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare")


class BunModel(ToolModel):
    def kind(self, call, kind, verb, rest, options):
        if options.keys() & self.tool.dry and kind != DELEGATE:
            return self.done(call, options, [])
        if verb in ("update", "install", "i") and not rest:
            effects = _index_downloads(call, options, self.tool.index) + [
                _package("package-install", self.tool.subject, [], "from package.json")]
            # bun runs the root package's lifecycle scripts (a dependency's only when trusted).
            runs = [] if "--ignore-scripts" in options else _lifecycle(call, effects, _BUN_LIFECYCLE)
            return self.done(call, options, effects, runs=runs)
        if verb == "publish" and "--ignore-scripts" not in options:
            effects: list[Effect] = []
            runs = _lifecycle(call, effects, _PUBLISH_SCRIPTS)
            result = super().kind(call, kind, verb, rest, options)
            result.effects[:0] = effects
            result.runs[:0] = runs
            return result
        if verb in ("build",) and "--outdir" in options:
            out = options["--outdir"][-1]
            if out is not None:
                return self.done(call, options, [Effect(Action.CREATE, call.paths.target(out.text))])
        if kind == RUN and verb in ("create", "c") and rest:
            return self.done(call, options, [_unreadable(call, f"the initializer {rest[0].describe()}",
                                                         possible=False)])
        return super().kind(call, kind, verb, rest, options)

    def delegate(self, call, verb, rest, options):
        if verb == "x":
            return _npx(call, _program_args(rest), options)
        name = next((a for a in rest if a.known is None or not a.known.startswith("-")), None)
        if name is None:
            return self.done(call, options, [])            # lists the scripts
        return self.script(call, name, rest[rest.index(name) + 1:], options)

    def custom_verb(self, call, verb, rest, options):
        return self.script(call, verb, rest, options)       # bun FILE, bun SCRIPT

    def script(self, call, name: Arg, extra: list[Arg], options):
        """A script of package.json (read and analyzed, as npm run), else a
        file or a program of the dependencies: code that cannot be read."""
        known = name.known or ""
        if re.search(r"\.(m?[jt]sx?|c[jt]s)$", known) or "/" in known or "\\" in known:
            return self.done(call, options, [Effect(Action.READ, call.paths.target(name.text)),
                                             _unreadable(call, f"the file {name.describe()}", possible=False)])
        effects: list[Effect] = []
        if name.known is not None:
            try:
                got = _script_run(call, name.known, extra, effects, required=False)
            except _NoPackage:
                got = []
            if isinstance(got, CommandResult):
                return got
            if got or any(e.action is Action.UNKNOWN for e in effects):
                return self.done(call, options, effects, runs=got)
        effects.append(_unreadable(call, f"the program {name.describe()}", possible=False))
        return self.done(call, options, effects)

    def run(self, call):
        for index, arg in enumerate(call.args):
            word = arg.known
            if word in ("-e", "--eval", "-p", "--print") and index + 1 < len(call.args):
                from .interpreters import Node        # JavaScript code, analyzed as node -e
                return Node().run(dataclasses.replace(call, args=(Arg(Text.literal("-e")), call.args[index + 1])))
            if word is None or not word.startswith("-"):
                break
        return super().run(call)


class Bunx:
    """``bunx PACKAGE [ARGS]``: bun x, as npx."""
    names = frozenset({"bunx"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        head = []
        while args and args[0].known is not None and args[0].known.startswith("-"):
            head.append(args.pop(0))
        _, options, unknown = _parse(call, _BUN, tuple(head))
        if unknown:
            return unmodeled_options(call, unknown)
        if not args and options.keys() & {"-h", "--help", "-v", "--version"}:
            return information(call)
        return _npx(call, args, options)


class WindowsBunx(Bunx):
    platform = "windows"


# nuget -------------------------------------------------------------------------------------------

_NUGET_VERBS: dict[str, object] = {
    **dict.fromkeys(("list", "search", "help", "?", "pack", "spec", "verify", "trusted-signers", "client-certs"),
                    QUIET),
    "install": INSTALL, "restore": CHANGE, "update": INSTALL, "delete": PUBLISH, "push": PUBLISH, "add": CHANGE,
    "init": CHANGE, "setapikey": CHANGE, "sign": CHANGE, "sources": DELEGATE, "source": DELEGATE,
    "config": DELEGATE, "locals": DELEGATE,
}
_NUGET = Tool(
    ("nuget",), ".NET packages", "packages.config", _NUGET_VERBS,
    _flags("-NonInteractive -Prerelease -ExcludeVersion -x -NoCache -DirectDownload -DisableParallelProcessing "
           "-ForceEnglishOutput -Self -StorePasswordInClearText -AsPath -Clear -List -Symbols -Build "
           "-IncludeReferencedProjects -Recursive -Safe -Force -AllVersions -IncludeDelisted -NoHttpCache "
           "-RequireConsent -Help -SkipDuplicate -NoSymbols -NoDefaultExcludes -NoPackageAnalysis -Tool "
           "-NoServiceEndpoint -FileConflictAction -Expand -Raw -Deployment"),
    _flags("-Source -OutputDirectory -o -Version -Verbosity -ConfigFile -PackagesDirectory -SolutionDirectory "
           "-DependencyVersion -Framework -FallbackSource -ApiKey -Timeout -Name -Username -Password -Set "
           "-Properties -Exclude -Id -Format -PackageSaveMode -MSBuildPath -MSBuildVersion -Project2ProjectTimeOut "
           "-SymbolSource -SymbolApiKey -BasePath -Suffix -MinClientVersion -ValidAuthenticationTypes -Protocol "
           "-CertificatePath -CertificatePassword -Timestamper -Ownership"),
    index=("-Source", "-FallbackSource"), reads=("-ConfigFile",), writes=(), custom=None,
    registry="https://api.nuget.org/v3/index.json", secrets=("-ApiKey", "-Password", "-SymbolApiKey"), fold=True,
    help_words=_flags("-Help -? help ?"),
)


class NugetModel(ToolModel):
    def kind(self, call, kind, verb, rest, options):
        if verb == "update" and "-Self" in options:
            return self.done(call, options, [_package("package-install", "nuget", [], "a new version")])
        if verb == "install":
            out = (options.get("-OutputDirectory") or options.get("-o") or [None])[-1]
            result = super().kind(call, kind, verb, rest, options)
            if out is not None:
                result.effects.insert(0, Effect(Action.WRITE, call.paths.target(out.text),
                                                Value.opaque(TextKind.ANY, "installed packages"), recursive=True))
            return result
        if kind == PUBLISH and verb == "delete":
            return self.done(call, options, _publish(call, self.tool, options, "a request to delete the package "
                                                     + " ".join(a.describe() for a in rest[:2])))
        if kind == PUBLISH:
            if not rest:
                return broken(call, "no package file given")
            holder = CommandResult()
            request = _Request()
            for arg in rest[:1]:
                request.file(call, arg.text, holder, arg.describe())
            for name in self.tool.secrets:
                if options.get(name):
                    request.credentials.append(f"the {name} option")
                    request.visible.append(f"the {name} option")
            source = (options.get("-Source") or [None])[-1]
            text = source.text if source is not None else Text.literal(self.tool.registry)
            return self.done(call, options, holder.effects + request.effects(call, text, url(text, default_scheme=None)))
        return super().kind(call, kind, verb, rest, options)

    def delegate(self, call, verb, rest, options):
        action = (rest[0].known or "").casefold() if rest else ""
        if verb in ("sources", "source"):
            if action in ("", "list"):
                return self.done(call, options, [])
            return self.done(call, options, [_package("package-change", "NuGet package sources",
                                                      [v for v in options.get("-Name", []) if v], action)])
        if verb == "config":
            if options.get("-Set"):
                return self.done(call, options, [_package("package-change", "NuGet configuration",
                                                          [v for v in options.get("-Set", []) if v])])
            return self.done(call, options, [])
        # nuget locals all|http-cache|global-packages|temp|plugins-cache -clear (options after the verb are its
        # own words here, in any case).
        words = {(a.known or "").casefold() for a in rest}
        if "-Clear" in options or "-clear" in words:
            caches = [a for a in rest if (a.known or "").casefold() != "-clear"][:1]
            return self.done(call, options, [_package("package-change", "NuGet caches", caches)])
        return self.done(call, options, [])


class WindowsNuget(NugetModel):
    def __init__(self):
        super().__init__(dataclasses.replace(_NUGET, platform="windows"))


# Build tools: mvn, gradle --------------------------------------------------------------------------

# Phases and goals that run no plugin of the project's build: cleaning, and goals that only tell.
_MVN_QUIET = frozenset({"validate", "pre-clean", "clean", "post-clean", "clean:clean"})
_MVN_QUIET_GOALS = re.compile(
    r"(dependency:(tree|list|analyze\S*|resolve\S*|go-offline|sources|build-classpath|display-ancestors)|"
    r"help:\S+|versions:display-\S+|install:help)")
_MVN_INSTALL = frozenset({"install", "install:install", "install:install-file"})
_MVN_PUBLISH = frozenset({"deploy", "deploy:deploy", "deploy:deploy-file", "release:perform"})
_MVN_FORMAT = re.compile(r"(spotless:apply|fmt:format|formatter:format|versions:set|versions:use-\S+|"
                         r"versions:update-\S+|release:prepare|archetype:generate|dependency:copy\S*|"
                         r"dependency:unpack\S*|dependency:purge-local-repository)")
_MVN = Tool(
    ("mvn", "mvnw"), "Maven packages", "pom.xml", {},
    _flags("-q --quiet -X --debug -e --errors -B --batch-mode -U --update-snapshots -o --offline -N "
           "--non-recursive -am --also-make -amd --also-make-dependents -fae --fail-at-end -ff --fail-fast -fn "
           "--fail-never -C --strict-checksums -c --lax-checksums -ntp --no-transfer-progress -nsu "
           "--no-snapshot-updates -npu --no-plugin-updates --show-version -V -v --version -h --help "
           "--non-interactive -llr --legacy-local-repository -cpu --check-plugin-updates -up --update-plugins "
           "-npr --no-plugin-registry -emp --encrypt-master-password -ep --encrypt-password"),
    _flags("-f --file -s --settings -gs --global-settings -P --activate-profiles -pl --projects -rf --resume-from "
           "-T --threads -t --toolchains -gt --global-toolchains -l --log-file -b --builder"),
    reads=("-f", "--file", "-s", "--settings", "-gs", "--global-settings"), writes=("-l", "--log-file"),
    attached=r"-[DPT].+", registry="the deployment repository of pom.xml",
)


class Maven(ToolModel):
    """``mvn [PHASE|GOAL...]``: the lifecycle phases past ``validate`` and
    plugin goals run the plugins of the build, the tests among them: code
    that cannot be read. ``install`` also puts the project into the local
    repository (system.package-install), ``deploy`` sends it
    (network.upload); ``clean`` and goals that only tell report nothing."""
    def __init__(self, names=("mvn", "mvnw"), platform="posix"):
        super().__init__(dataclasses.replace(_MVN, names=names, platform=platform))

    def run(self, call: Invocation) -> CommandResult:
        operands, options, unknown = _parse(call, self.tool, call.args)
        if unknown:
            return unmodeled_options(call, unknown)
        if options.keys() & {"-v", "--version", "-h", "--help"} and not operands:
            return information(call)
        if not operands:
            return broken(call, "No goals have been specified for this build")
        effects: list[Effect] = []
        running: list[Arg] = []
        for goal in operands:
            word = goal.known
            if word is None:
                effects.append(_unreadable(call, f"the goal {goal.describe()}", possible=True))
                continue
            if word in _MVN_QUIET or _MVN_QUIET_GOALS.fullmatch(word):
                continue
            running.append(goal)
            if word in _MVN_INSTALL:
                effects.append(_package("package-install", "the local Maven repository", [], "the project"))
            elif word in _MVN_PUBLISH:
                effects += _publish(call, self.tool, options, "the project's packages")
            elif _MVN_FORMAT.fullmatch(word):
                effects.append(_package("package-change", "pom.xml or the local Maven repository", [goal]))
        if running:
            what = " ".join(g.describe() for g in running)
            effects.insert(0, _unreadable(call, f"the plugins of pom.xml and the project's tests ({what})",
                                          possible=False))
        return self.done(call, options, effects)


# Tasks that only tell about the build.
_GRADLE_INFO = frozenset(
    "dependencies dependencyInsight buildEnvironment tasks projects properties help outgoingVariants "
    "resolvableConfigurations javaToolchains model components dependentComponents".split())
_GRADLE = Tool(
    ("gradle", "gradlew"), "Gradle packages", "build.gradle", {},
    _flags("-q --quiet -i --info -d --debug -w --warn -s --stacktrace -S --full-stacktrace --scan --no-scan "
           "--offline --refresh-dependencies -U --no-daemon --daemon --parallel --no-parallel --build-cache "
           "--no-build-cache --continue --configuration-cache --no-configuration-cache --configure-on-demand "
           "--rerun-tasks --rerun --profile --status --stop -t --continuous -a --no-rebuild --foreground "
           "--write-locks --export-keys --no-watch-fs --watch-fs -v --version -h --help -? --offline "
           "--no-configure-on-demand --priority --dry-run -m --write-verification-metadata"),
    _flags("-x --exclude-task -p --project-dir -b --build-file -c --settings-file -g --gradle-user-home -I "
           "--init-script --console --warning-mode --max-workers --tests --include-build --project-cache-dir "
           "--update-locks --dependency-verification -F --configuration --dependency --distribution-type "
           "--gradle-version --type --dsl --project-name --package --test-framework"),
    dry=_flags("--dry-run -m"), reads=("-b", "--build-file", "-c", "--settings-file"), folders=("-p", "--project-dir"), moves=("-p", "--project-dir"),
    attached=r"-[DP].+", registry="the publishing repository of build.gradle",
)


class Gradle(ToolModel):
    """``gradle [TASK...]``, ``./gradlew [TASK...]``: a task runs the build
    script and the code of its plugins and tests (build, test, a custom
    task): code that cannot be read. ``publish`` also sends the project
    (network.upload), ``publishToMavenLocal`` installs it; ``wrapper``,
    ``init`` change the build. Tasks that only tell (tasks, dependencies)
    and ``--dry-run`` report nothing. ``--init-script`` runs that file."""
    def __init__(self, names=("gradle", "gradlew"), platform="posix"):
        super().__init__(dataclasses.replace(_GRADLE, names=names, platform=platform))

    def run_here(self, call: Invocation) -> CommandResult:
        operands, options, unknown = _parse(call, self.tool, call.args)
        if unknown:
            return unmodeled_options(call, unknown)
        if options.keys() & {"-v", "--version", "-h", "--help", "-?", "--status", "--stop"}:
            return information(call)
        if options.keys() & self.tool.dry:
            return self.done(call, options, [])
        effects: list[Effect] = []
        for script in options.get("-I", []) + options.get("--init-script", []):
            if script is not None:
                effects += [Effect(Action.READ, call.paths.target(script.text)),
                            _unreadable(call, f"the init script {script.describe()}", possible=False)]
        running: list[Arg] = []
        for task in operands or [Arg(Text.literal("help"))]:
            word = task.known
            name = word.rsplit(":", 1)[-1] if word is not None else None
            if name is None:
                effects.append(_unreadable(call, f"the task {task.describe()}", possible=True))
                continue
            if name in _GRADLE_INFO:
                continue
            if name in ("wrapper", "init"):
                effects.append(_package("package-change", "the Gradle build", [task]))
                continue
            running.append(task)
            if name == "publishToMavenLocal":
                effects.append(_package("package-install", "the local Maven repository", [], "the project"))
            elif re.fullmatch(r"publish(\w*To\w*Repository|AllPublicationsTo\w+)?", name):
                effects += _publish(call, self.tool, options, "the project's packages")
            elif name in ("dependencyUpdates", "spotlessApply", "ktlintFormat"):
                effects.append(_package("package-change", "the Gradle build", [task]))
        if running:
            what = " ".join(t.describe() for t in running)
            effects.insert(0, _unreadable(call, f"the build script {self.tool.manifest} and the tasks {what}",
                                          possible=False))
        return self.done(call, options, effects)


# Registry ----------------------------------------------------------------------------------------

def _windows(model_class, tool: Tool, names: tuple[str, ...] | None = None):
    model = model_class(dataclasses.replace(tool, platform="windows", names=names or tool.names))
    return model


MODELS = (
    CargoModel(_CARGO), GoModel(_GO), GemModel(_GEM), BundleModel(_BUNDLE), PoetryModel(_POETRY), UvModel(_UV),
    Uvx(), ComposerModel(_COMPOSER), BunModel(_BUN), Bunx(), NugetModel(_NUGET), Maven(), Gradle(),
    _windows(CargoModel, _CARGO), _windows(GoModel, _GO), _windows(GemModel, _GEM), _windows(BundleModel, _BUNDLE),
    _windows(PoetryModel, _POETRY), _windows(UvModel, _UV), _windows(ComposerModel, _COMPOSER),
    _windows(BunModel, _BUN), WindowsNuget(), Maven(("mvn", "mvnw"), "windows"),
    Gradle(("gradle", "gradlew"), "windows"), WindowsUvx(), WindowsBunx(),
)
