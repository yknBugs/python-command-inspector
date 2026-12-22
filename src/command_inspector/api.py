"""Public facade: describe what a proposed command would do, without running it."""
from __future__ import annotations


import json
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field, fields, is_dataclass, replace
from enum import Enum
from typing import Any

from .bash.interpreter import BashInterpreter
from .bash.parser import BashParser, ParserUnavailable, SourceTooLarge
from .commands import default_registry
from .commands.base import CommandRegistry
from .config import AnalyzerConfig
from .core.effects import Action, Effect, Reach, Remote
from .core.evidence import Effort, Evidence, EvidenceSource, FileKind, LocalEvidence
from .core.paths import FsPath, PathStyle, parse_absolute
from .core.state import EXPORTED_FUNCTIONS, Recency, State, Status
from .core.targets import TargetClassifier, UnknownReason
from .policy import VariablePolicy
from .languages.frontend import CODE_LANGUAGES
from .rules import Report, evaluate
from .core.text import Text, TextKind
from .core.values import Value
from .shell.coverage import register, report as report_gaps
from .bash.interpreter import bash_tree
from .shell.runtime import (BudgetExceeded, Context, Diagnostic, Io, JumpKind, NullSink, Outcome, Stdin,
                            TerminalSink)
from .core.targets import Stream
from .languages.frontend import CODE_LANGUAGES, file_language, run_code
from .languages.names import accepted, canonical_language

#: What ``language=`` accepts: the shells, and code analyzed without a shell.
LANGUAGES = ("bash", "pwsh", "cmd", *CODE_LANGUAGES)


def _names(shell: str | None, language: str | None) -> tuple[str | None, str | None]:
    """``shell`` and ``language`` as canonical names (``powershell`` is
    pwsh, ``python3`` python, ``sh`` bash...); an unknown one is an error."""
    found = []
    for keyword, name in (("shell", shell), ("language", language)):
        if name is None:
            found.append(None)
            continue
        canonical = canonical_language(name)
        if canonical is None:
            raise InputError(f"unsupported {keyword}: {name!r} (one of {accepted()})")
        found.append(canonical)
    return found[0], found[1]


class InputError(ValueError):
    pass


@dataclass(frozen=True)
class Trace:
    """Everything the command may do: effects in the order they are reached,
    diagnostics about what could not be analyzed, and the exit status."""
    effects: tuple[Effect, ...]
    diagnostics: tuple[Diagnostic, ...]
    status: Status
    # Secrets read from files, for the report's redaction only (never shown).
    secrets: tuple[str, ...] = field(default=(), repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status.value,
                "effects": [_plain(effect) for effect in self.effects],
                "diagnostics": [_plain(d) for d in self.diagnostics]}

    def describe(self) -> list[str]:
        return [effect.describe() for effect in self.effects]


class Analyzer:
    def __init__(self, config: AnalyzerConfig | None = None, *, evidence: EvidenceSource | None = None,
                 registry: CommandRegistry | None = None):
        self.config = config or AnalyzerConfig()
        self.evidence = evidence if evidence is not None else LocalEvidence()
        self.registry = registry or default_registry()
        try:
            self._parser: BashParser | None = BashParser(self.config.limits)
        except ParserUnavailable:
            self._parser = None

    def analyze_report(self, command: str, cwd: str, *, shell: str | None = None, language: str | None = None,
                       dialect: str | None = None, env: dict[str, str] | None = None,
                       effort: Effort = Effort.FULL, workspace_root: str | None = None) -> Report:
        """Findings for ``command``: its trace judged by the enabled rules.
        ``language`` (or its older name ``shell``) is bash, pwsh, cmd, python,
        javascript or sql; ``dialect`` is the SQL dialect (sqlglot's name:
        postgres, mysql, sqlite, tsql...)."""
        shell, language = _names(shell, language)
        trace, classifier = self._trace(command, cwd, shell=shell, language=language, dialect=dialect, env=env,
                                        effort=effort, workspace_root=workspace_root)
        source = None if (language or shell) in CODE_LANGUAGES else command
        # Code in a language of its own is no command line (no credentials.exposed), but no finding shows
        # a secret written in it.
        secrets = trace.secrets if source is not None else (*trace.secrets, command)
        return evaluate(trace.effects, classifier, self.config.rule_enabled, trace.diagnostics, source,
                        per_rule=self.config.limits.findings_per_rule, secrets=secrets)

    def analyze_file_report(self, path: str, *, cwd: str | None = None, language: str | None = None,
                            dialect: str | None = None, env: dict[str, str] | None = None,
                            effort: Effort = Effort.FULL, workspace_root: str | None = None) -> Report:
        """Findings for the code in the file at ``path`` (absolute), read from
        the evidence source, as if it ran from ``cwd`` (its own folder by
        default). Its language comes from its extension or its #! line unless
        ``language`` is given."""
        trace, classifier = self._trace_file(path, cwd=cwd, language=language, dialect=dialect, env=env,
                                             effort=effort, workspace_root=workspace_root)
        return evaluate(trace.effects, classifier, self.config.rule_enabled, trace.diagnostics,
                        per_rule=self.config.limits.findings_per_rule, secrets=trace.secrets)

    def analyze_file(self, path: str, **options: Any) -> dict[str, Any]:
        """The file's report as JSON-ready data."""
        return self.analyze_file_report(path, **options).to_dict()

    def trace_file(self, path: str, **options: Any) -> Trace:
        """Every effect the file's code may have, before any rule judges it."""
        return self._trace_file(path, **options)[0]

    def analyze(self, command: str, cwd: str, **options: Any) -> dict[str, Any]:
        """The report as JSON-ready data."""
        return self.analyze_report(command, cwd, **options).to_dict()

    def analyze_json(self, command: str, cwd: str, **options: Any) -> str:
        return json.dumps(self.analyze(command, cwd, **options), ensure_ascii=False)

    def trace(self, command: str, cwd: str, *, shell: str | None = None, language: str | None = None,
              dialect: str | None = None, env: dict[str, str] | None = None,
              effort: Effort = Effort.FULL, workspace_root: str | None = None) -> Trace:
        """Every effect the command may have, before any rule judges it."""
        return self._trace(command, cwd, shell=shell, language=language, dialect=dialect, env=env, effort=effort,
                           workspace_root=workspace_root)[0]

    def _trace_file(self, path: str, *, cwd: str | None = None, language: str | None = None,
                    dialect: str | None = None, env: dict[str, str] | None = None,
                    effort: Effort = Effort.FULL, workspace_root: str | None = None) -> tuple[Trace, TargetClassifier]:
        if not isinstance(path, str):
            raise InputError("path must be an absolute path")
        if "\x00" in path or not _encodable(path):
            raise InputError("path must be valid Unicode text without NUL characters")
        style = _style("pwsh", path)                # a Windows path, or a POSIX one
        location = parse_absolute(path, style)
        if location is None or location.key() is None:
            raise InputError("path must be an absolute path")
        evidence = Evidence(self.evidence, Effort.FULL, self.config.limits)
        info = evidence.stat(location)
        if getattr(info, "kind", None) is FileKind.MISSING:
            raise InputError(f"no such file: {path}")
        source = evidence.read(location)
        if not isinstance(source, str):
            raise InputError(f"cannot read {path}: {getattr(source, 'name', source)}")
        language = _names(None, language)[1] if language is not None else file_language(path, source)
        if language is None:
            raise InputError(f"cannot tell the language of {path}: pass language=")
        folder = location.parent.as_text()
        cwd = cwd if cwd is not None else folder.known
        trace, classifier = self._trace(source, cwd, shell=None, language=language, dialect=dialect, env=env,  # type: ignore[arg-type]
                                        effort=effort, workspace_root=workspace_root, origin=path, base=folder)
        # The file's own text is searched for secrets too: no finding shows one (execution.syntax-error quotes code).
        return replace(trace, secrets=(*trace.secrets, source)), classifier

    def _trace(self, command: str, cwd: str, *, shell: str | None, env: dict[str, str] | None,
               effort: Effort, workspace_root: str | None, language: str | None = None,
               dialect: str | None = None, origin: str | None = None,
               base: Text | None = None) -> tuple[Trace, TargetClassifier]:
        shell, language = _names(shell, language)
        if shell is not None and language is not None and shell != language:
            raise InputError(f"shell={shell!r} and language={language!r} disagree")
        language = language or shell or self.config.shell
        if dialect is not None and language != "sql":
            raise InputError("dialect is for language='sql' only")
        if not isinstance(command, str) or "\x00" in command:
            raise InputError("command must be a string without NUL characters")
        if env is not None and (not isinstance(env, Mapping) or not all(
                isinstance(k, str) and isinstance(v, str) and "\x00" not in k + v for k, v in env.items())):
            raise InputError("env must map names to values, both strings without NUL characters")
        for name, text in (("cwd", cwd), ("workspace_root", workspace_root)):
            if isinstance(text, str) and "\x00" in text:
                raise InputError(f"{name} must be a path without NUL characters")
        for name, text in (("command", command), ("cwd", cwd), ("workspace_root", workspace_root),
                           *((f"env[{k!r}]", f"{k}={v}") for k, v in (env or {}).items()
                             if isinstance(k, str) and isinstance(v, str))):
            if isinstance(text, str) and not _encodable(text):
                # A lone surrogate (from bytes decoded with surrogateescape): no shell reads such text.
                raise InputError(f"{name} must be valid Unicode text: it holds a lone surrogate")
        style = _style(language, cwd)
        # Code without a shell runs as a process started from the system shell.
        shell = language if language not in CODE_LANGUAGES else \
            ("cmd" if style is PathStyle.WINDOWS else "bash")
        cwd_path = parse_absolute(cwd, style) if isinstance(cwd, str) else None
        if cwd_path is None:
            raise InputError("cwd must be an absolute path")
        root = parse_absolute(workspace_root, style) if workspace_root is not None else cwd_path
        if root is None:
            raise InputError("workspace_root must be an absolute path")
        limits = self.config.limits
        env = env or {}
        home = {PathStyle.POSIX: env.get("HOME"), PathStyle.WINDOWS: env.get("USERPROFILE")}
        classifier = TargetClassifier(root, self.config.policy, home)
        ctx = Context(limits, Evidence(self.evidence, effort, limits), classifier, style, source=command)
        ctx.environment = dict(env)
        variables = self.config.policy.variables
        windows_env = variables["cmd"].nonempty if shell == "pwsh" and style is PathStyle.WINDOWS else frozenset()
        state = _initial_state(Value.of(cwd_path.as_text()), {k: Value.literal(v) for k, v in env.items()},
                               variables[shell], style, shell, windows_env, limits.variables, ctx.taint)
        io = Io(Stdin(Value.opaque(TextKind.ANY, "standard input"), 0),
                {1: TerminalSink(Stream.STDOUT), 2: TerminalSink(Stream.STDERR)})
        status = Status.UNKNOWN
        try:
            if language in CODE_LANGUAGES:
                outcome = self._run(language, command, ctx, state, io, None, code=(
                    origin or f"{language} code", base, dialect))
            else:
                outcome = self._run(shell, command, ctx, state, io, None)
            ends = [s.status for s in (outcome.ok, outcome.fail) if s is not None]
            ends += [j.status for j in outcome.jumps if j.kind in {JumpKind.EXIT, JumpKind.RETURN}]
            statuses = set(ends)
            status = statuses.pop() if len(statuses) == 1 else Status.UNKNOWN
        except (BudgetExceeded, SourceTooLarge, RecursionError) as error:
            ctx.unknown(state.possible(), UnknownReason.BUDGET_EXCEEDED, type(error).__name__, None)
        try:
            self._inspect_scripts(shell, ctx, style)
        except (BudgetExceeded, SourceTooLarge, RecursionError):
            pass                     # what the scripts would do is extra: the command's own trace stands
        report_gaps(ctx)
        return Trace(_deduplicate(ctx.effects), tuple(_unique(ctx.diagnostics)), status,
                     tuple(ctx.secrets)), classifier


    def _inspect_scripts(self, shell: str, ctx: Context, style: PathStyle) -> None:
        """Scripts the command wrote (echo ... > a.sh, Set-Content x.ps1, a
        heredoc into a script): each is analyzed as if it ran, within the
        nested budget and one effort lower, like any script. What it would do
        is marked ``script`` (findings with ``script: true``)."""
        while ctx.scripts:
            key = next(iter(ctx.scripts))
            language, path, state, span, depth, remote = ctx.scripts.pop(key)
            if depth > ctx.limits.depth:
                continue
            where = PathStyle.POSIX if remote is not None else style
            runner, source = _script_runner(language, path.known, where)
            io = Io(Stdin(Value.opaque(TextKind.ANY, "standard input"), ctx.new_id()), {1: NullSink(), 2: NullSink()})
            # Run on its own later, its output goes nowhere: not into a file this command's exec opened.
            state = replace(state, streams=())
            start = len(ctx.effects)
            saved, ctx.depth = ctx.depth, depth - 1          # running it (bash a.sh) nests once more
            try:
                if remote is not None:
                    # Written there, run there: by that machine's shell, with no evidence.
                    child = self._child_state("bash", runner, state, where)
                    with ctx.remote_run(remote, span):
                        self._run(runner, source, ctx, child, io, span)
                else:
                    child = self._child_state(shell, runner, state, style)
                    child = replace(child, arg0=Value.of(Text.literal(path.known))) if path.known else child
                    with ctx.lowered(span):
                        self._run(runner, source, ctx, child, io, span)
            finally:
                ctx.depth = saved
                # Starting the script (the interpreter's execution, its read of the file) is not its code.
                run = ctx.effects[start:]
                if run and run[0].action is Action.EXECUTE:
                    run = run[1:]
                ctx.effects[start:] = [replace(e, script=True, script_path=path.describe()) for e in run
                                       if not (e.action in (Action.READ, Action.EXECUTE)
                                               and getattr(e.target, "path", None) == path)]

    def _child_state(self, parent: str, child: str, state: State, style: PathStyle,
                     extra: dict[str, Value] | None = None, *, clean: bool = False) -> State:
        variables = self.config.policy.variables
        env: dict[str, Value] = {}
        for key, var in state.vars.items() if not clean else ():
            if var.is_set is not True:
                continue
            if parent == "pwsh":
                if key.startswith("env:"):
                    env[key[4:]] = var.value
            elif parent == "cmd":
                if not key.startswith("\x00"):
                    env[key] = var.value
            elif var.exported:
                env[key] = var.value
        env.update(extra or {})
        windows_env = variables["cmd"].nonempty if child == "pwsh" and style is PathStyle.WINDOWS else frozenset()
        fresh = _initial_state(state.cwd, env, variables[child], style, child, windows_env, state.variable_limit,
                               state.taint, defaults=not clean)
        # bash hands the functions export -f marked to a child bash, through its environment.
        exported = state.functions.get(EXPORTED_FUNCTIONS, frozenset()) if parent == child == "bash" else ()
        functions = {name: state.functions[name] for name in exported if name in state.functions}
        if functions:
            functions[EXPORTED_FUNCTIONS] = frozenset(functions)
        return replace(state, vars=fresh.vars, functions=functions, options=frozenset(), positional=(), dirstack=(),
                       recency=fresh.recency, aliases=fresh.aliases)

    def _remote(self, language: str, text: str, ctx: Context, state: State, io: Io, span, remote: Remote,
                directory: Text | None, positional: tuple[Value, ...], env: dict[str, Value]) -> Outcome:
        """Code that runs on another machine: a fresh process there, with only
        the variables the command passes (``docker exec -e``), the working
        directory it names or an unknown one, and none of this machine's
        files (the overlay starts empty, and no evidence is used). Its
        changes stay there: what comes back is this machine's state, with
        the remote command's status."""
        variables = self.config.policy.variables
        cwd = Value.of(directory) if directory is not None else \
            Value.opaque(TextKind.NONEMPTY, f"the working directory on {remote.describe()}")
        fresh = _initial_state(cwd, env, variables["bash"], PathStyle.POSIX, "bash",
                               variable_limit=ctx.limits.variables, taint=ctx.taint)
        # Its output and input are this machine's (ssh prints here): the buffers they fill stay shared.
        child = replace(fresh, positional=positional, reach=state.reach, buffers=state.buffers,
                        consumed=state.consumed)
        with ctx.remote_run(remote, span):
            outcome = self._run(language, text, ctx, child, io, span)
        return outcome.ended(ctx.limits).map(lambda s: replace(state, status=s.status, reach=s.reach,
                                                               buffers=s.buffers, consumed=s.consumed))

    def _run(self, shell: str, source: str, ctx: Context, state: State, io: Io, span, *,
             delayed: bool | None = None, batch: tuple[Value, ...] | None = None,
             code: tuple[str, Text | None, str | None] | None = None) -> Outcome:
        """Run ``source`` in ``shell``: the top level, nested ``bash -c`` /
        ``cmd /c`` / ``powershell -Command`` invocations, and scripts."""
        def nested(inner: str, text: str, inner_state: State, inner_io: Io, inner_span, *,
                   delayed: bool | None = None, lowered: bool = False, positional: tuple[Value, ...] = (),
                   env: dict[str, Value] | None = None, batch: tuple[Value, ...] | None = None,
                   remote: Remote | None = None, directory: Text | None = None,
                   clean_env: bool = False, arg0: Value | None = None) -> Outcome:
            """A child process: it inherits the environment and the working
            directory; its variables and directory do not come back.
            ``lowered``: the code was read from a file, so it is analyzed one
            effort lower. ``positional``: $1... of a bash child; ``batch``:
            %0... of a batch file; ``env``: variables set for the child only.
            ``remote``: the child runs on another machine (``directory``, its
            working directory there): see :meth:`_remote`. ``clean_env``: the
            child's environment is only ``env``. ``arg0``: $0 of a bash child
            (the script as named, or bash -c's NAME)."""
            ctx.depth += 1
            try:
                if ctx.depth > ctx.limits.depth:
                    inner_state = ctx.unknown(inner_state, UnknownReason.BUDGET_EXCEEDED, f"nested {inner}", inner_span)
                    return Outcome.of(inner_state, Status.UNKNOWN)
                if remote is not None:
                    return self._remote(inner, text, ctx, inner_state, inner_io, inner_span, remote, directory,
                                        positional, env or {})
                child = self._child_state(shell, inner, inner_state, ctx.style, env or {}, clean=clean_env)
                if positional:
                    child = replace(child, positional=positional)
                child = replace(child, arg0=arg0)
                if lowered:
                    with ctx.lowered(inner_span):
                        outcome = self._run(inner, text, ctx, child, inner_io, inner_span, delayed=delayed,
                                            batch=batch)
                else:
                    with ctx.anchored(inner_span):
                        outcome = self._run(inner, text, ctx, child, inner_io, inner_span, delayed=delayed,
                                            batch=batch)
                return outcome.ended(ctx.limits).map(lambda s: replace(
                    s, vars=inner_state.vars, cwd=inner_state.cwd, dirstack=inner_state.dirstack,
                    functions=inner_state.functions, options=inner_state.options, positional=inner_state.positional,
                    arg0=inner_state.arg0, aliases=inner_state.aliases))
            finally:
                ctx.depth -= 1

        if shell in CODE_LANGUAGES:
            origin, base, dialect = code or (f"{shell} code", None, None)
            # A file's code (analyze_file, which gives its folder as base): __file__ is its path.
            return run_code(shell, source, ctx, state, io, nested, origin=origin, base=base, dialect=dialect,
                            file=origin if base is not None else None)
        if shell == "bash":
            if self._parser is None:
                state = ctx.unknown(state, UnknownReason.UNSUPPORTED_SYNTAX, "the bash parser is not installed", span)
                return Outcome.of(state, Status.UNKNOWN)
            parsed = self._parser.parse(source)
            _report_errors(ctx, parsed.errors)
            register(ctx, bash_tree(parsed, ctx.anchor))
            return BashInterpreter(ctx, self.registry, self._parser, nested).run_unit(parsed.root, state, io)
        if shell == "pwsh":
            from .pwsh.interpreter import PwshInterpreter, pwsh_tree
            from .pwsh.parser import PwshParser
            parser = PwshParser(ctx.limits)
            parsed = parser.parse(source)
            _report_errors(ctx, parsed.errors)
            register(ctx, pwsh_tree(parsed, ctx.anchor))
            interpreter = PwshInterpreter(ctx, self.config.policy.variables["pwsh"], self.registry, nested)
            interpreter.parser = parser
            return interpreter.run(parsed.root, state, io)
        from .cmd.interpreter import CmdInterpreter
        return CmdInterpreter(ctx, self.config.policy.variables["cmd"], nested, delayed=delayed,
                              batch=batch, registry=self.registry).run_source(source, state, io)


def _script_runner(language: str, path: str, style: PathStyle) -> tuple[str, str]:
    """The shell and command line that run a written script."""
    windows = style is PathStyle.WINDOWS
    if language == "pwsh":
        return "pwsh", "& '" + path.replace("'", "''") + "'"
    if language == "cmd":
        return "cmd", f'call "{path}"'
    program = {"python": "python" if windows else "python3", "node": "node", "bash": "bash"}[language]
    if windows:
        return "cmd", f'{program} "{path}"'
    return "bash", f"{program} {shlex.quote(path)}"


def _style(shell: str, cwd: object) -> PathStyle:
    """cmd runs on Windows; bash on POSIX; PowerShell and code without a
    shell on either, as the working directory shows."""
    if shell == "cmd":
        return PathStyle.WINDOWS
    if shell != "bash" and isinstance(cwd, str) and parse_absolute(cwd, PathStyle.WINDOWS) is not None \
            and not cwd.startswith("/"):
        return PathStyle.WINDOWS
    return PathStyle.POSIX


def _report_errors(ctx: Context, errors) -> None:  # type: ignore[no-untyped-def]
    reported = {(d.span, d.description) for d in ctx.diagnostics}
    for error in errors:
        span = ctx.anchor if ctx.anchor is not None else error.span
        if (span, error.description) not in reported:
            reported.add((span, error.description))
            ctx.diagnostics.append(Diagnostic(
                UnknownReason.SYNTAX_ERROR if error.error else UnknownReason.UNSUPPORTED_SYNTAX,
                error.description, span))


def _initial_state(cwd: Value, env: Mapping[str, Value], protected: VariablePolicy, style: PathStyle,
                   shell: str = "bash", windows_env: frozenset[str] = frozenset(),
                   variable_limit: int = 1024, taint=None,  # type: ignore[no-untyped-def]
                   defaults: bool = True) -> State:
    """Variables when the command starts. Bash keys are names as written;
    PowerShell keys are folded to lower case (``env:`` keys too on Windows);
    cmd keys are folded to upper case. ``defaults``: the variables the policy
    says are set (HOME, PATH) are, unless the environment was replaced."""
    from .core.state import Var
    windows = style is PathStyle.WINDOWS

    def key(name: str) -> str:
        if shell == "pwsh":
            return name.casefold()
        if shell == "cmd":
            return name.upper()
        return name

    def env_key(name: str) -> str:
        if shell == "pwsh":
            return "env:" + (name.casefold() if windows else name)
        return key(name)

    variables = {env_key(name): Var(value, exported=True) for name, value in env.items()}
    if shell == "bash":
        variables["PWD"] = Var(cwd, exported=True)
        # bash ignores an inherited IFS: it sets the default ($IFS reads it: OLD=$IFS; ...; IFS=$OLD).
        variables["IFS"] = Var(Value.literal(" \t\n"))
    # Variables the shell protects keep their value whatever the command
    # assigns to them. Their value comes from the environment when known.
    sources = protected.from_environment[style]
    for name in sorted(protected.readonly | protected.constant):
        source = sources.get(name, name)
        kind = TextKind.NONEMPTY if protected.is_nonempty(name) else TextKind.ANY
        value = env[source] if source in env else \
            Value.opaque(kind, f"${name}", variable=name if shell != "pwsh" else None)
        variables[key(name)] = Var(value, exported=shell != "pwsh" and name in env, readonly=True)
    # Variables the policy says are set and non-empty at the start. Every
    # other variable the command reads without assigning may be empty.
    nonempty = [key(n) for n in sorted(protected.nonempty)] + [env_key(n) for n in sorted(windows_env)]
    for target in nonempty if defaults else ():
        name = target.removeprefix("env:")
        if target not in variables:
            caller = shell != "pwsh" or target.startswith("env:")
            variables[target] = Var(Value.opaque(TextKind.NONEMPTY, f"${name}", variable=name if caller else None),
                                    exported=True)
    return State(cwd=cwd, vars=variables, variable_limit=variable_limit, taint=taint,
                 recency=Recency(variables))


def _deduplicate(effects: list[Effect]) -> tuple[Effect, ...]:
    certain = {_without_reach(e) for e in effects if e.reach is Reach.CERTAIN}
    seen: set[Effect] = set()
    result = []
    for effect in effects:
        if effect.reach is Reach.POSSIBLE and _without_reach(effect) in certain:
            continue
        if effect in seen:
            continue
        seen.add(effect)
        result.append(effect)
    return tuple(result)


def _without_reach(effect: Effect) -> Effect:
    from dataclasses import replace
    return replace(effect, reach=Reach.CERTAIN)


def _unique(items: list[Diagnostic]) -> list[Diagnostic]:
    return list(dict.fromkeys(items))


def _encodable(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _plain(value: Any) -> Any:
    """Records as JSON-ready data: enums by value, texts and values described."""
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (Text, Value, FsPath)):
        return value.describe()
    if is_dataclass(value):
        data = {"type": type(value).__name__}
        data.update({f.name: _plain(getattr(value, f.name)) for f in fields(value) if getattr(value, f.name) is not None})
        return data
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_plain(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True, default=str))
    return value
