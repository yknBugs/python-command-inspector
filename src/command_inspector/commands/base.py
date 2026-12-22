"""The interface every command model implements.

A model describes one program (``cat``, ``sha256sum``, ...) independently of
the shell that runs it and of every other model. It receives one concrete
:class:`Invocation`: argument texts after expansion, the input stream, a
single working directory, the inherited environment and a read-only view of
the filesystem. It returns a :class:`CommandResult`: effects, output streams
and exit status. Models never see shell state or syntax, never emit findings,
and never call each other.

The interpreter does the rest: it fans out alternative argument values and
working directories into separate invocations, attaches reach and source
spans to effects, routes output, and updates the filesystem overlay from the
returned effects.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Protocol, TypeVar

from ..core.effects import Action, Effect, Remote
from ..core.limits import Limits
from ..core.paths import PathStyle, ResolvedPath
from ..core.state import FsView, Status
from ..core.targets import Target, UnknownReason, UnknownTarget, UsageTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import EMPTY_VALUE, Value


class PathTools(Protocol):
    style: PathStyle

    def resolve(self, text: Text) -> ResolvedPath: ...
    def target(self, text: Text) -> Target: ...

T = TypeVar("T")


@dataclass(frozen=True)
class Invocation:
    name: str                       # the program name used for dispatch (a basename)
    args: tuple[Arg, ...]           # arguments after the name
    stdin: Value
    cwd: Text
    env: Mapping[str, Value]        # exported variables the program inherits
    fs: FsView
    paths: PathTools
    limits: Limits
    piped: bool = False             # standard input comes from a pipe or redirection, not the caller
    # Whether the model read its input: only then does the input's content reach its output.
    stdin_read: list = field(default_factory=list, compare=False, repr=False)

    def __getattribute__(self, name: str):  # type: ignore[no-untyped-def]
        if name == "stdin":
            object.__getattribute__(self, "stdin_read").append(True)
        return object.__getattribute__(self, name)


@dataclass(frozen=True)
class CodeRun:
    """Shell code a program hands to the system shell (awk's ``system()``,
    ``print | "cmd"``): ``sh -c`` on POSIX, ``cmd /c`` on Windows. The
    interpreter analyzes it as a child process. ``stdin`` is its input
    (``None``: the program's own); ``certain`` is False when the program may
    not reach it."""
    code: str
    stdin: Value | None = None
    certain: bool = True
    language: str | None = None                  # "bash" or "cmd"; None: the system shell
    positional: tuple[Value, ...] = ()           # $1... of bash code
    env: tuple[tuple[str, Value], ...] = ()      # variables set for the code only
    # Another machine runs it (ssh, docker exec, adb shell): a fresh POSIX
    # process there, with no evidence, whose changes do not reach this one.
    remote: Remote | None = None
    directory: Text | None = None                # its working directory there, when given
    # The environment is only ``env`` (Python ``env=``, ``env -i``): nothing else is inherited.
    clean_env: bool = False


# Bash code that runs its arguments as a program: "$@" with positional = argv.
ARGV = '"$@"'


def argv_run(args: tuple[Arg, ...], *, stdin: Value | None = None, env: tuple[tuple[str, Value], ...] = (),
             directory: Text | None = None, remote: Remote | None = None) -> CodeRun:
    """A program run with these arguments (``sudo rm -rf x``: ``rm -rf x``),
    not through a shell, optionally from another directory."""
    values = tuple(Value.opaque(TextKind.ANY, "arguments") if a.spread else Value.of(a.text) for a in args)
    if remote is not None:
        return CodeRun(ARGV, stdin, language="bash", positional=values, env=env, remote=remote, directory=directory)
    if directory is None:
        return CodeRun(ARGV, stdin, language="bash", positional=values, env=env)
    return CodeRun('cd -- "$1" || exit 1; shift; "$@"', stdin, language="bash",
                   positional=(Value.of(directory), *values), env=env)


@dataclass
class CommandResult:
    effects: list[Effect] = field(default_factory=list)
    stdout: Value = EMPTY_VALUE
    stderr: Value = EMPTY_VALUE
    status: Status = Status.SUCCESS
    runs: list[CodeRun] = field(default_factory=list)     # code the program runs through the system shell
    # Code the program runs in its own place, with its input and output:
    # its status is the command's (sudo CMD, su -c CODE).
    then: CodeRun | None = None
    unknown_options: tuple[str, ...] = ()   # options the model does not know (see unmodeled_options)
    # Python and JavaScript: what the code is known to print (print, console.log), when it prints.
    shown: Value | None = None


class CommandModel(Protocol):
    names: frozenset[str]

    def run(self, call: Invocation) -> CommandResult: ...


def unresolved_options(call: Invocation, words: list[Arg], *flags: str) -> Effect:
    """Words that may be options deciding ``flags`` (``rm $OPTS f``: is it
    ``-r``?). The model judges its effects both ways; this records why."""
    shown = " ".join(w.describe() for w in words)
    return Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.UNRESOLVED_OPTIONS,
                                                f"{call.name}: {shown} may set {', '.join(flags)}"))


def unmodeled_options(call: Invocation, options: list[str]) -> CommandResult:
    """Options the model does not know (``rm --frobnicate``). The model
    stops here; :func:`run_model` runs it again as if they were not given."""
    shown = " ".join(dict.fromkeys(options))
    return CommandResult(
        effects=[unmodeled_effect(call.name, options)],
        stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
        stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"),
        status=Status.UNKNOWN, unknown_options=tuple(dict.fromkeys(options)))


def unmodeled_effect(name: str, options: Iterable[str]) -> Effect:
    """execution.unknown-option: options a model does not know."""
    shown = " ".join(dict.fromkeys(options))
    return Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.UNMODELED_OPTIONS, f"{name}: {shown}"))


def without_options(args: tuple[Arg, ...], options: Iterable[str], *, valued: bool = False) -> tuple[Arg, ...]:
    """``args`` as if ``options`` were not given: a long option's word goes
    (``--frob``, ``--frob=1``), a short one leaves its cluster (``-Zrf`` is
    ``-rf``), any other word written exactly (``/z``) goes. ``valued``: an
    option written alone (``-c 1-3``, ``--frob x``) takes the next word as
    its value. Nothing after ``--`` is an option."""
    names = set(options)
    shorts = {name[1] for name in names if len(name) == 2 and name[0] == "-" and name[1] != "-"}
    out: list[Arg] = []
    skip = False
    for index, arg in enumerate(args):
        if skip:
            skip = False
            continue
        text = arg.known
        if text == "--":
            out.extend(args[index:])
            break
        if text is None or text in names:
            if text is None:
                out.append(arg)
            else:
                skip = valued
            continue
        if text.startswith("--") and text.partition("=")[0] in names:
            continue
        if text.startswith("-") and not text.startswith("--") and len(text) > 2 and shorts & set(text[1:]):
            kept = "".join(c for c in text[1:] if c not in shorts)
            if kept:
                out.append(Arg(Text.literal("-" + kept)))
            continue
        out.append(arg)
    return tuple(out)


def fewer(items: Sequence[T], limit: int, key: Callable[[T], object]) -> tuple[list[T], bool]:
    """Arguments over the budget: repeats go (the last one keeps its place:
    it is often a destination). When still too many, the first quarter of
    the budget and the last quarter: what each does must also fit the effect
    budget, and the end of a list is often where it goes. True when every
    distinct one is kept."""
    seen: set = set()
    unique: list[T] = []
    for item in items[:-1]:
        mark = key(item)
        if mark not in seen:
            seen.add(mark)
            unique.append(item)
    unique.append(items[-1])
    if len(unique) <= limit:
        return unique, True
    quarter = max(1, limit // 4)
    return unique[:quarter] + unique[-quarter:], False


def _rejected(result: CommandResult) -> bool:
    return any(effect.action is Action.REJECT for effect in result.effects)


def _fewer_arguments(args: tuple[Arg, ...], limit: int) -> tuple[tuple[Arg, ...], bool]:
    kept, complete = fewer(args, limit, lambda arg: (arg.text.segments, arg.spread))
    return tuple(kept), complete


def too_many_arguments(name: str, count: int) -> CommandResult:
    """A command with more arguments than ``limits.arguments``: one syntax
    node can hold any number, so the step budget does not bound it. It is
    not analyzed; the unknown effect makes anything possibly changed."""
    return CommandResult(
        effects=[Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.BUDGET_EXCEEDED,
                                                      f"{name} with {count} arguments"))],
        stdout=Value.opaque(TextKind.ANY, f"output of {name}"),
        stderr=Value.opaque(TextKind.ANY, f"errors of {name}"),
        status=Status.UNKNOWN)


def run_model(model: CommandModel, call: Invocation) -> CommandResult:
    """Run ``model``. Over the argument budget, it runs with fewer arguments
    (:func:`_fewer_arguments`) and, when some are left out, an unknown
    effect says so. Options it does not know are reported, and it runs again
    as if they were not given: a newer version's option does not hide what
    the known ones do."""
    over: list[Effect] = []
    if len(call.args) > call.limits.arguments:
        args, complete = _fewer_arguments(call.args, call.limits.arguments)
        if not complete:
            over = too_many_arguments(call.name, len(call.args)).effects
        call = replace(call, args=args)
    result = model.run(call)
    unknown: dict[str, None] = {}
    for _ in range(3):
        if not result.unknown_options:
            break
        fresh = [o for o in result.unknown_options if o not in unknown]
        if not fresh:
            break
        unknown.update(dict.fromkeys(fresh))
        args = without_options(call.args, unknown)
        if args == call.args:
            break
        rerun = model.run(replace(call, args=args))
        if _rejected(rerun):
            # The program would reject the rest: the options likely take the next word as a value (cut -c 1-3).
            valued_args = without_options(call.args, unknown, valued=True)
            valued = model.run(replace(call, args=valued_args)) if valued_args != args else rerun
            if _rejected(valued):
                break           # rejected either way: the option matters, and what it does is not known
            args, rerun = valued_args, valued
        call, result = replace(call, args=args), rerun
    if unknown and not result.unknown_options:
        result = replace(result, effects=[unmodeled_effect(call.name, unknown), *result.effects])
    if over:
        result = replace(result, effects=[*over, *result.effects])
    return result


def broken(call: Invocation, problem: str, status: Status = Status.FAILURE) -> CommandResult:
    """A command line the program rejects as incomplete (``mkdir`` without
    a directory): it does nothing."""
    return CommandResult(effects=[Effect(Action.REJECT, UsageTarget(call.name, problem))],
                         stderr=Value.literal(f"{call.name}: {problem}\n") if status is Status.FAILURE else EMPTY_VALUE,
                         status=status)


def information(call: Invocation) -> CommandResult:
    """``--help`` / ``--version``: text on standard output, nothing else."""
    return CommandResult(stdout=Value.opaque(TextKind.ANY, f"{call.name} usage"))


def decide(call: Invocation, parsed, result: CommandResult, **flags: tuple[str, ...]) -> dict[str, bool | None]:
    """Whether each flag is given (``recursive=("-r", "--recursive")``):
    None when a word that may be an option could set it, which is recorded
    once in ``result`` (``execution.option-unresolved``)."""
    decided = {key: parsed.flag(*names) for key, names in flags.items()}
    undecided = [names[0] for key, names in flags.items() if decided[key] is None]
    if undecided:
        result.effects.append(unresolved_options(call, parsed.ambiguous, *undecided))
    return decided


def unsupported(call: Invocation, why: str) -> CommandResult:
    """The model recognizes the program but not this use of it."""
    return CommandResult(
        effects=[Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.UNSUPPORTED_ARGUMENTS, f"{call.name}: {why}"))],
        stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
        stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"),
        status=Status.UNKNOWN)


class CommandRegistry:
    """An explicit list of models; no discovery, no global registration.

    A model is for the programs of one platform: POSIX unless it sets
    ``platform = "windows"`` (``taskkill``, the Windows ``shutdown``). Two
    models may claim one name on different platforms."""

    def __init__(self, models: Iterable[CommandModel]):
        self._models: dict[tuple[str, str], CommandModel] = {}
        for model in models:
            platform = platform_of(model)
            for name in model.names:
                if (name, platform) in self._models:
                    raise ValueError(f"two models claim the command {name!r}")
                self._models[name, platform] = model

    def get(self, name: str, platform: str = "posix") -> CommandModel | None:
        return self._models.get((name, platform))

    def names(self) -> frozenset[str]:
        return frozenset(name for name, _ in self._models)


def platform_of(model: object) -> str:
    """"posix" or "windows": the platform whose program a model describes."""
    return getattr(model, "platform", "posix")
