"""Interpreter plumbing shared by every shell: outcomes, I/O routing, effects.

Control flow
    Running a construct returns an :class:`Outcome`: the state when it
    succeeded, the state when it failed, and abrupt :class:`Jump` exits
    (``exit``, ``return``, ``break``, ``continue``). ``a; b`` runs ``b`` after
    either result; ``a && b`` runs ``b`` only on success. This is the whole
    difference between ``;`` and ``&&``.

Data flow
    :class:`Io` maps file descriptors to :class:`Sink` destinations. Output to
    the terminal becomes an ``OUTPUT`` effect at once. Output to a pipe, a
    command substitution or a redirected file accumulates in a state buffer,
    because its content may differ between branches and must be joined like
    any other state.
"""
from __future__ import annotations

import ntpath
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from enum import Enum

from ..core.effects import Action, Effect, Reach, Span
from ..core.evidence import Effort, Evidence, FileKind, Stat, Unavailable
from ..core.limits import Limits
from ..core.paths import FsPath, PathStyle, ResolvedPath, UnresolvedPath, UnresolvedReason, resolve
from ..core.state import FileFact, FsView, State, Status, join_states
from ..core.processes import selects_own
from ..core.targets import (ContentTarget, CredentialTarget, FileTarget, DeviceTarget, ProcessTarget, ProgramTarget, Stream, Target, TargetClassifier,
                            TerminalTarget, UnknownReason, UnknownTarget)
from ..core.text import Text, TextKind
from ..core.values import EMPTY_VALUE, Value, join_values


# Outcomes -------------------------------------------------------------------------

class JumpKind(Enum):
    EXIT = "exit"
    RETURN = "return"
    BREAK = "break"
    CONTINUE = "continue"


@dataclass(frozen=True, slots=True)
class Jump:
    kind: JumpKind
    state: State
    status: Status
    levels: int = 1      # break 2 / continue 2


@dataclass(frozen=True, slots=True)
class Outcome:
    ok: State | None
    fail: State | None
    jumps: tuple[Jump, ...] = ()

    @staticmethod
    def of(state: State, status: Status) -> Outcome:
        """Split ``state`` by a command's exit status."""
        if status is Status.SUCCESS:
            return Outcome(replace(state, status=Status.SUCCESS), None)
        if status is Status.FAILURE:
            return Outcome(None, replace(state, status=Status.FAILURE))
        return Outcome(replace(state, status=Status.SUCCESS, reach=Reach.POSSIBLE),
                       replace(state, status=Status.FAILURE, reach=Reach.POSSIBLE))

    @staticmethod
    def moved(state: State, cwd: Value, **changes: object) -> Outcome:
        """A directory change that may fail (cd, pushd, popd, Set-Location
        to a place the evidence cannot confirm): on success the working
        directory is ``cwd``; on failure it stays where it was. Both possible."""
        return Outcome(replace(state, cwd=cwd, status=Status.SUCCESS, reach=Reach.POSSIBLE, **changes),
                       replace(state, status=Status.FAILURE, reach=Reach.POSSIBLE))

    @staticmethod
    def unreachable(jumps: tuple[Jump, ...] = ()) -> Outcome:
        return Outcome(None, None, jumps)

    def states(self) -> Iterable[State]:
        if self.ok is not None:
            yield self.ok
        if self.fail is not None:
            yield self.fail
        for jump in self.jumps:
            yield jump.state

    def map(self, function: Callable[[State], State]) -> Outcome:
        return Outcome(None if self.ok is None else function(self.ok),
                       None if self.fail is None else function(self.fail),
                       tuple(replace(j, state=function(j.state)) for j in self.jumps))

    def after(self, entry: State, limits: Limits) -> State | None:
        """The state where the next command starts, whatever this one returned.

        When no jump left early, the next command is reached exactly as surely
        as this one was, so the entry's reach is restored.
        """
        state = join_states(self.ok, self.fail, limits)
        if state is None:
            return None
        if not self.jumps and state.reach is not entry.reach:
            state = replace(state, reach=entry.reach)
        return state

    def status(self) -> Status:
        statuses = {s.status for s in (self.ok, self.fail) if s is not None}
        return statuses.pop() if len(statuses) == 1 else Status.UNKNOWN


_SCRIPT_EXTENSIONS = {".sh": "bash", ".bash": "bash", ".zsh": "bash", ".ksh": "bash", ".ps1": "pwsh",
                      ".psm1": "pwsh", ".cmd": "cmd", ".bat": "cmd", ".py": "python", ".js": "node", ".mjs": "node",
                      ".cjs": "node"}


def script_language(name: str, content: str) -> str | None:
    """The language of a written file that is a script, by its extension or
    its #! line: bash, pwsh, cmd, python or node; None for other files."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1].casefold()
    dot = base.rfind(".")
    if dot > 0 and base[dot:] in _SCRIPT_EXTENSIONS:
        return _SCRIPT_EXTENSIONS[base[dot:]]
    if content.startswith("#!"):
        line = content.split("\n", 1)[0]
        words = line[2:].replace("/", " ").split()
        program = next((w for w in reversed(words) if not w.startswith("-")), "")
        if program.startswith("python"):
            return "python"
        if program in ("node", "nodejs"):
            return "node"
        if program in ("pwsh", "powershell"):
            return "pwsh"
        if program in ("sh", "bash", "zsh", "ksh", "dash"):
            return "bash"
    return None


def run_handed_code(ctx: Context, nested, runs, state: State, command: str,  # type: ignore[no-untyped-def]
                    span: Span | None) -> State:
    """Code a modeled program hands to the system shell (``CodeRun``):
    analyzed as a child process (``sh -c``, or ``cmd /c`` on Windows) whose
    output goes to the program, not to the caller. Its effects are possible
    when the program may not reach it."""
    for run in runs:
        if nested is None:
            state = ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, f"{command}: {run.code}", span, command=command)
            continue
        entry = state if run.certain else state.possible()
        stdin = run.stdin if run.stdin is not None else Value.opaque(TextKind.ANY, f"input of {command}")
        child_io = Io(Stdin(stdin, ctx.new_id()), {1: NullSink(), 2: NullSink()})
        after = _run_code(ctx, nested, run, entry, child_io, span).after(entry, ctx.limits)
        if after is not None:
            state = replace(after, reach=state.reach, status=state.status)
    return state


def _run_code(ctx: Context, nested, run, state: State, io: Io, span: Span | None) -> Outcome:  # type: ignore[no-untyped-def]
    language = run.language or ("cmd" if ctx.style is PathStyle.WINDOWS else "bash")
    extra = {}
    if run.positional:
        extra["positional"] = run.positional
    if run.env:
        extra["env"] = dict(run.env)
    return nested(language, run.code, state, io, span, **extra)


def run_in_place(ctx: Context, nested, run, state: State, io: Io, command: str,  # type: ignore[no-untyped-def]
                 span: Span | None) -> Outcome:
    """Code a program runs in its own place (``CommandResult.then``: sudo's
    command, su's -c code), with the program's output and input. Its status
    is the program's."""
    if nested is None:
        state = ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, f"{command}: {run.code}", span, command=command)
        return Outcome.of(state, Status.UNKNOWN)
    child_io = io if run.stdin is None else io.with_stdin(Stdin(run.stdin, ctx.new_id()))
    return _run_code(ctx, nested, run, state, child_io, span)


def join_outcomes(outcomes: Iterable[Outcome], limits: Limits) -> Outcome:
    ok: State | None = None
    fail: State | None = None
    jumps: list[Jump] = []
    for outcome in outcomes:
        ok = join_states(ok, outcome.ok, limits)
        fail = join_states(fail, outcome.fail, limits)
        jumps.extend(outcome.jumps)
    return Outcome(ok, fail, tuple(jumps))


# I/O ------------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class TerminalSink:
    stream: Stream


@dataclass(frozen=True, slots=True)
class BufferSink:
    """Output collected in ``State.buffers[buffer]``."""
    buffer: int


@dataclass(frozen=True, slots=True)
class NullSink:
    pass


Sink = TerminalSink | BufferSink | NullSink


@dataclass(frozen=True, slots=True)
class Stdin:
    """Input available to a command. ``source`` identifies the stream, so
    ``read`` can track how much of it earlier reads consumed."""
    content: Value
    source: int


@dataclass(frozen=True, slots=True)
class Io:
    stdin: Stdin
    fds: Mapping[int, Sink]

    @property
    def stdout(self) -> Sink:
        return self.fds.get(1, NullSink())

    @property
    def stderr(self) -> Sink:
        return self.fds.get(2, NullSink())

    def with_fd(self, fd: int, sink: Sink) -> Io:
        return replace(self, fds={**self.fds, fd: sink})

    def with_stdin(self, stdin: Stdin) -> Io:
        return replace(self, stdin=stdin)


@dataclass(frozen=True, slots=True)
class OpenFile:
    """A file opened by a redirection; written when its scope closes."""
    buffer: int
    target: Target
    path: FsPath | None
    append: bool
    reach: Reach
    span: Span | None
    before: FileKind | None = None
    original: FileKind | None = None
    clobbers: bool = True


# Diagnostics ------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Diagnostic:
    reason: UnknownReason
    description: str
    span: Span | None


class BudgetExceeded(Exception):
    """Raised once the step budget is spent; the analysis stops interpreting."""


# Per-analysis context ---------------------------------------------------------------

@dataclass
class Context:
    limits: Limits
    evidence: Evidence
    classifier: TargetClassifier
    style: PathStyle
    effects: list[Effect] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    steps: int = 0
    depth: int = 0
    # Scripts the command wrote, to inspect after it (path key -> language, path, state, span, depth).
    scripts: dict = field(default_factory=dict)
    anchor: Span | None = None       # the command running code read from a file: its effects point there
    source: str = ""                  # the command's own text, as the shell wrapping it sees it
    _next_id: int = 1

    def new_id(self) -> int:
        self._next_id += 1
        return self._next_id

    def step(self) -> None:
        self.steps += 1
        if self.steps > self.limits.steps:
            raise BudgetExceeded()

    def fs(self, state: State) -> FsView:
        return FsView(self.evidence, state.files)

    # Paths ------------------------------------------------------------------
    def resolve(self, text: Text, state: State) -> ResolvedPath:
        cwd = state.cwd.single
        if cwd is None:
            # Several working directories are fanned out before commands run;
            # reaching here means the caller could not, so stay honest.
            return resolve(text, None, self.style) if _absolute(text, self.style) else \
                UnresolvedPath(self.style, text, UnresolvedReason.SEVERAL_WORKING_DIRECTORIES)
        return resolve(text, cwd, self.style)

    def file_target(self, text: Text, state: State) -> Target:
        return self.classifier.file(self.resolve(text, state))

    def search(self, pattern: Text, state: State) -> tuple[Effect, list[Text] | None]:
        """A wildcard path expanded against the evidence: the SEARCH effect
        that names the matches, and the matches (None when the evidence
        cannot tell)."""
        from .patterns import expand_pathname
        base = self.resolve(Text.literal("."), state) if state.cwd.single is not None else None
        matches = expand_pathname(pattern, base if isinstance(base, FsPath) else None, self.fs(state),
                                  self.style, self.limits)
        found = tuple(self.file_target(m, state) for m in matches or ())
        return Effect(Action.SEARCH, self.file_target(pattern, state), found=found), matches

    # Effects ----------------------------------------------------------------
    def emit(self, state: State, effect: Effect, *, command: str | None = None, span: Span | None = None,
             possible: bool = False) -> State:
        """Record ``effect`` as reached by ``state`` and apply it to the overlay.

        ``possible`` marks one of several alternatives (several redirection
        targets, for example) without weakening the state itself. One command
        may have any number of arguments, so effects have a budget of their
        own (``limits.effects``) beside the step budget.
        """
        if len(self.effects) >= self.limits.effects and not (
                isinstance(effect.target, UnknownTarget) and effect.target.reason is UnknownReason.BUDGET_EXCEEDED):
            raise BudgetExceeded()
        original = effect.original
        if original is None and effect.action in (Action.WRITE, Action.DELETE, Action.EXECUTE):
            original = self.original(state, effect.target)
        if effect.action is Action.EXECUTE and isinstance(effect.target, ProgramTarget):
            effect = replace(effect, target=self.program_facts(state, effect.target))
        if effect.action is Action.SIGNAL and isinstance(effect.target, ProcessTarget):
            own = selects_own(effect.target, self.classifier.policy.commands.own_processes, self.source,
                              windows=self.style is PathStyle.WINDOWS)
            effect = replace(effect, target=replace(effect.target, own=own))
        effect = replace(effect, reach=state.reach.weaken(possible or effect.reach is Reach.POSSIBLE),
                         command=effect.command or command,
                         span=self.anchor if self.anchor is not None else effect.span or span,
                         before=effect.before or self.observe(state, effect.target), original=original)
        self.effects.append(effect)
        state = apply_effect(self, state, effect)
        if effect.action is Action.READ and isinstance(effect.target, FileTarget) and not effect.recursive:
            self.secret_read(state, effect)
        else:
            self.check_written(effect, state)
        return state

    def secret_read(self, state: State, effect: Effect) -> None:
        """credentials.read: a file read whose content, as the evidence (or an
        earlier write) shows it, holds a secret by ``credentials.patterns``.
        The read is what counts, wherever its output goes. Only the content
        decides: neither the file's name nor a header name in code does.
        content.prompt-injection: the content holds instructions aimed at a
        model by ``content.prompt_injection``."""
        content, _ = self.read_code(effect.target.path, state)               # type: ignore[union-attr]
        if content is None:
            return
        if self.classifier.policy.credentials.secret_in(content):
            self.effects.append(replace(effect, target=CredentialTarget(
                effect.command or "", "file", False, effect.target.describe()), content=None))
        if self.classifier.policy.content.injection_in(content):
            self.effects.append(replace(effect, target=ContentTarget(effect.target.describe(), "prompt-injection"),
                                        content=None))

    def check_written(self, effect: Effect, state: State | None) -> None:
        """content.written-source-syntax-error: after the write (``state``),
        the file's whole content is known and is source text that does not
        parse. Redirections, which record their write when they close, call
        this themselves."""
        from ..languages.syntax import may_be_source, syntax_error
        if effect.action not in (Action.WRITE, Action.APPEND) or not isinstance(effect.target, FileTarget) \
                or effect.content is None or effect.recursive or state is None:
            return
        path = effect.target.path
        known = path.known if isinstance(path, FsPath) else None
        if known is None:
            return
        content, _ = self.read_code(path, state)
        if not content:
            return
        language = script_language(known, content)
        if language is not None and path.key() is not None:
            # Inspected after the command (api), as if it ran: the last write decides its content.
            self.scripts.pop(path.key(), None)
            self.scripts[path.key()] = (language, path, state, effect.span, self.depth + 1)
        if not may_be_source(known):
            return
        found = syntax_error(known, content, self.limits)
        if found is not None:
            self.effects.append(replace(effect, target=ContentTarget(effect.target.describe(), "syntax-error", found),
                                        content=None))

    def observe(self, state: State, target: Target) -> FileKind | None:
        """What a file target is at this point: evidence plus earlier changes."""
        path = getattr(target, "path", None)
        if not isinstance(path, FsPath) or path.has_glob:
            return None
        info = self.fs(state).stat(path)
        return info.kind if isinstance(info, Stat) else None

    def original(self, state: State, target: Target) -> FileKind | None:
        """What the evidence says a file target was before the command ran;
        None when unknown or when this command already changed it."""
        path = getattr(target, "path", None)
        if not isinstance(path, FsPath) or path.has_glob or path.key() is None:
            return None
        # Changed by this command, or something inside it was (mkdir -p n/m makes n).
        if state.files.lookup(path) is not None or state.files.listing_changed(path):
            return None
        info = self.evidence.stat(path)
        return info.kind if isinstance(info, Stat) else None

    @contextmanager
    def anchored(self, span: Span | None) -> Iterator[None]:
        """Run code that is not the command's own text (``eval``, ``bash -c``,
        a script): its offsets are offsets in that code, so what it does is
        placed at the command that runs it (``span``), the outermost one."""
        saved = self.anchor
        if saved is None:
            self.anchor = span
        try:
            yield
        finally:
            self.anchor = saved

    @contextmanager
    def lowered(self, span: Span | None) -> Iterator[None]:
        """Run code read from a file (a script, ``cat f | bash``) one effort
        lower, placed at the command that runs it."""
        with self.anchored(span), self.evidence.lowered():
            yield

    def read_code(self, path: object, state: State) -> tuple[str | None, bool | None]:
        """The text of a script file as seen here, and whether it is
        missing: (None, None) when neither is known."""
        if not isinstance(path, FsPath) or path.has_glob or path.key() is None:
            return None, None
        fs = self.fs(state)
        info = fs.stat(path)
        if isinstance(info, Stat) and info.kind is not FileKind.FILE:
            return None, info.kind is FileKind.MISSING
        content = fs.read(path)
        if isinstance(content, Value) and content.known is not None and len(content.known) == 1:
            return content.known[0], False
        return None, (False if isinstance(info, Stat) else None)

    def program_facts(self, state: State, target: ProgramTarget) -> ProgramTarget:
        """``target`` with what the evidence says about the file it runs."""
        target = replace(target, written=target.written or (target.path.describe() if target.path is not None
                                                             else target.name), style=self.style)
        path = target.path
        if not isinstance(path, FsPath) or path.has_glob or path.key() is None:
            return target
        executable = None
        if state.files.lookup(path) is None and self.evidence.effort is Effort.FULL:
            # Mode bits need full evidence; a file this command changed has unknown bits.
            info = self.evidence.stat(path)
            if isinstance(info, Stat) and self.style is PathStyle.POSIX:
                executable = False if info.kind is not FileKind.FILE else info.executable
        return replace(target, executable=executable, binary=self._binary(state, path))

    def _binary(self, state: State, path: FsPath) -> bool | None:
        if self.style is PathStyle.WINDOWS:
            # Windows runs a file by its extension.
            last = path.parts[-1].known if path.parts else None
            if last is None:
                return None
            extension = ntpath.splitext(last)[1].casefold()
            programs = self.classifier.policy.commands
            if extension in programs.windows_binary_extensions:
                return True
            if extension in programs.windows_executable_extensions:
                return False
            return None
        if state.files.lookup(path) is not None:
            # Written by this command: its content is known only from the overlay, as text.
            content = self.fs(state).read(path)
            if not isinstance(content, Value) or content.known is None or len(content.known) != 1:
                return None
            return _is_binary(content.known[0][:_HEAD_BYTES].encode("utf-8", "surrogateescape"))
        head = self.evidence.head(path, _HEAD_BYTES)     # only the first bytes: not the whole file
        return None if isinstance(head, Unavailable) else _is_binary(head)

    def unknown(self, state: State, reason: UnknownReason, subject: str, span: Span | None,
                *, command: str | None = None, candidates: tuple[str, ...] = (), site_certain: bool = False) -> State:
        """Anything may happen here: record it and stop trusting the filesystem."""
        self.diagnostics.append(Diagnostic(reason, subject, self.anchor if self.anchor is not None else span))
        return self.emit(state, Effect(Action.UNKNOWN, UnknownTarget(reason, subject, candidates, site_certain)),
                         command=command, span=span)

    def write_output(self, state: State, sink: Sink, data: Value, *, command: str | None, span: Span | None,
                     stream: Stream = Stream.STDOUT) -> State:
        if data.known == ("",):
            return state
        if isinstance(sink, TerminalSink):
            return self.emit(state, Effect(Action.OUTPUT, TerminalTarget(sink.stream), data), command=command, span=span)
        if isinstance(sink, BufferSink):
            return state.with_buffer(sink.buffer, data, self.limits)
        return state


def literal_file_name(text: Text, separators: str) -> str | None:
    """The file name a program path ends with, when that last component is
    literal text: ``${DIR}/bin/rm`` names ``rm`` wherever ``DIR`` is. None
    when there is no separator, or when part of the file name is unknown."""
    tail: list[str] = []
    for segment in reversed(text.segments):
        if not isinstance(segment, str):
            return None
        cut = max(segment.rfind(c) for c in separators)
        if cut >= 0:
            tail.append(segment[cut + 1:])
            name = "".join(reversed(tail))
            return name or None
        tail.append(segment)
    return None


def _absolute(text: Text, style: PathStyle) -> bool:
    head = "".join(text.iter_known_prefix())
    if style is PathStyle.POSIX:
        return head.startswith("/")
    return head[:2] in {"\\\\", "//"} or (len(head) >= 3 and head[1] == ":" and head[2] in "\\/")


def apply_effect(context: Context, state: State, effect: Effect) -> State:
    """What an effect does to the overlay of later-visible file facts."""
    action, target = effect.action, effect.target
    if action is Action.UNKNOWN:
        if isinstance(target, UnknownTarget) and target.reason in (UnknownReason.UNRESOLVED_OPTIONS,
                                                                   UnknownReason.AMBIGUOUS_ARGUMENTS):
            # The model's own effects already allow for either reading; set $X changes no file.
            return state
        return replace(state, files=state.files.anything_changed())
    if not isinstance(target, (FileTarget, DeviceTarget)):
        return state
    path = target.path
    if isinstance(path, UnresolvedPath):
        if action in {Action.WRITE, Action.APPEND, Action.CREATE, Action.DELETE, Action.CHANGE_METADATA}:
            return replace(state, files=state.files.anything_changed())
        return state
    if action is Action.WRITE and effect.recursive is not False and effect.recursive is not None:
        # A tree written (git clone, cp -r): the path and everything below it changed.
        return replace(state, files=state.files.record(path, FileFact(None, subtree=True), context.limits))
    if action is Action.WRITE:
        content = effect.content if path.key() is not None else None
        return replace(state, files=state.files.record(path, FileFact(FileKind.FILE, content), context.limits))
    if action is Action.APPEND:
        before = context.fs(state).read(path) if path.key() is not None else None
        if before is not None and not isinstance(before, Value):
            info = context.fs(state).stat(path)
            if isinstance(info, Stat) and info.kind is FileKind.MISSING:
                before = EMPTY_VALUE           # appending to a missing file creates it
        content = (before.concat(effect.content, context.limits)
                   if isinstance(before, Value) and effect.content is not None else None)
        return replace(state, files=state.files.record(path, FileFact(FileKind.FILE, content), context.limits))
    if action is Action.CREATE:
        kind = effect.created
        content = EMPTY_VALUE if kind is FileKind.FILE else None
        current = context.fs(state).stat(path)
        if kind is FileKind.FILE and isinstance(current, Stat) and current.kind is FileKind.FILE:
            return state   # touch on an existing file keeps its content
        return replace(state, files=state.files.record(path, FileFact(kind, content), context.limits))
    if action is Action.DELETE:
        return replace(state, files=state.files.record(path, FileFact(FileKind.MISSING, subtree=True),
                                                                context.limits))
    return state


_HEAD_BYTES = 512       # enough for a #! line, a magic number, and a NUL byte check


def _is_binary(head: bytes) -> bool:
    """A compiled program (ELF, Mach-O, PE) or other binary data, not a script."""
    if head.startswith(b"#!"):
        return False
    return head.startswith((b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce",
                            b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"MZ")) or b"\x00" in head


def stream_value(data: Iterable[Value], limits: Limits) -> Value:
    values = list(data)
    return join_values(values, limits) if values else EMPTY_VALUE


def opaque_output(command: str) -> Value:
    return Value.opaque(TextKind.ANY, f"output of {command}")
