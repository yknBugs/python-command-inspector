"""Abstract interpretation of Bash over possible states.

Each node returns an :class:`~..shell.runtime.Outcome`. Effects are recorded
in the :class:`~..shell.runtime.Context` as they are reached, with the reach of
the state that reached them.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any
from dataclasses import replace

from ..core.numbers import parse_int
from .aliases import AliasedBody, alias_name, blocked, parse_value, splice, with_active_aliases
from .braces import expand_braces
from ..commands.base import Arg, CommandRegistry, CommandResult, Invocation, broken, run_model
from ..core.effects import Action, Effect, Reach, Span
from ..core.evidence import FileKind, Stat
from ..core.paths import FsPath, PathStyle, ResolvedPath, UnresolvedPath
from ..core.state import Aliases, FileFact, ShellOption, State, Status, join_states
from ..core.targets import (DeviceKind, DeviceTarget, ErrorOutputTarget, FileTarget, ProgramTarget, Stream, TerminalTarget,
                            UnknownReason, VariableTarget)
from ..core.text import EMPTY, SECRET, Text, TextKind, tags_of
from ..core.values import EMPTY_VALUE, Value, join_values
from ..shell import ast
from ..shell.patterns import matches
from ..shell.runtime import (ShellStream, with_streams, run_handed_code, run_in_place, literal_file_name, Diagnostic, BufferSink, BudgetExceeded, Context, Io, Jump, JumpKind, NullSink, OpenFile,
                             Outcome, Sink, Stdin, TerminalSink, apply_effect, join_outcomes, opaque_output)
from ..shell.loops import fixpoint, join_states_all, loop_continue
from ..shell.scripts import POSIX_SHELLS, posix_language
from .expand import Expander, Mode
from .parser import BashParser
from ..shell.coverage import register

Handler = Callable[["BashInterpreter", object, State, Io, bool], Outcome]


class BashInterpreter:
    def __init__(self, ctx: Context, registry: CommandRegistry, parser: BashParser,
                 nested: Callable[..., Outcome] | None = None):
        self.ctx = ctx
        self.registry = registry
        self.parser = parser
        self.nested = nested          # (shell, source, state, io, span, ...): bash -c, scripts
        self.expander = Expander(self)
        # $(< f) bodies, which write the file's content; kept so that an id is never reused for another node.
        self._copied: dict[int, ast.Node] = {}
        self.frames: list = []        # running function calls (shell/recursion.py)
        # The prefix assignments of the running builtin: in effect while it runs,
        # so the command that time or command starts gets them ("X=1 command cmd").
        self.prefix: list = []
        # bash/aliases.py: the code being read (its lines take the aliases defined
        # before them), and the aliases being expanded (not expanded again).
        self._unit: ast.Node | None = None
        self._expanding: frozenset[str] = frozenset()
        self._alias_values: dict[str, ast.Node | None] = {}

    # Entry ------------------------------------------------------------------------
    def run(self, node: ast.Node, state: State, io: Io, condition: bool = False) -> Outcome:
        self.ctx.step()
        self.ctx.coverage.visit(node)
        handler = _HANDLERS.get(type(node))
        if handler is None:
            # Same as the PowerShell and CMD interpreters: a node no handler
            # knows is unsupported syntax, never a crash.
            state = self.ctx.unknown(state, UnknownReason.UNSUPPORTED_SYNTAX, type(node).__name__,
                                     getattr(node, "span", None))
            return Outcome.of(state, Status.UNKNOWN)
        return handler(self, node, state, io, condition)

    def run_unit(self, root: ast.Node, state: State, io: Io) -> Outcome:
        """Run code the shell reads now (the command, ``eval``, ``source``):
        the aliases defined so far apply to it."""
        saved = self._unit, self._expanding
        self._unit, self._expanding = root, frozenset()
        aliases = state.aliases.committed()
        if aliases is not state.aliases:
            state = replace(state, aliases=aliases)
        try:
            return self.run(root, state, io)
        finally:
            self._unit, self._expanding = saved

    def run_source(self, source: str, state: State, io: Io, span: Span | None) -> Outcome:
        """Parse and run nested code (eval, source, trap), within the depth budget."""
        if self.ctx.depth >= self.ctx.limits.depth:
            state = self.ctx.unknown(state, UnknownReason.BUDGET_EXCEEDED, "nesting depth", span)
            return Outcome.of(state, Status.UNKNOWN)
        try:
            parsed = self.parser.parse(source)
        except Exception:
            state = self.ctx.unknown(state, UnknownReason.BUDGET_EXCEEDED, "nested source too large", span)
            return Outcome.of(state, Status.UNKNOWN)
        # The code's offsets are offsets in its own text: its errors are placed at the command running it.
        anchor = self.ctx.anchor if self.ctx.anchor is not None else span
        for error in parsed.errors:
            self.ctx.diagnostics.append(Diagnostic(
                UnknownReason.SYNTAX_ERROR if error.error else UnknownReason.UNSUPPORTED_SYNTAX,
                error.description, anchor))
        register(self.ctx, bash_tree(parsed, anchor))
        self.ctx.depth += 1
        try:
            with self.ctx.anchored(span):
                outcome = self.run_unit(parsed.root, state, io)
        finally:
            self.ctx.depth -= 1
        # The line that ran it was read before: what it defined applies from the next line on.
        return outcome.map(lambda s: with_active_aliases(s, state.aliases))

    # Fan-out over working directories -------------------------------------------------
    def per_cwd(self, state: State, function: Callable[[State], Outcome]) -> Outcome:
        """Run ``function`` once per possible working directory."""
        if len(state.cwd) == 1:
            return function(state)
        outcomes = [function(replace(state, cwd=Value.of(cwd), reach=Reach.POSSIBLE)) for cwd in state.cwd]
        return join_outcomes(outcomes, self.ctx.limits)

    # Sequences and lists --------------------------------------------------------------
    def _sequence(self, node: ast.Sequence, state: State, io: Io, condition: bool) -> Outcome:
        if not node.items:
            return Outcome.of(state, Status.SUCCESS)
        jumps: list[Jump] = []
        current: State | None = state
        for index, (item, background) in enumerate(zip(node.items, node.background)):
            assert current is not None
            if node is self._unit and index and node.lines and node.lines[index]:
                aliases = current.aliases.committed()       # a new line is read
                if aliases is not current.aliases:
                    current = replace(current, aliases=aliases)
            last = index == len(node.items) - 1
            if background:
                outcome = self._background(item, current, io)
            else:
                asked = self.ctx.evidence.answered
                outcome = self.run(item, current, io, condition and last)
                if not isinstance(item, ast.AndOr) and not (condition and last):
                    outcome = self.errexit(outcome, asked)
            jumps.extend(outcome.jumps)
            if last:
                return Outcome(outcome.ok, outcome.fail, tuple(jumps))
            current = outcome.after(current, self.ctx.limits)
            if current is None:
                self.ctx.coverage.skip(node.items[index + 1:])      # after exit, return, break
                return Outcome.unreachable(tuple(jumps))
            if outcome.jumps:
                current = current.possible()
        raise AssertionError("unreachable")

    def _background(self, node: ast.Node, state: State, io: Io) -> Outcome:
        """``cmd &`` runs in a subshell; the parent continues at once with status 0."""
        outcome = self.subshell(node, state, io)
        after = outcome.after(state, self.ctx.limits) or state
        return Outcome.of(self.leave_subshell(state, after, keep_reach=True), Status.SUCCESS)

    def _and_or(self, node: ast.AndOr, state: State, io: Io, condition: bool) -> Outcome:
        left = self.run(node.left, state, io, True)
        start = left.ok if node.connector is ast.Connector.AND else left.fail
        if start is None:
            self.ctx.coverage.skip([node.right])
            return left
        asked = self.ctx.evidence.answered
        right = self.run(node.right, start, io, condition)
        if not condition:
            right = self.errexit(right, asked)
        if node.connector is ast.Connector.AND:
            return Outcome(right.ok, join_states(left.fail, right.fail, self.ctx.limits), left.jumps + right.jumps)
        return Outcome(join_states(left.ok, right.ok, self.ctx.limits), right.fail, left.jumps + right.jumps)

    def errexit(self, outcome: Outcome, asked: int) -> Outcome:
        """``set -e``: a failure outside a condition exits the shell. The
        shell ends for certain only on a failure the command itself decides
        (``false``, ``exit 1`` in a subshell); one that may rest on the
        evidence (the command asked it something since ``asked``) ends it
        possibly: what follows is still analyzed, as after a command whose
        result is not known."""
        fail = outcome.fail
        if fail is None or ShellOption.ERREXIT not in fail.options:
            return outcome
        if self.ctx.evidence.answered != asked:
            fail = fail.possible()
            return Outcome(outcome.ok, fail, (*outcome.jumps, Jump(JumpKind.EXIT, fail, Status.FAILURE)))
        return Outcome(outcome.ok, None, (*outcome.jumps, Jump(JumpKind.EXIT, fail, Status.FAILURE)))

    # Pipelines and subshells ------------------------------------------------------------
    def _pipeline(self, node: ast.Pipeline, state: State, io: Io, condition: bool) -> Outcome:
        limits = self.ctx.limits
        if len(node.commands) == 1:
            # "! cmd": one command is no pipeline; it runs in this shell (! x=/etc assigns x).
            result = self.run(node.commands[0], state, io, True)
            if node.negated:
                result = Outcome(_status(result.fail, Status.SUCCESS), _status(result.ok, Status.FAILURE),
                                 result.jumps)
            return result
        stdin = io.stdin
        current = state
        may_fail = False
        result = Outcome.of(state, Status.SUCCESS)
        with self.ctx.pipeline() as next_command:
            for index, command in enumerate(node.commands):
                last = index == len(node.commands) - 1
                if index:
                    next_command()
                stage_io = io.with_stdin(stdin)
                buffer = None
                if not last:
                    buffer = self.ctx.new_id()
                    stage_io = stage_io.with_fd(1, BufferSink(buffer))
                    if node.stderr_piped[index] if index < len(node.stderr_piped) else False:
                        stage_io = stage_io.with_fd(2, BufferSink(buffer))
                outcome = self.subshell(command, current, stage_io)
                if last:
                    result = outcome.map(lambda s: self.leave_subshell(state, s))
                    break
                ends = list(outcome.states())
                data = join_values([s.buffers.get(buffer, EMPTY_VALUE) for s in ends], limits) if ends else EMPTY_VALUE
                may_fail = may_fail or outcome.fail is not None
                after = outcome.after(current, limits)
                if after is None:
                    return Outcome.unreachable()
                current = self.leave_subshell(current, after.without_buffer(buffer), keep_reach=True)  # type: ignore[arg-type]
                stdin = Stdin(data, self.ctx.new_id())
        if ShellOption.PIPEFAIL in state.options and may_fail and result.ok is not None:
            result = Outcome(replace(result.ok, reach=Reach.POSSIBLE),
                             join_states(result.fail, replace(result.ok, status=Status.FAILURE, reach=Reach.POSSIBLE), limits),
                             result.jumps)
        if node.negated:
            result = Outcome(_status(result.fail, Status.SUCCESS), _status(result.ok, Status.FAILURE), result.jumps)
        return result

    def subshell(self, node: ast.Node, state: State, io: Io) -> Outcome:
        """Run ``node`` in a subshell: ``exit``, ``return`` and loop jumps end
        the subshell, never the parent."""
        outcome = self.run(node, state, io)
        ok, fail = outcome.ok, outcome.fail
        for jump in outcome.jumps:
            if jump.status is not Status.FAILURE:
                ok = join_states(ok, replace(jump.state, status=Status.SUCCESS), self.ctx.limits)
            if jump.status is not Status.SUCCESS:
                fail = join_states(fail, replace(jump.state, status=Status.FAILURE), self.ctx.limits)
        return Outcome(ok, fail)

    @staticmethod
    def leave_subshell(parent: State, child: State, keep_reach: bool = False) -> State:
        """Back in the parent: variables, directory and options are the
        parent's; the filesystem and outer output buffers are the child's."""
        return replace(parent, files=child.files, buffers=child.buffers, status=child.status,
                       reach=parent.reach if keep_reach else child.reach, consumed=child.consumed)

    def _subshell(self, node: ast.Subshell, state: State, io: Io, condition: bool) -> Outcome:
        return self.subshell(node.body, state, io).map(lambda s: self.leave_subshell(state, s))

    def _group(self, node: ast.Group, state: State, io: Io, condition: bool) -> Outcome:
        return self.run(node.body, state, io, condition)

    def capture(self, body: ast.Node, state: State, io: Io) -> tuple[Value, State]:
        """``$(...)``: run in a subshell and return its standard output."""
        if self.ctx.depth >= self.ctx.limits.depth:
            state = self.ctx.unknown(state, UnknownReason.BUDGET_EXCEEDED, "nesting depth", None)
            return Value.opaque(TextKind.ANY, "command substitution"), state
        buffer = self.ctx.new_id()
        if _copies_a_file(body):
            self._copied[id(body)] = body
        self.ctx.depth += 1
        try:
            outcome = self.subshell(body, state, io.with_fd(1, BufferSink(buffer)))
        finally:
            self.ctx.depth -= 1
        ends = list(outcome.states())
        if not ends:
            return EMPTY_VALUE, state
        output = join_values([s.buffers.get(buffer, EMPTY_VALUE) for s in ends], self.ctx.limits)
        after = join_states(outcome.ok, outcome.fail, self.ctx.limits)
        assert after is not None
        # $? after an assignment is the substitution's status.
        state = replace(self.leave_subshell(state, after.without_buffer(buffer), keep_reach=True), status=after.status)
        return output, state

    def process_substitution(self, part: ast.ProcessSub, state: State, io: Io) -> tuple[str, State]:
        """``<(cmd)`` becomes a readable path whose content is cmd's output."""
        number = 63 - (self.ctx.new_id() % 50)
        path = f"/dev/fd/{number}"
        if part.direction is ast.ProcessDirection.INPUT:
            output, state = self.capture(part.body, state, io)
            fs_path = self.ctx.resolve(Text.literal(path), state)
            if isinstance(fs_path, FsPath):
                state = replace(state, files=state.files.record(fs_path, FileFact(FileKind.FILE, output),
                                                                         self.ctx.limits))
        else:
            unknown_input = Stdin(Value.opaque(TextKind.ANY, "data written to " + path), self.ctx.new_id())
            outcome = self.subshell(part.body, state, io.with_stdin(unknown_input))
            after = outcome.after(state, self.ctx.limits)
            if after is not None:
                state = self.leave_subshell(state, after, keep_reach=True)
        return path, state

    # Compound commands ------------------------------------------------------------------
    def _redirected(self, node: ast.Redirected, state: State, io: Io, condition: bool) -> Outcome:
        def run(state: State) -> Outcome:
            opened = self.open_redirects(node.redirects, state, io, node.span)
            if opened.outcome is not None:
                self.ctx.coverage.skip([node.body])             # a redirection failed: the body does not run
                return opened.outcome
            outcome = self.run(node.body, opened.state, opened.io, condition)
            return self.close_redirects(outcome, opened.files)
        return self.per_cwd(state, run)

    def _if(self, node: ast.If, state: State, io: Io, condition: bool) -> Outcome:
        outcomes: list[Outcome] = []
        current: State | None = state
        jumps: list[Jump] = []
        for position, (test, body) in enumerate(node.clauses):
            if current is None:
                self.ctx.coverage.skip([part for clause in node.clauses[position:] for part in clause])
                break
            tested = self.run(test, current, io, True)
            jumps.extend(tested.jumps)
            if tested.ok is not None:
                outcomes.append(self.run(body, tested.ok, io, condition))
            else:
                self.ctx.coverage.skip([body])
            current = tested.fail
        if current is None:
            self.ctx.coverage.skip([node.otherwise])
        if current is not None:
            if node.otherwise is not None:
                outcomes.append(self.run(node.otherwise, current, io, condition))
            else:
                outcomes.append(Outcome.of(current, Status.SUCCESS) if current.status is not Status.SUCCESS
                                else Outcome(current, None))
        result = join_outcomes(outcomes, self.ctx.limits)
        return Outcome(result.ok, result.fail, (*jumps, *result.jumps))

    def _while(self, node: ast.While, state: State, io: Io, condition: bool) -> Outcome:
        def iteration(state: State) -> tuple[State | None, State | None, list[Jump]]:
            tested = self.run(node.condition, state, io, True)
            go, stop = (tested.fail, tested.ok) if node.until else (tested.ok, tested.fail)
            jumps = list(tested.jumps)
            if go is None:
                return None, stop, jumps
            body = self.run(node.body, go, io, condition)
            following = self._loop_continue(body, jumps)
            if node.update is not None and following is not None:
                updated = self.run(node.update, following, io, condition)
                jumps.extend(updated.jumps)
                following = updated.after(following, self.ctx.limits)
            return following, stop, jumps
        outcome = self._loop(state, iteration)
        if not self.ctx.coverage.visited(node.body):
            self.ctx.coverage.skip([node.body, node.update])         # the condition never held
        elif node.update is not None and not self.ctx.coverage.visited(node.update):
            self.ctx.coverage.skip([node.update])                    # every pass of the body leaves the loop
        return outcome

    def _for(self, node: ast.ForIn, state: State, io: Io, condition: bool) -> Outcome:
        if node.select:
            return self.per_cwd(state, lambda s: self._select(node, s, io, condition))

        def run(state: State) -> Outcome:
            if node.items is None:
                items: list[tuple[Arg, ...]] = [tuple(Arg(t) for t in _positional_texts(state))]
            else:
                items, state, _ = self.expander.fields(node.items, state, io, node.span)
            if len(items) > 1:
                outcomes = [self._for_items(node, list(vector), state.possible(), io, condition) for vector in items]
                return join_outcomes(outcomes, self.ctx.limits)
            return self._for_items(node, list(items[0]) if items else [], state, io, condition)
        return self.per_cwd(state, run)

    def _for_items(self, node: ast.ForIn, items: list[Arg], state: State, io: Io, condition: bool) -> Outcome:
        limits = self.ctx.limits
        known = []
        for arg in items:
            if arg.spread:
                break
            known.append(arg.text)
        unknown_tail = len(known) < len(items)
        remaining: Value = Value.opaque(TextKind.ANY, f"items of for {node.variable}")
        exits: list[State] = []
        jumps: list[Jump] = []
        current: State | None = state
        for position, text in enumerate(known):
            if current is None:
                break
            if position >= limits.loop_iterations:
                # Too many items to follow one by one: the rest run as one
                # widened iteration that may repeat.
                unknown_tail = True
                remaining = Value(known[position:], limits, f"items of for {node.variable}")
                break
            body = self.run(node.body, current.assign(node.variable, Value.of(text)), io, condition)
            current = self._loop_continue(body, jumps, exits, entry=current)
        if unknown_tail and current is not None:

            def iteration(s: State) -> tuple[State | None, State | None, list[Jump]]:
                body_jumps: list[Jump] = []
                body = self.run(node.body, s.possible().assign(node.variable, remaining), io, condition)
                return self._loop_continue(body, body_jumps), s.possible(), body_jumps
            tail = self._loop(current, iteration)
            return Outcome(join_states(tail.ok, join_states_all(exits, limits), limits), tail.fail, (*jumps, *tail.jumps))
        if not known and not unknown_tail:
            self.ctx.coverage.skip([node.body])                      # no items: the body does not run
        if current is not None:
            exits.append(current)
        after = join_states_all(exits, limits)
        if after is None:
            return Outcome.unreachable(tuple(jumps))
        # A for loop returns its last command's status, or 0 without iterations.
        base = Outcome.of(after, after.status if items else Status.SUCCESS)
        return Outcome(base.ok, base.fail, tuple(jumps))

    def _loop_continue(self, body: Outcome, jumps: list[Jump], exits: list[State] | None = None,
                       entry: State | None = None) -> State | None:
        return loop_continue(self.ctx, body, jumps, exits, entry)

    def _select(self, node: ast.ForIn, state: State, io: Io, condition: bool) -> Outcome:
        """``select x in a b``: prints a menu on stderr, then reads lines until
        the input ends or the body breaks. Each line runs the body with ``x``
        the item it numbers, or empty for any other line, and ``REPLY`` the
        line: the body runs any number of times, with any item."""
        if node.items is None:
            vectors: list[tuple[Arg, ...]] = [tuple(Arg(t) for t in _positional_texts(state))]
        else:
            vectors, state, _ = self.expander.fields(node.items, state, io, node.span)
        texts: list[Text] = [EMPTY]
        spread = False
        for vector in vectors:
            for arg in vector:
                spread = spread or arg.spread
                texts.append(arg.text)
        if len(texts) == 1 and not spread:
            return Outcome.of(state, Status.SUCCESS)        # no items: no menu, nothing is read
        choice = Value.opaque(TextKind.ANY, f"item chosen in select {node.variable}") if spread else \
            Value(texts, self.ctx.limits, f"item chosen in select {node.variable}")
        state = self.ctx.write_output(state, io.stderr, Value.opaque(TextKind.ANY, f"menu of select {node.variable}"),
                                      command=None, span=node.span, stream=Stream.STDERR)
        reply = Value.opaque(TextKind.ANY, "line read by select")

        def iteration(s: State) -> tuple[State | None, State | None, list[Jump]]:
            body_jumps: list[Jump] = []
            entry = s.possible().assign(node.variable, choice).assign("REPLY", reply)
            body = self.run(node.body, entry, io, condition)
            return self._loop_continue(body, body_jumps), s.possible(), body_jumps
        tail = self._loop(state, iteration)
        return Outcome(tail.ok, tail.fail, tail.jumps)

    def _loop(self, state: State, iteration: Callable[[State], tuple[State | None, State | None, list[Jump]]]) -> Outcome:
        return fixpoint(self.ctx, state, iteration)

    def _case(self, node: ast.Case, state: State, io: Io, condition: bool) -> Outcome:
        subject, state, _ = self.expander.single(node.subject, state, io)
        outcomes: list[Outcome] = []
        current: State | None = state
        forced: State | None = None     # reached by ;& from the previous arm
        for position, arm in enumerate(node.arms):
            if current is None and forced is None:
                self.ctx.coverage.skip([part for later in node.arms[position:]
                                        for part in (*later.patterns, later.body)])
                break
            entered: State | None = forced
            tested: State | None = current
            before = current
            if current is None:
                self.ctx.coverage.skip(arm.patterns)        # entered by ;& only: its patterns are not tested
            else:
                verdict: bool | None = False
                for pattern_word in arm.patterns:
                    pattern, current, _ = self.expander.single(pattern_word, current, io, Mode.PATTERN)
                    results = {matches(s, p) for s in subject for p in pattern}
                    verdict = True if results == {True} else (None if True in results or None in results else verdict)
                    if verdict is True:
                        self.ctx.coverage.skip(arm.patterns[arm.patterns.index(pattern_word) + 1:])
                        break
                if verdict is True:
                    entered = join_states(entered, current, self.ctx.limits)
                    tested = None
                elif verdict is None:
                    entered = join_states(entered, current.possible(), self.ctx.limits)
                    tested = current.possible()
            forced = None
            if entered is None:
                self.ctx.coverage.skip([arm.body])
                current = tested
                continue
            outcome = self.run(arm.body, entered, io, condition) if arm.body is not None else Outcome.of(entered, Status.SUCCESS)
            if arm.terminator is ast.CaseTerminator.FALLTHROUGH:
                forced = outcome.after(entered, self.ctx.limits)
                outcomes.append(Outcome(None, None, outcome.jumps))
            elif arm.terminator is ast.CaseTerminator.CONTINUE_MATCHING:
                outcomes.append(Outcome(None, None, outcome.jumps))
                resumed = outcome.after(entered, self.ctx.limits)
                # ;;& tests the next patterns whether this arm ran or not: as surely as this one was tested,
                # unless the arm may leave (exit, return, break).
                tested = join_states(tested, resumed, self.ctx.limits)
                if tested is not None and before is not None and not outcome.jumps and forced is None \
                        and entered is not None and resumed is not None:
                    tested = replace(tested, reach=before.reach)
            else:
                outcomes.append(outcome)
            current = tested
        if forced is not None:
            outcomes.append(Outcome.of(forced, Status.SUCCESS))
        if current is not None:
            outcomes.append(Outcome.of(current, Status.SUCCESS))
        return join_outcomes(outcomes, self.ctx.limits)

    def _function_def(self, node: ast.FunctionDef, state: State, io: Io, condition: bool) -> Outcome:
        # Its body was read here: it keeps the aliases there are now.
        body = node.body if not state.aliases.active or state.aliases.active_enabled is False else \
            AliasedBody(node.body, state.aliases.active, state.aliases.active_enabled)
        return Outcome.of(replace(state, functions={**state.functions, node.name: body}), Status.SUCCESS)

    def _test(self, node: ast.TestCommand, state: State, io: Io, condition: bool) -> Outcome:
        from .builtins import evaluate_test_expr
        return self.per_cwd(state, lambda s: evaluate_test_expr(self, node.expression, s, io))

    def _arith(self, node: ast.ArithCommand, state: State, io: Io, condition: bool) -> Outcome:
        value, state, failed = self.expander.arithmetic(node.expression, state, io)
        known = value.known
        if failed:
            state = self.ctx.write_output(state, io.stderr, Value.opaque(TextKind.ANY, "arithmetic error"),
                                          command=None, span=node.span, stream=Stream.STDERR)
            return Outcome.of(state, Status.FAILURE)
        if known is None:
            return Outcome.of(state, Status.UNKNOWN)
        return Outcome.of(state, Status.FAILURE if known == "0" else Status.SUCCESS)

    def _unsupported(self, node: ast.Unsupported, state: State, io: Io, condition: bool) -> Outcome:
        reason = UnknownReason.SYNTAX_ERROR if node.error else UnknownReason.UNSUPPORTED_SYNTAX
        state = self.ctx.unknown(state, reason, node.description, node.span)
        return Outcome.of(state, Status.UNKNOWN)

    def _declaration(self, node: ast.Declaration, state: State, io: Io, condition: bool) -> Outcome:
        from .builtins import declare
        return declare(self, node, state, io)

    # Simple commands -----------------------------------------------------------------------
    def _simple(self, node: ast.SimpleCommand, state: State, io: Io, condition: bool) -> Outcome:
        if node.words and state.aliases.active and state.aliases.active_enabled is not False:
            expanded = self._alias(node, state, io, condition)
            if expanded is not None:
                return expanded
        return self._flush_streams(self.per_cwd(state, lambda s: self._simple_in(node, s, with_streams(io, s))))

    # Aliases (bash/aliases.py) ----------------------------------------------------------
    def _alias(self, node: ast.SimpleCommand, state: State, io: Io, condition: bool) -> Outcome | None:
        """The command, its first word an alias: each value it may have, and
        the command itself when the alias, or its expansion, may not apply."""
        aliases = state.aliases
        name = alias_name(node.words[0])
        if name is None or name in self._expanding or name not in aliases.active:
            return None
        value, certain = aliases.active[name]
        names = self._expanding | {name}
        readings: list[tuple[ast.Node | None, Text]] = []
        for text in value:
            known = text.known
            root = self._alias_root(known) if known is not None else None
            spliced = None if root is None else \
                splice(root, node, self._alias_rest(known or "", node.words[1:], aliases, names), names)
            readings.append((spliced, text))
        plain = not certain or aliases.active_enabled is None
        branch = state.possible() if plain or len(readings) > 1 else state
        outcomes = []
        for spliced, text in readings:
            if spliced is None:
                unknown = self.ctx.unknown(branch, UnknownReason.UNRESOLVED_COMMAND, f"alias {name}={text.describe()}",
                                           node.span, command=name)
                outcomes.append(Outcome.of(unknown, Status.UNKNOWN))
                continue
            saved, self._expanding = self._expanding, names
            try:
                outcomes.append(self.run(spliced, branch, io, condition))
            finally:
                self._expanding = saved
        if plain:
            unexpanded = replace(node, words=(blocked(node.words[0]), *node.words[1:]))
            outcomes.append(self._simple(unexpanded, branch, io, condition))
        return join_outcomes(outcomes, self.ctx.limits)

    def _alias_root(self, text: str) -> ast.Node | None:
        if text not in self._alias_values:
            self._alias_values[text] = parse_value(text, self.parser.parse)
        return self._alias_values[text]

    def _alias_rest(self, text: str, rest: tuple[ast.Word, ...], aliases: Aliases,
                    names: frozenset[str]) -> tuple[ast.Word, ...]:
        """The words after an alias; a value that ends in a blank makes the
        next one an alias too (``alias sudo='sudo '``)."""
        if not text or text[-1] not in " \t" or not rest:
            return rest
        name = alias_name(rest[0])
        if name is None or name in names or name not in aliases.active:
            return rest
        value, certain = aliases.active[name]
        single = value.single
        known = single.known if single is not None and certain else None
        root = self._alias_root(known) if known is not None else None
        if not isinstance(root, ast.SimpleCommand) or root.assignments or root.redirects:
            return rest     # left as a plain word (an approximation)
        tail = self._alias_rest(known or "", rest[1:], aliases, names | {name})
        spliced = splice(root, ast.SimpleCommand((), rest, (), rest[0].span), tail, names | {name})
        return spliced.words if isinstance(spliced, ast.SimpleCommand) else rest

    def _flush_streams(self, outcome: Outcome) -> Outcome:
        """What the command wrote through a descriptor "exec >file" changed
        reaches the file now, as bash writes at once: a later read sees it."""
        files: dict[int, tuple[OpenFile, bool]] = {}
        for state in outcome.states():
            for stream in state.streams:
                if stream.file is not None and state.buffers.get(stream.file.buffer, EMPTY_VALUE) != EMPTY_VALUE:
                    files[stream.file.buffer] = (stream.file, stream.possible)
        if not files:
            return outcome
        return self.close_redirects(outcome, [replace(file, reach=Reach.POSSIBLE) if possible else file
                                              for file, possible in files.values()])

    def _exec_redirects(self, state: State, before: Io, after: Io, files: list[OpenFile]) -> State:
        """``exec`` with only redirections: the shell's own descriptors change
        for every later command (:class:`ShellStream`)."""
        streams = {stream.fd: stream for stream in state.streams}
        by_buffer = {file.buffer: file for file in files}
        changed = {fd for fd in before.fds.keys() | after.fds.keys() if before.fds.get(fd) != after.fds.get(fd)}
        for fd in sorted(changed):
            sink = after.fds.get(fd, NullSink())
            old = streams.get(fd)
            file = by_buffer.get(sink.buffer) if isinstance(sink, BufferSink) else None
            if file is None and isinstance(sink, BufferSink):
                # A duplicate of a descriptor exec changed before (exec >log; exec 2>&1).
                file = next((s.file for s in streams.values() if s.sink == sink), None)
            streams[fd] = ShellStream(fd, old.replaced if old is not None else before.fds.get(fd), sink,
                                      replace(file, append=True) if file is not None else None)
        if after.stdin != before.stdin:
            old = streams.get(0)
            streams[0] = ShellStream(0, old.replaced if old is not None else before.stdin, after.stdin)
        return replace(state, streams=tuple(streams.values()))

    def _simple_in(self, node: ast.SimpleCommand, state: State, io: Io) -> Outcome:
        limits = self.ctx.limits
        assignments: list[tuple[ast.Assignment, Value, tuple[Value, ...] | None]] = []
        aborts: bool | None = False
        status_before = state.status
        substituted = False
        for assignment in node.assignments:
            value, elements, state, assignment_aborts = self.assignment_value(assignment, state, io)
            substituted = substituted or _has_substitution(assignment)
            aborts = _either(aborts, assignment_aborts)
            assignments.append((assignment, value, elements))
        bound, state, word_aborts = self.expander.bound_fields(node.words, state, io, node.span)
        unmatched = self.expander.unmatched
        vectors = [vector for vector, _ in bound]
        aborts = _either(aborts, word_aborts)
        jumps: tuple[Jump, ...] = ()
        if unmatched is True and aborts is not True:
            self.ctx.coverage.skip(node.redirects)                   # failglob: the command does not run
            if aborts is None:                                       # and ${X:?} may end the shell
                state = state.possible()
                jumps = (Jump(JumpKind.EXIT, state, Status.FAILURE),)
            return Outcome(None, state, jumps)
        if aborts is True:
            self.ctx.coverage.skip(node.redirects)                   # an expansion error: nothing is opened
            return Outcome.unreachable((Jump(JumpKind.EXIT, state, Status.FAILURE),))
        if aborts is None:
            jumps = (Jump(JumpKind.EXIT, state.possible(), Status.FAILURE),)
            state = state.possible()
        opened = self.open_redirects(node.redirects, state, io, node.span)
        if opened.outcome is not None:
            return Outcome(opened.outcome.ok, opened.outcome.fail, (*jumps, *opened.outcome.jumps))
        if node.redirects and vectors and all(_bare_exec(v) for v in vectors) and "exec" not in state.functions:
            # "exec >log": the files are opened (">" empties them now) and stay open for the rest of the shell.
            outcome = self.close_redirects(Outcome.of(opened.state, Status.SUCCESS), opened.files)
            outcome = outcome.map(lambda s: self._exec_redirects(s, io, opened.io, opened.files))
            return Outcome(outcome.ok, outcome.fail, (*jumps, *outcome.jumps))
        state, io = opened.state, opened.io
        if self._copied.get(id(node)) is node:
            # $(< f): bash writes the file's content instead of running a command (bash's cat_file).
            state = self.ctx.write_output(state, io.stdout, io.stdin.content, command=None, span=node.span,
                                          stream=Stream.STDOUT)
            outcome = self.close_redirects(Outcome.of(state, Status.SUCCESS), opened.files)
            return Outcome(outcome.ok, outcome.fail, (*jumps, *outcome.jumps))
        protected = [a.name for a, _, _ in assignments if (var := state.var(a.name)) is not None and var.readonly]
        if protected and any(vectors):
            # "UID=0 cmd": the assignment fails and the command does not run.
            for assignment, value, _ in assignments:
                if assignment.name in protected:
                    state = self.rejected_assignment(state, assignment.name, value, node.span)
            state = self.ctx.write_output(state, io.stderr, Value.literal(f"{protected[0]}: readonly variable\n"),
                                          command=None, span=node.span, stream=Stream.STDERR)
            return self.close_redirects(Outcome(None, state, jumps), opened.files)
        outcomes = []
        # The command runs whichever value its name takes: execution.unresolved is as certain as this.
        site_certain = state.reach is Reach.CERTAIN
        # A name with one known value is resolved, however it is written ($X, $W/$S).
        names = {vector[0].known if not vector[0].spread else None for vector, _ in bound if vector}
        dynamic = None if len(names) == 1 and None not in names or not node.words else _dynamic_name(node.words[0])
        for vector, bindings in bound:
            branch = state.possible() if len(bound) > 1 else state
            for name, text in bindings:
                branch = branch.narrow(name, text)
            if not vector:
                outcomes.append(self._assign_only(assignments, branch, node, substituted, status_before, io))
            else:
                outcomes.append(self.command(vector, assignments, branch, io, node.span,
                                             dynamic=dynamic,
                                             site_certain=site_certain))
        if unmatched is None:
            outcomes.append(Outcome(None, state.possible()))   # failglob on some readings: they do not run
        outcome = join_outcomes(outcomes, limits)
        outcome = self.close_redirects(outcome, opened.files)
        return Outcome(outcome.ok, outcome.fail, (*jumps, *outcome.jumps))

    def _assign_only(self, assignments: list[tuple[ast.Assignment, Value, tuple[Value, ...] | None]], state: State,
                     node: ast.SimpleCommand, substituted: bool, status_before: Status, io: Io) -> Outcome:
        failed = False
        for assignment, value, elements in assignments:
            state, rejected = self.guarded_assign(state, assignment.name, value, elements, node.span, io)
            failed = failed or rejected     # rejected: the old value stays
        if failed:
            # A non-interactive Bash exits when a plain assignment hits a
            # read-only variable. Only exit, exec and an unset variable's
            # ${X:?} end the shell here (user 2026-12-21): the assignment
            # fails and what follows is analyzed.
            return Outcome.of(state, Status.FAILURE)
        return Outcome.of(state, state.status if substituted else Status.SUCCESS)

    def guarded_assign(self, state: State, name: str, value: Value, elements: tuple[Value, ...] | None,
                       span: Span | None, io: Io, *, exported: bool | None = None,
                       readonly: bool | None = None) -> tuple[State, bool]:
        """Assign as Bash does when ``name`` may be read-only; returns the
        state and whether Bash certainly refused. A variable read-only on
        some paths only keeps its old value there: either value may follow,
        and the refusal is possible."""
        var = state.var(name)
        if var is not None and var.readonly:
            state = self.rejected_assignment(state, name, value, span)
            state = self.ctx.write_output(state, io.stderr, Value.literal(f"{name}: readonly variable\n"),
                                          command=None, span=span, stream=Stream.STDERR)
            return state, True
        if var is not None and var.readonly is None:
            state = replace(self.rejected_assignment(state.possible(), name, value, span), reach=state.reach)
            value, elements = var.value.join(value, self.ctx.limits), None
        return self.assign(state, name, value, elements, span, exported=exported, readonly=readonly), False

    def rejected_assignment(self, state: State, name: str, value: Value, span: Span | None) -> State:
        """Record an assignment the shell refuses: the variable keeps its value."""
        return self.ctx.emit(state, Effect(Action.SET, VariableTarget(name, False, rejected=True), value), span=span)

    def assign(self, state: State, name: str, value: Value, elements: tuple[Value, ...] | None,
               span: Span | None, *, exported: bool | None = None, readonly: bool | None = None) -> State:
        state = state.assign(name, value, exported=exported, readonly=readonly, elements=elements)
        var = state.var(name)
        if var is not None and var.exported:
            state = self.ctx.emit(state, Effect(Action.SET, VariableTarget(name, True), value), span=span)
        return state

    def assignment_value(self, assignment: ast.Assignment, state: State, io: Io
                         ) -> tuple[Value, tuple[Value, ...] | None, State, bool | None]:
        self.ctx.coverage.visit(assignment)
        limits = self.ctx.limits
        if assignment.array is not None:
            vectors, state, aborts = self.expander.fields(assignment.array, state, io, assignment.span)
            if len(vectors) == 1 and not any(a.spread for a in vectors[0]):
                elements = tuple(Value.of(a.text) for a in vectors[0])
                if assignment.append:
                    old = state.var(assignment.name)
                    if old is not None and old.elements is not None:
                        elements = (*old.elements, *elements)
                    else:
                        return Value.opaque(TextKind.ANY, f"${assignment.name}"), None, state, aborts
                return (elements[0] if elements else EMPTY_VALUE), elements, state, aborts
            return Value.opaque(TextKind.ANY, f"${assignment.name}"), None, state, aborts
        if assignment.index is not None:
            # a[i]=v changes one element; the array's shape is not tracked further.
            _, state, _ = self.expander.single(assignment.index, state, io)     # a[$(cmd)]=v runs cmd
            if assignment.value is not None:
                _, state, _ = self.expander.single(assignment.value, state, io)
            return Value.opaque(TextKind.ANY, f"${assignment.name}"), None, state, False
        if assignment.value is None:
            value = EMPTY_VALUE
            aborts: bool | None = False
        else:
            value, state, aborts = self.expander.single(assignment.value, state, io)
        if assignment.append:
            old = state.var(assignment.name)
            base = old.value if old is not None else Value.opaque(TextKind.ANY, "$" + assignment.name)
            value = base.concat(value, limits)
        return value, None, state, aborts

    # Redirections ---------------------------------------------------------------------------
    class Opened:
        def __init__(self, state: State, io: Io, files: list[OpenFile], outcome: Outcome | None = None):
            self.state, self.io, self.files, self.outcome = state, io, files, outcome

    def open_redirects(self, redirects: tuple[ast.Redirect, ...], state: State, io: Io, span: Span) -> Opened:
        opened = self._open_redirects(redirects, state, io, span)
        if opened.outcome is not None:
            # One failed (an ambiguous or unopenable target): the ones after it are not opened.
            self.ctx.coverage.skip(r for r in redirects if not self.ctx.coverage.visited(r))
        # Error output that reached somewhere and now goes nowhere: 2>/dev/null, &>/dev/null, 2>&-.
        if opened.outcome is None and isinstance(opened.io.stderr, NullSink) and \
                not isinstance(io.stderr, NullSink) and any(_touches_stderr(r) for r in redirects):
            state = self.ctx.emit(opened.state, Effect(Action.SUPPRESS, ErrorOutputTarget("redirect")),
                                  span=next(r.span for r in reversed(redirects) if _touches_stderr(r)))
            opened = self.Opened(state, opened.io, opened.files)
        return opened

    def _open_redirects(self, redirects: tuple[ast.Redirect, ...], state: State, io: Io, span: Span) -> Opened:
        files: list[OpenFile] = []
        inputs: list[tuple[Value, int]] = []      # "< f": read when the command runs, after every redirection
        for redirect in redirects:
            self.ctx.coverage.visit(redirect)
            op = redirect.op
            if op in {ast.RedirectOp.HEREDOC, ast.RedirectOp.HERESTRING}:
                body, state, _ = self.expander.single(redirect.body or ast.Word((), span), state, io)
                if op is ast.RedirectOp.HERESTRING:
                    body = body.concat(Value.literal("\n"), self.ctx.limits)
                if redirect.fd in (None, 0):
                    io = io.with_stdin(Stdin(body, self.ctx.new_id()))
                continue
            fd = redirect.fd if redirect.fd is not None else (0 if op in {ast.RedirectOp.READ, ast.RedirectOp.READ_WRITE,
                                                                          ast.RedirectOp.DUPLICATE_INPUT} else 1)
            if redirect.fd_var is not None:
                target = redirect.target.literal if redirect.target is not None else None
                if target is not None:
                    self.ctx.coverage.visit(redirect.target)
                if target == "-":
                    # {fd}>&-: close the descriptor whose number $fd holds.
                    var = state.var(redirect.fd_var)
                    number = var.value.single.known if var is not None and var.value.single is not None else None
                    if number is not None and number.isdigit():
                        io = io.with_fd(parse_int(number), NullSink())
                    continue
                # {fd}>file: a new descriptor (bash takes the lowest free one from 10); its number goes to $fd.
                fd = max((n for n in io.fds if n >= 10), default=9) + 1
                state = state.assign(redirect.fd_var, Value.literal(str(fd)))
            if redirect.target is None:
                # <&- and >&-: the descriptor is closed. Reads get nothing; writes go nowhere.
                io = io.with_stdin(Stdin(EMPTY_VALUE, self.ctx.new_id())) if fd == 0 else io.with_fd(fd, NullSink())
                continue
            if op in {ast.RedirectOp.DUPLICATE_OUTPUT, ast.RedirectOp.DUPLICATE_INPUT}:
                word = redirect.target.literal
                if word is not None:
                    self.ctx.coverage.visit(redirect.target)     # >&2: a descriptor, as written
                else:
                    # >&$fd: a descriptor when the expansion is a number (or -), a file otherwise.
                    expanded, state, _ = self.expander.single(redirect.target, state, io)
                    known = expanded.single.known if expanded.single is not None else None
                    if known is not None and (known.isdigit() or known == "-"):
                        word = known
                if word is not None and (word.isdigit() or word == "-"):
                    if op is ast.RedirectOp.DUPLICATE_INPUT:
                        if word == "-":
                            io = io.with_stdin(Stdin(EMPTY_VALUE, self.ctx.new_id()))
                        elif word != "0":
                            io = io.with_stdin(Stdin(Value.opaque(TextKind.ANY, f"descriptor {word}"), self.ctx.new_id()))
                        continue
                    io = io.with_fd(fd, NullSink() if word == "-" else io.fds.get(parse_int(word), NullSink()))
                    continue
                if op is ast.RedirectOp.DUPLICATE_INPUT:
                    io = io.with_stdin(Stdin(Value.opaque(TextKind.ANY, "duplicated input"), self.ctx.new_id()))
                    continue
                if redirect.fd is None:
                    op = ast.RedirectOp.WRITE_BOTH   # ">&file" is "&>file"
            target_words, _ = expand_braces(redirect.target, 2)
            self.ctx.coverage.visit(redirect.target)
            if len(target_words) != 1:
                # "> {a,b}" or "> {,}": an ambiguous redirect; the command fails and writes nothing.
                return self.Opened(state, io, files, Outcome.of(state, Status.FAILURE))
            targets, state, _ = self.expander.single(target_words[0], state, io)
            if op is ast.RedirectOp.READ_WRITE:
                # <>: opened for reading and writing, created when missing, never truncated.
                content, state, _ = self._read_redirect(targets, state, span)
                sink, state = self._write_redirect(targets, True, state, span, files, clobbers=False)
                if fd == 0:
                    io = io.with_stdin(Stdin(content, self.ctx.new_id()))
                else:
                    io = io.with_fd(fd, sink)
                continue
            if op is ast.RedirectOp.READ:
                # Bash opens the file here (a missing one fails at once) but the command reads it only
                # when it runs: "cat < f > f" reads f after ">" emptied it.
                opened_targets = [self.ctx.file_target(text, state) for text in targets]
                missing = {False if isinstance(t, DeviceTarget) and t.kind is DeviceKind.NULL else self.read_file(t, state)[1]
                           for t in opened_targets}
                if missing == {True}:
                    content, state, _ = self._read_redirect(targets, state, span)
                    return self.Opened(state, io, files, Outcome.of(state, Status.FAILURE))
                inputs = [entry for entry in inputs if entry[1] != fd] + [(targets, fd)]
                continue
            append = op in {ast.RedirectOp.APPEND, ast.RedirectOp.APPEND_BOTH}
            # Under set -C, ">" fails on an existing file instead of replacing it.
            clobbers = op is ast.RedirectOp.CLOBBER or ShellOption.NOCLOBBER not in state.options
            if not append and not clobbers and self._existing_file(targets, state):
                return self.Opened(state, io, files, Outcome.of(state, Status.FAILURE))
            sink, state = self._write_redirect(targets, append, state, span, files, clobbers=clobbers)
            io = io.with_fd(fd, sink)
            if op in {ast.RedirectOp.WRITE_BOTH, ast.RedirectOp.APPEND_BOTH}:
                io = io.with_fd(2, sink)
        for targets, fd in inputs:
            content, state, _ = self._read_redirect(targets, state, span)
            if fd == 0:
                io = io.with_stdin(Stdin(content, self.ctx.new_id()))
        return self.Opened(state, io, files)

    def _read_redirect(self, targets: Value, state: State, span: Span) -> tuple[Value, State, bool | None]:
        contents: list[Value] = []
        missing: set[bool | None] = set()
        for text in targets:
            target = self.ctx.file_target(text, state)
            state = self.ctx.emit(state, Effect(Action.READ, target), span=span, possible=len(targets) > 1)
            if isinstance(target, DeviceTarget) and target.kind is DeviceKind.NULL:
                contents.append(EMPTY_VALUE)
                missing.add(False)
                continue
            content, is_missing = self.read_file(target, state)
            contents.append(content)
            missing.add(is_missing)
        verdict = missing.pop() if len(missing) == 1 else None
        return join_values(contents, self.ctx.limits), state, verdict

    def read_file(self, target: object, state: State) -> tuple[Value, bool | None]:
        """A file's content as seen at this point, and whether it is missing."""
        path = getattr(target, "path", None)
        if not isinstance(path, FsPath):
            origin = path.describe() if path is not None else "input"
            return Value.opaque(TextKind.ANY, f"content of {origin}"), None
        fs = self.ctx.fs(state)
        info = fs.stat(path)
        if isinstance(info, Stat) and info.kind is FileKind.MISSING:
            return EMPTY_VALUE, True
        content = fs.read(path)
        if isinstance(content, Value):
            return content, False
        return Value.opaque(TextKind.ANY, f"content of {path.describe()}", path.known), \
            (False if isinstance(info, Stat) else None)

    def _existing_file(self, targets: Value, state: State) -> bool:
        """The one target of a redirection certainly is an existing file."""
        texts = list(targets)
        if len(texts) != 1:
            return False
        target = self.ctx.file_target(texts[0], state)
        return isinstance(target, FileTarget) and self.ctx.observe(state, target) is FileKind.FILE

    def _write_redirect(self, targets: Value, append: bool, state: State, span: Span,
                        files: list[OpenFile], *, clobbers: bool = True) -> tuple[Sink, State]:
        # "> link" writes what the link points to.
        resolved = [self.ctx.follow_link(self.ctx.file_target(text, state), state) for text in targets]
        if len(resolved) == 1 and isinstance(resolved[0], TerminalTarget):
            return TerminalSink(resolved[0].stream), state
        if len(resolved) == 1 and isinstance(resolved[0], DeviceTarget) and resolved[0].kind is DeviceKind.NULL:
            state = self.ctx.emit(state, Effect(Action.APPEND if append else Action.WRITE, resolved[0]), span=span)
            return NullSink(), state
        buffer = self.ctx.new_id()
        reach = state.reach if len(resolved) == 1 else Reach.POSSIBLE
        for target in resolved:
            path = target.path if isinstance(target, (FileTarget, DeviceTarget)) and isinstance(target.path, FsPath) else None
            self.ctx.spend_effect(pending=len(files))
            files.append(OpenFile(buffer, target, path, append, reach, span, self.ctx.observe(state, target),
                                  None if append else self.ctx.original(state, target), clobbers,
                                  self.ctx.was_read(target)))
            if not append and path is not None and path.key() is not None and len(resolved) == 1:
                # ">" truncates at once: "cat f > f" reads an empty file.
                state = replace(state, files=state.files.record(path, FileFact(FileKind.FILE, EMPTY_VALUE),
                                                                         self.ctx.limits))
        return BufferSink(buffer), state

    def close_redirects(self, outcome: Outcome, files: list[OpenFile]) -> Outcome:
        if not files:
            return outcome
        ends = list(outcome.states())
        for opened in files:
            content = join_values([s.buffers.get(opened.buffer, EMPTY_VALUE) for s in ends], self.ctx.limits) \
                if ends else EMPTY_VALUE
            action = Action.APPEND if opened.append else Action.WRITE
            effect = Effect(action, opened.target, content, reach=opened.reach, span=opened.span, before=opened.before,
                            original=opened.original, clobbers=opened.clobbers, read_before=opened.read_before)
            effect = self.ctx.redirected(effect, ends[0] if ends else None)
            self.ctx.spend_effect(effect)
            self.ctx.effects.append(effect)

            def apply(state: State, opened: OpenFile = opened, action: Action = action) -> State:
                data = state.buffers.get(opened.buffer, EMPTY_VALUE)
                return apply_effect(self.ctx, state, Effect(action, opened.target, data))
            outcome = outcome.map(apply)
            self.ctx.check_written(effect, next(iter(outcome.states()), None))
        buffers = {opened.buffer for opened in files}
        return outcome.map(lambda s: replace(s, buffers={k: v for k, v in s.buffers.items() if k not in buffers}))

    # Command dispatch ----------------------------------------------------------------------
    def command(self, vector: tuple[Arg, ...], assignments: list[tuple[ast.Assignment, Value, tuple[Value, ...] | None]],
                state: State, io: Io, span: Span, *, functions: bool = True, dynamic: str | None = None,
                site_certain: bool = False) -> Outcome:
        """Run one command. ``dynamic`` is the source text of a command name
        whose file name comes from an expansion."""
        first = vector[0]
        name = first.known
        # Unquoted, $DIR could split into words; the file name is still taken as written.
        file_name = literal_file_name(first.text, "/") if name is None else None
        if file_name is not None:
            # ${DIR}/bin/rm: the program is known, its folder is not.
            return self.external(file_name, vector[1:], assignments, state, io, span,
                                 path=self.ctx.resolve(first.text, state), written=first.text.describe(),
                                 site_certain=site_certain)
        if name is None:
            state = self.ctx.unknown(state, UnknownReason.UNRESOLVED_COMMAND, first.text.describe(), span,
                                     candidates=() if first.spread else first.text.candidates(),
                                     site_certain=site_certain)
            state = self.ctx.write_output(state, io.stdout, opaque_output(first.text.describe()), command=None, span=span)
            return Outcome.of(state, Status.UNKNOWN)
        args = vector[1:]
        from .builtins import BUILTINS
        function = functions and name in state.functions
        builtin = BUILTINS.get(name)
        if not function and name in state.hashed and "/" not in name and \
                (builtin is None or state.hashed[name][0].single is None
                 or state.hashed[name][0].single.known is None):
            return self._hashed(name, vector, assignments, state, io, span, site_certain=site_certain)
        if dynamic is not None and (function or builtin is not None):
            # Functions and builtins run no program; record the dynamic name.
            state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(name, None, True, args, written=name,
                                                                             dynamic=dynamic, site_certain=site_certain)),
                                  command=name, span=span)
        if (function or builtin is not None) and assignments:
            # "IFS=: read a b", "X=1 f": in effect while the builtin or function runs, then as before.
            before = {assignment.name: state.vars.get(assignment.name) for assignment, _, _ in assignments}
            for assignment, value, elements in assignments:
                state = state.assign(assignment.name, value, elements=elements)

            def restore(after: State) -> State:
                variables = dict(after.vars)
                for variable, old in before.items():
                    if old is None:
                        variables.pop(variable, None)
                    else:
                        variables[variable] = old
                return replace(after, vars=variables)
        else:
            restore = None
        if function:
            outcome = self.call_function(name, state.functions[name], args, state, io, span)
            return outcome.map(restore) if restore is not None else outcome
        if builtin is not None:
            saved, self.prefix = self.prefix, assignments
            try:
                outcome = self.run_builtin(builtin, name, args, state, io, span)
            finally:
                self.prefix = saved
            return outcome.map(restore) if restore is not None else outcome
        return self.external(name, args, assignments, state, io, span, dynamic=dynamic, site_certain=site_certain)

    def _hashed(self, name: str, vector: tuple[Arg, ...], assignments: list, state: State, io: Io, span: Span,
                *, site_certain: bool) -> Outcome:
        """A name ``hash -p`` gave a path (or ``enable -f`` a builtin): that
        runs, or the name itself where the path may not be set."""
        value, certain = state.hashed[name]
        hashed = {k: v for k, v in state.hashed.items() if k != name}
        branch = state.possible() if not certain or len(value) > 1 else state
        outcomes = []
        for text in value:
            outcome = self.command((Arg(text), *vector[1:]), assignments, replace(branch, hashed=hashed), io, span,
                                   site_certain=site_certain)
            outcomes.append(outcome.map(lambda s: replace(s, hashed={**s.hashed, name: state.hashed[name]})
                                        if name not in s.hashed else s))
        if not certain:
            outcomes.append(self.command(vector, assignments, replace(branch, hashed=hashed), io, span,
                                         site_certain=site_certain).map(
                lambda s: replace(s, hashed={**s.hashed, name: state.hashed[name]}) if name not in s.hashed else s))
        return join_outcomes(outcomes, self.ctx.limits)

    def run_builtin(self, builtin, name: str, args: tuple[Arg, ...], state: State, io: Io,  # type: ignore[no-untyped-def]
                    span: Span) -> Outcome:
        """A builtin that only prints or tests (_OUTPUT_BUILTINS) does not run
        over ``limits.arguments``, as a modeled command: what it prints
        depends on every argument, so leaving some out would give a wrong
        output as a known one; it may print anything its arguments hold.
        Builtins that change the shell's state (``set --``, ``declare``) run
        with all of them: their cost is linear, bounded by ``variables`` and
        ``value_bytes``, and skipping them would keep old values as known."""
        if len(args) <= self.ctx.limits.arguments or name not in _OUTPUT_BUILTINS or (
                name == "printf" and args and args[0].known == "-v"):
            return builtin(self, name, args, state, io, span)
        state = self.ctx.unknown(state, UnknownReason.BUDGET_EXCEEDED, f"{name} with {len(args)} arguments", span,
                                 command=name)
        output = Value.opaque(TextKind.ANY, f"output of {name}", tags=tags_of(a.text for a in args))
        state = self.ctx.write_output(state, io.stdout, output, command=name, span=span)
        return Outcome.of(state, Status.UNKNOWN)

    def call_function(self, name: str, body: Any, args: tuple[Arg, ...], state: State, io: Io, span: Span) -> Outcome:
        caller = state.aliases
        if isinstance(body, AliasedBody) or caller.active:
            # The body runs with the aliases of its definition; the caller's line goes on with its own.
            defined = body if isinstance(body, AliasedBody) else None
            body = defined.body if defined is not None else body
            state = replace(state, aliases=Aliases(caller.defined, defined.active if defined else {},
                                                   caller.enabled, defined.enabled if defined else False))
            saved, self._expanding = self._expanding, frozenset()
            try:
                outcome = self._call_function(name, body, args, state, io, span)
            finally:
                self._expanding = saved
            return outcome.map(lambda s: with_active_aliases(s, caller))
        return self._call_function(name, body, args, state, io, span)

    def _call_function(self, name: str, body: ast.Node, args: tuple[Arg, ...], state: State, io: Io,
                       span: Span) -> Outcome:
        from ..shell.recursion import Frame, endless_effect, recursion
        arguments = tuple("<spread>" if a.spread else a.text.describe() for a in args)
        found = recursion(self.frames, name, arguments)
        if found is not None and found.endless:
            state = self.ctx.emit(state, endless_effect(name, found.forks), command=name, span=found.start.span)
            return Outcome.of(state, Status.UNKNOWN)
        if found is not None and found.repeated:
            return Outcome.of(state, Status.UNKNOWN)       # the running call already shows what it does
        if self.ctx.depth >= self.ctx.limits.depth:
            state = self.ctx.unknown(state, UnknownReason.BUDGET_EXCEEDED, f"function {name} nesting", span)
            return Outcome.of(state, Status.UNKNOWN)
        saved_positional = state.positional
        local_names = _local_names(body)
        saved_vars = {n: state.vars.get(n) for n in local_names}
        positional = tuple(Value.opaque(TextKind.ANY, f"argument of {name}") if a.spread else Value.of(a.text) for a in args)
        self.ctx.depth += 1
        self.frames.append(Frame(name, always_called(body), arguments, span))
        try:
            outcome = self.run(body, replace(state, positional=positional), io)
        finally:
            self.frames.pop()
            self.ctx.depth -= 1
        ok, fail = outcome.ok, outcome.fail
        jumps = []
        for jump in outcome.jumps:
            if jump.kind is JumpKind.RETURN:
                if jump.status is not Status.FAILURE:
                    ok = join_states(ok, replace(jump.state, status=Status.SUCCESS), self.ctx.limits)
                if jump.status is not Status.SUCCESS:
                    fail = join_states(fail, replace(jump.state, status=Status.FAILURE), self.ctx.limits)
            else:
                jumps.append(jump)

        def restore(s: State) -> State:
            restored = dict(s.vars)
            for local, var in saved_vars.items():
                if var is None:
                    restored.pop(local, None)
                else:
                    restored[local] = var
            return replace(s, positional=saved_positional, vars=restored)
        return Outcome(ok, fail, tuple(jumps)).map(restore)

    def external(self, name: str, args: tuple[Arg, ...], assignments: list[tuple[ast.Assignment, Value, tuple[Value, ...] | None]],
                 state: State, io: Io, span: Span, *, path: ResolvedPath | None = None, written: str | None = None,
                 dynamic: str | None = None, site_certain: bool = False) -> Outcome:
        """Run a program: ``name`` as written, or (with ``path``) the file
        name of a program whose path has unknown parts."""
        separator = self.ctx.style.separators
        program_path: ResolvedPath | None = path
        basename = name
        if path is None and any(c in name for c in separator):
            program_path = self.ctx.resolve(Text.literal(name), state)
            basename = name.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        written = written or name
        # Bash on Windows (Git Bash) runs POSIX tools; a Windows program has its own model.
        model = self.registry.get(basename) or (self.registry.get(basename.casefold().removesuffix(".exe"), "windows")
                                                if self.ctx.style is PathStyle.WINDOWS else None)
        from .builtins import BUILTINS
        # /bin/echo, /usr/bin/test: programs that are bash builtins too.
        builtin = BUILTINS.get(basename) if model is None and program_path is not None \
            and basename in _PROGRAM_BUILTINS else None
        shell = model is None and basename in POSIX_SHELLS and self.nested is not None
        program = ProgramTarget(basename, program_path, model is not None or builtin is not None or shell, args,
                                written=written, dynamic=dynamic, site_certain=site_certain)
        state = self.ctx.emit(state, Effect(Action.EXECUTE, program), command=basename, span=span)
        if program_path is not None and self.ctx.observe(state, ProgramTarget(basename, program_path)) \
                is FileKind.MISSING:
            message = Value.literal(f"bash: {written}: No such file or directory\n")
            state = self.ctx.write_output(state, io.stderr, message, command=basename, span=span, stream=Stream.STDERR)
            return Outcome.of(state, Status.FAILURE)
        if builtin is not None:
            return self.run_builtin(builtin, basename, args, state, io, span)
        if shell:
            return self.posix_shell(basename, args, assignments, state, io, span)
        if model is None and program_path is not None and self.nested is not None:
            ran = self.script(basename, program, args, assignments, state, io, span)
            if ran is not None:
                return ran
        stdin = self.remaining_stdin(state, io.stdin)
        if model is None:
            state = self.ctx.unknown(state, UnknownReason.UNMODELED_COMMAND, basename, span, command=basename)
            tags = self.ctx.inherited(state, stdin if io.stdin.source != 0 else None, args)
            result = CommandResult(stdout=opaque_output(basename).tagged(tags),
                                   stderr=Value.opaque(TextKind.ANY, f"errors of {basename}"),
                                   status=Status.UNKNOWN)
        else:
            env = state.environment()
            for assignment, value, _ in assignments:
                env[assignment.name] = value
            cwd = state.cwd.single
            assert cwd is not None
            call = Invocation(basename, args, stdin, cwd, env, self.ctx.fs(state), _PathTools(self.ctx, state), self.ctx.limits,
                              piped=io.stdin.source != 0)
            result = self.ctx.taint_result(call, run_model(model, call), state)
            if assignments:
                # X=1 env CMD, X=1 sudo -E CMD: what the program runs inherits X too (not on another machine).
                prefix = tuple((assignment.name, value) for assignment, value, _ in assignments)
                inherit = lambda run: run if run.remote is not None else replace(run, env=(*prefix, *run.env))  # noqa: E731
                result.runs = [inherit(run) for run in result.runs]
                if result.then is not None:
                    result.then = inherit(result.then)
            for effect in result.effects:
                state = self.ctx.emit(state, effect, command=basename, span=span)
            state = run_handed_code(self.ctx, self.nested, result.runs, state, basename, span)
            if result.then is not None:
                state = self.ctx.write_output(state, io.stderr, result.stderr, command=basename, span=span,
                                              stream=Stream.STDERR)
                return run_in_place(self.ctx, self.nested, result.then, state, io, basename, span)
        return self.finish(result, state, io, basename, span)

    # Code from a command line, a file or the input ------------------------------------------
    def posix_shell(self, name: str, args: tuple[Arg, ...],
                    assignments: list[tuple[ast.Assignment, Value, tuple[Value, ...] | None]],
                    state: State, io: Io, span: Span) -> Outcome:
        """``bash -c CODE [NAME ARGS]``, ``bash FILE [ARGS]``, ``bash [-s] [ARGS]``
        (the code on its input). Code read from a file or the input is
        analyzed one effort lower."""
        assert self.nested is not None
        env = {assignment.name: value for assignment, value, _ in assignments}
        words = list(args)
        command = from_input = interactive = posix = False
        while words:
            text = words[0].known
            if words[0].spread or text is None:
                # An option, the code or a script? Whichever, it is not known.
                return self.code_unavailable(name, f"{name} {words[0].text.describe()}", state, io, span,
                                             code=Value.of(words[0].text))
            if text in ("-", "--"):
                words.pop(0)
                break
            if text.startswith("--"):
                words.pop(0)
                posix = posix or text == "--posix"
                interactive = interactive or text == "--interactive"
                if text in ("--rcfile", "--init-file") and words:
                    words.pop(0)
                continue
            if len(text) > 1 and text[0] in "-+":
                words.pop(0)
                letters = text[1:]
                command = command or "c" in letters
                from_input = from_input or "s" in letters
                interactive = interactive or (text[0] == "-" and "i" in letters)
                if ("o" in letters or "O" in letters) and words:
                    posix = posix or (text[0] == "-" and "o" in letters and words[0].known == "posix")
                    words.pop(0)
                continue
            break
        if command:
            if not words:
                result = broken(self.invocation(name, args, state, io), "-c: option requires an argument")
                for effect in result.effects:
                    state = self.ctx.emit(state, effect, command=name, span=span)
                return self.finish(result, state, io, name, span)
            code = words[0].known if not words[0].spread else None
            if code is None:
                return self.code_unavailable(name, f"{name} -c {words[0].text.describe()}", state, io, span,
                                             code=Value.of(words[0].text))
            # bash -c CODE NAME ARGS: NAME is $0 and ARGS are $1...
            code = self.startup(name if not (interactive or posix) else "sh", env, state) + code
            arg0 = Value.of(words[1].text) if len(words) > 1 and not words[1].spread else None
            return self.nested("bash", code, state, io, span, positional=_positional(words[2:]), env=env,
                               arg0=arg0 if arg0 is not None else Value.literal(name))
        if words and not from_input:
            target = self.ctx.file_target(words[0].text, state)
            state = self.ctx.emit(state, Effect(Action.READ, target), command=name, span=span)
            state = self.ctx.emit(state, Effect(Action.EXECUTE, target), command=name, span=span)
            code, missing = self.ctx.read_code(getattr(target, "path", None), state)
            if missing:
                message = Value.literal(f"{name}: {words[0].text.describe()}: No such file or directory\n")
                state = self.ctx.write_output(state, io.stderr, message, command=name, span=span, stream=Stream.STDERR)
                return Outcome.of(state, Status.FAILURE)
            if code is None:
                return self.code_unavailable(name, target.describe(), state, io, span)
            code = self.startup(name if not (interactive or posix) else "sh", env, state, lowered=True) + code
            return self.nested("bash", code, state, io, span, lowered=True,
                               positional=_positional(words[1:]), env=env, arg0=Value.of(words[0].text))
        stdin = self.remaining_stdin(state, io.stdin)
        code = stdin.known[0] if stdin.known is not None and len(stdin.known) == 1 else None
        if code is None:
            return self.code_unavailable(name, f"{name} reading {stdin.describe()}", state, io, span, code=stdin)
        if not sys_stdin_terminal(io):
            code = self.startup(name if not (interactive or posix) else "sh", env, state, lowered=True) + code
        return self.nested("bash", code, state, io, span, lowered=True, positional=_positional(words), env=env,
                           arg0=Value.literal(name))

    def script(self, name: str, program: ProgramTarget, args: tuple[Arg, ...],
               assignments: list[tuple[ast.Assignment, Value, tuple[Value, ...] | None]],
               state: State, io: Io, span: Span) -> Outcome | None:
        """Run a script by its path (./run.sh) when its content can be read:
        by its #! line, or by bash without one. None: not a readable script."""
        assert self.nested is not None and program.path is not None
        facts = self.ctx.program_facts(state, program)
        if facts.executable is False:
            message = Value.literal(f"bash: {program.written}: Permission denied\n")
            state = self.ctx.write_output(state, io.stderr, message, command=name, span=span, stream=Stream.STDERR)
            return Outcome.of(state, Status.FAILURE)
        if facts.binary is not False:
            return None
        code, _ = self.ctx.read_code(program.path, state)
        if code is None:
            return None
        language = posix_language(code)
        if language is None:
            # A script for another interpreter (Python, Perl): readable, not analyzed.
            return self.code_unavailable(name, program.path.describe(), state, io, span)
        env = {assignment.name: value for assignment, value, _ in assignments}
        if language == "bash":
            # A script without #! is run by a new bash too.
            code = self.startup(_shebang_program(code) or "bash", env, state, lowered=True) + code
        # $0 is the script as it was named ("./clean.sh"), or its path when found on PATH.
        arg0 = Value.of(Text.literal(program.written)) if "/" in program.written else \
            Value.of(Text.literal(program.path.known)) if program.path.known else None
        return self.nested(language, code, state, io, span, lowered=True,
                           positional=_positional(args) if language == "bash" else (),
                           env=env, arg0=arg0 if language == "bash" else None)

    def startup(self, program: str, env: dict[str, Value], state: State, *, lowered: bool = False) -> str:
        """What a non-interactive bash runs before its code: the file
        ``BASH_ENV`` names, after parameter, command and arithmetic
        expansion (no splitting, globbing or ~), when the command set it
        (an exported variable, or one set for this command only). ``sh``,
        ``bash --posix`` and ``bash -i`` do not read it; a missing file is
        skipped without a message."""
        if program != "bash":
            # sh, bash --posix and -i (and dash, ksh, zsh) expand aliases; they do not read BASH_ENV.
            from .builtins import ALIASES_ON
            return ALIASES_ON + "\n" if program in POSIX_SHELLS else ""
        value = env.get("BASH_ENV")
        if value is None:
            var = state.vars.get("BASH_ENV")
            if var is None or not var.exported or var.is_set is not True:
                return ""
            value = var.value
        from .builtins import STARTUP
        flag = " -l" if lowered else ""
        text = value.single
        if text is None or text.known is None:
            return STARTUP + flag + ' "$BASH_ENV"\n'    # unknown: the child reads its own BASH_ENV
        known = text.known
        if known == "":
            return ""
        # In double quotes: $X, $(...) and $((...)) expand; no splitting, globbing or ~.
        return STARTUP + flag + ' "' + known.replace("\\", "\\\\").replace('"', '\\"') + '"\n'


    def code_unavailable(self, name: str, subject: str, state: State, io: Io, span: Span, *,
                         code: Value | None = None) -> Outcome:
        """The program is known; the code it runs cannot be read. ``code``:
        what it is, when a value (its input, an argument)."""
        state = self.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, subject, span, command=name, code=code)
        stdin = self.remaining_stdin(state, io.stdin) if io.stdin.source != 0 else None
        tags = self.ctx.inherited(state, stdin) | (self.ctx.taint(code, state) if code is not None else frozenset())
        state = self.ctx.write_output(state, io.stdout, opaque_output(name).tagged(tags), command=name, span=span)
        return Outcome.of(state, Status.UNKNOWN)

    def invocation(self, name: str, args: tuple[Arg, ...], state: State, io: Io) -> Invocation:
        cwd = state.cwd.single
        assert cwd is not None
        return Invocation(name, args, self.remaining_stdin(state, io.stdin), cwd, state.environment(),
                          self.ctx.fs(state), _PathTools(self.ctx, state), self.ctx.limits)

    def finish(self, result: CommandResult, state: State, io: Io, command: str | None, span: Span | None) -> Outcome:
        state = self.ctx.write_output(state, io.stdout, result.stdout, command=command, span=span)
        state = self.ctx.write_output(state, io.stderr, result.stderr, command=command, span=span, stream=Stream.STDERR)
        return Outcome.of(state, result.status)

    def remaining_stdin(self, state: State, stdin: Stdin) -> Value:
        consumed = state.consumed.get(stdin.source, 0)
        if consumed == 0:
            return stdin.content
        if consumed is None:
            return Value.opaque(TextKind.ANY, "rest of input")
        texts = []
        for text in stdin.content:
            lines = text.split("\n")
            if lines is None:
                texts.append(Text.opaque(TextKind.ANY, "rest of input"))
                continue
            texts.append(_join_lines(lines[consumed:]))
        return Value(texts, self.ctx.limits)

    # Parsing helpers ---------------------------------------------------------------------
    def parser_word(self, text: str) -> ast.Word | None:
        """``text`` parsed as the inside of a double-quoted word."""
        if '"' in text:
            return None
        parsed = self.parser.parse(f': "{text}"')
        root = parsed.root
        if isinstance(root, ast.SimpleCommand) and len(root.words) == 2 and not parsed.errors:
            return root.words[1]
        return None


class _PathTools:
    def __init__(self, ctx: Context, state: State):
        self.ctx, self.state = ctx, state
        self.style = ctx.style

    def resolve(self, text: Text) -> ResolvedPath:
        return self.ctx.resolve(text, self.state)

    def target(self, text: Text):  # type: ignore[no-untyped-def]
        return self.ctx.file_target(text, self.state)

    def code_policy(self):  # type: ignore[no-untyped-def]
        """What the policy says about Python and JavaScript code (CodePolicy)."""
        return self.ctx.classifier.policy.code

    def remote_target(self, text: Text, cwd: Text):  # type: ignore[no-untyped-def]
        """A path on another machine (``adb push`` to the device), from
        ``cwd`` there: classified as that machine's (no workspace)."""
        from ..core.paths import resolve
        return self.ctx.classifier.remote().file(resolve(text, cwd, PathStyle.POSIX))

    # Policy questions network models ask -------------------------------------------
    def secret(self, text: Text | str) -> bool:
        """Whether the known parts of ``text`` hold a secret (credentials.patterns)."""
        policy = self.ctx.classifier.policy.credentials
        if isinstance(text, str):
            return policy.secret_in(text)
        return any(policy.secret_in(piece) for piece in text.segments if isinstance(piece, str)) or (
            text.known is None and policy.secret_in("".join(p for p in text.segments if isinstance(p, str))))

    def holds_secret(self, value: Value) -> bool:
        """Whether ``value`` may hold a secret read from a file: by its tags,
        a credential file's content, or a secret a file read shows."""
        return any(tag.kind == SECRET for tag in self.ctx.taint(value, self.state))

    def file_holds_secret(self, target) -> bool:  # type: ignore[no-untyped-def]
        path = getattr(target, "path", None)
        return isinstance(path, FsPath) and any(tag.kind == SECRET for tag in self.ctx.file_tags(path, self.state))

    def written(self, text: str) -> bool:
        """Whether ``text`` is written in the command itself (credentials.exposed),
        not read from somewhere at run time."""
        return bool(text) and text.strip() in self.ctx.source

    def written_secret(self, text: Text | str) -> bool:
        """Whether a secret in the known parts of ``text`` is written in the command."""
        policy = self.ctx.classifier.policy.credentials
        known = text if isinstance(text, str) else "".join(p for p in text.segments if isinstance(p, str))
        return any(secret in self.ctx.source for secret in policy.secrets_in(known))

    def credential_header(self, name: str) -> bool:
        return self.ctx.classifier.policy.credentials.credential_header(name)

    def credential_file(self, target, *, recursive: bool = False) -> bool:  # type: ignore[no-untyped-def]
        path = getattr(target, "path", None)
        return isinstance(path, FsPath) and self.ctx.classifier.credential_file(path, recursive=recursive)

    def credentials_below(self, target) -> tuple[list[str], bool]:  # type: ignore[no-untyped-def]
        """The credential files a folder holds, at any depth (``scp -r dir``):
        files of the policy's ``paths.credentials`` and files holding a
        secret this analysis put there, as the evidence shows them. Second:
        whether the whole folder was seen (False when the evidence could not
        list a part of it, or the path is not known)."""
        path = getattr(target, "path", None)
        if not isinstance(path, FsPath) or path.known is None:
            return [], False
        fs = self.ctx.fs(self.state)
        found: list[str] = []
        complete = True
        folders = [path]
        while folders:
            folder = folders.pop()
            names = fs.list(folder)
            if not isinstance(names, tuple):
                info = fs.stat(folder)
                if not (isinstance(info, Stat) and info.kind in (FileKind.FILE, FileKind.MISSING)):
                    complete = False       # a folder not listed (no evidence, budget): it may hold any
                continue
            for name in names:
                child = folder.child(name)
                if self.ctx.classifier.credential_file(child) or \
                        any(tag.kind == SECRET for tag in self.ctx.file_tags(child, self.state)):
                    found.append(child.describe())
                    continue
                info = fs.stat(child)
                if isinstance(info, Stat) and info.kind is FileKind.DIRECTORY:
                    folders.append(child)
                elif not isinstance(info, Stat):
                    complete = False
        return sorted(found), complete

    def whitelisted(self, host: str | None, url: str | None) -> bool:
        return self.ctx.classifier.policy.network.is_whitelisted(host, url)


def _touches_stderr(redirect) -> bool:  # type: ignore[no-untyped-def]
    return redirect.fd == 2 or redirect.op in {ast.RedirectOp.WRITE_BOTH, ast.RedirectOp.APPEND_BOTH} or (
        redirect.op is ast.RedirectOp.DUPLICATE_OUTPUT and redirect.fd is None and not (redirect.target is not None and redirect.target.literal is not None and (redirect.target.literal.isdigit() or redirect.target.literal == "-")))


def _join_lines(lines: list[Text]) -> Text:
    text = EMPTY
    for index, line in enumerate(lines):
        text = text + (Text.literal("\n") if index else EMPTY) + line
    return text


def _status(state: State | None, status: Status) -> State | None:
    return None if state is None else replace(state, status=status)


def _either(a: bool | None, b: bool | None) -> bool | None:
    if a is True or b is True:
        return True
    if a is None or b is None:
        return None
    return False


def _has_substitution(assignment: ast.Assignment) -> bool:
    words = [assignment.value] if assignment.value is not None else []
    return any(isinstance(p, ast.CommandSub) for w in words for p in w.parts)


def _positional_texts(state: State) -> list[Text]:
    return [t for value in state.positional for t in (value.options[:1] if len(value) == 1 else
                                                      (Text.opaque(TextKind.ANY, "positional parameter"),))]


def _dynamic_name(word: ast.Word) -> str | None:
    """The word's text when the file name of the command it names comes
    from an expansion: ``$X``, ``/bin/$X``, ``$(which rm)``; not ``$D/rm``."""
    for part in reversed(word.parts):
        if isinstance(part, ast.Lit):
            if "/" in part.text:
                return None
            continue
        return "".join(_part_text(p) for p in word.parts)
    return None


def _part_text(part) -> str:
    if isinstance(part, ast.Lit):
        return part.text
    if isinstance(part, ast.Param):
        return "${" + part.name + "}"
    if isinstance(part, ast.CommandSub):
        return "$(...)"
    if isinstance(part, ast.Arith):
        return "$((" + part.expression + "))"
    if isinstance(part, ast.Tilde):
        return "~" + (part.user or "")
    return "..."


#: Builtins that only print, test or signal: they leave the shell's state alone.
_OUTPUT_BUILTINS = frozenset({"echo", "printf", "test", "[", "true", "false", ":", "pwd", "type", "kill", "jobs",
                              "wait", "times", "help"})

_PROGRAM_BUILTINS = frozenset({"echo", "printf", "test", "[", "true", "false", "pwd", "kill"})


_ALWAYS: dict[int, tuple[ast.Node, dict[str, bool]]] = {}
_ENDS = frozenset({"exit", "return", "exec"})


def always_called(body: ast.Node) -> dict[str, bool]:
    """The commands ``body`` runs on every path, by name: whether that run
    starts a new process (a pipeline, ``&``, a subshell, $(...)). Branches
    of if/case, loop bodies and the right side of && and || may not run;
    nothing runs after an exit, return or exec."""
    cached = _ALWAYS.get(id(body))
    if cached is not None and cached[0] is body:
        return cached[1]
    found: dict[str, bool] = {}
    _always(body, False, found)
    if len(_ALWAYS) > 4096:
        _ALWAYS.clear()
    _ALWAYS[id(body)] = (body, found)
    return found


def _always(node: ast.Node | None, forks: bool, found: dict[str, bool]) -> bool:
    """Add the calls ``node`` always makes to ``found``; False when it always
    ends the function (exit, return, exec), so nothing after it runs."""
    def add(name: str, process: bool) -> None:
        found[name] = found.get(name, False) or process

    if isinstance(node, ast.SimpleCommand):
        for word in node.words:
            for part in word.parts:
                if isinstance(part, ast.CommandSub):
                    _always(part.body, True, found)
        if node.words and all(isinstance(p, ast.Lit) for p in node.words[0].parts):
            name = "".join(p.text for p in node.words[0].parts)       # type: ignore[union-attr]
            add(name, forks)
            return name not in _ENDS
        return True
    if isinstance(node, ast.Pipeline):
        for command in node.commands:
            _always(command, forks or len(node.commands) > 1, found)
        return True
    if isinstance(node, ast.Sequence):
        for item, background in zip(node.items, node.background):
            if not _always(item, forks or background, found) and not background:
                return False
        return True
    if isinstance(node, ast.AndOr):
        return _always(node.left, forks, found) or True
    if isinstance(node, ast.Subshell):
        _always(node.body, True, found)
        return True
    if isinstance(node, (ast.Group, ast.Redirected)):
        return _always(node.body, forks, found)
    if isinstance(node, ast.If):
        _always(node.clauses[0][0], forks, found)
        return True
    if isinstance(node, ast.While):
        _always(node.condition, forks, found)
        return True
    return True


def _local_names(body: ast.Node) -> set[str]:
    """Names declared ``local`` anywhere in a function body (static scan)."""
    names: set[str] = set()

    def visit(node: object) -> None:
        if isinstance(node, ast.Declaration) and node.keyword in {"local", "declare", "typeset"}:
            for operand in node.operands:
                if isinstance(operand, ast.Assignment):
                    names.add(operand.name)
                elif operand.literal is not None:
                    names.add(operand.literal.split("=", 1)[0])
        if isinstance(node, (ast.FunctionDef,)):
            return
        for field_name in getattr(node, "__slots__", ()):
            value = getattr(node, field_name, None)
            for child in (value if isinstance(value, tuple) else (value,)):
                if isinstance(child, tuple):
                    for grandchild in child:
                        visit(grandchild)
                elif hasattr(child, "__slots__") and not isinstance(child, (str, ast.Word)):
                    visit(child)
    visit(body)
    return names


def bash_tree(parsed, anchor: Span | None):  # type: ignore[no-untyped-def]
    """A parsed bash source, for the check of what was not processed (shell/coverage.py)."""
    from ..shell.coverage import Tree
    return Tree("bash", parsed.root, anchor, _RELEVANT, {ast.FunctionDef: ("body",)}, tuple(parsed.unprocessed))


_HANDLERS: dict[type, Callable] = {  # type: ignore[type-arg]
    ast.Sequence: BashInterpreter._sequence,
    ast.AndOr: BashInterpreter._and_or,
    ast.Pipeline: BashInterpreter._pipeline,
    ast.Subshell: BashInterpreter._subshell,
    ast.Group: BashInterpreter._group,
    ast.Redirected: BashInterpreter._redirected,
    ast.If: BashInterpreter._if,
    ast.While: BashInterpreter._while,
    ast.ForIn: BashInterpreter._for,
    ast.Case: BashInterpreter._case,
    ast.FunctionDef: BashInterpreter._function_def,
    ast.TestCommand: BashInterpreter._test,
    ast.ArithCommand: BashInterpreter._arith,
    ast.Unsupported: BashInterpreter._unsupported,
    ast.Declaration: BashInterpreter._declaration,
    ast.SimpleCommand: BashInterpreter._simple,
}


def _positional(words: list[Arg] | tuple[Arg, ...]) -> tuple[Value, ...]:
    """$1... of a child shell."""
    return tuple(Value.opaque(TextKind.ANY, "argument") if w.spread else Value.of(w.text) for w in words)


def _shebang_program(code: str) -> str | None:
    """The shell a script's #! line names (``env bash`` is bash); None without one."""
    if not code.startswith("#!"):
        return None
    words = code[2:].split("\n", 1)[0].split()
    if not words:
        return None
    program = words[0].rsplit("/", 1)[-1]
    if program == "env":
        rest = [w for w in words[1:] if not w.startswith("-") and "=" not in w]
        program = rest[0].rsplit("/", 1)[-1] if rest else ""
    return "sh" if "--posix" in words else program


def sys_stdin_terminal(io: Io) -> bool:
    """Whether the shell's input is the terminal (an interactive shell): source 0."""
    return io.stdin.source == 0

#: What the interpreter must process: every command, word, redirection and assignment.
_RELEVANT = (*_HANDLERS, ast.Word, ast.Redirect, ast.Assignment)


def _bare_exec(vector) -> bool:  # type: ignore[no-untyped-def]
    """``exec`` with redirections only, also through ``command`` or
    ``builtin`` (``command exec >log``): the files stay open for the shell."""
    words = [a.known for a in vector]
    while len(words) > 1 and words[0] in ("command", "builtin"):
        words = words[1:]
    return words == ["exec"]


def _copies_a_file(body: ast.Node) -> bool:
    """``$(< f)``, ``$(0< f)``: one command of nothing but one input
    redirection. Anything more (``$(< f 2>/dev/null)``, ``$(< f; echo)``)
    is an ordinary command with no name, which outputs nothing."""
    return isinstance(body, ast.SimpleCommand) and not body.assignments and not body.words and \
        len(body.redirects) == 1 and body.redirects[0].op is ast.RedirectOp.READ and body.redirects[0].fd in (None, 0)
