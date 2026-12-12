"""PowerShell interpreter: statements to effects, on the shared runtime.

What it models, and how:

* Variables: names are case-insensitive (``$home`` is ``$HOME``); ``$env:X``
  is the environment (case-insensitive on Windows). Read-only and constant
  variables come from the policy. Assigning to one is an error that does
  *not* stop the script: the variable keeps its value
  (``syntax.assignment-failed``), so ``$home = 'x'; Remove-Item $home``
  removes the profile folder.
* A variable the command never assigned may be empty (``$null``), unless
  the policy lists it as non-empty. A command runs once per value of the
  variables it uses, and conditions narrow them: ``if ($x) { ... }``,
  ``if (Test-Path $x)``, ``if (-not $x) { exit }``,
  ``[string]::IsNullOrEmpty($x)``.
* Errors: a failing cmdlet does not stop the script, unless
  ``-ErrorAction Stop`` or ``$ErrorActionPreference = 'Stop'`` makes it
  terminating (a ``throw``, caught by ``try``).
* Commands: the cmdlets in ``cmdlets.py``, functions, script blocks,
  ``Invoke-Expression`` of known text, and nested ``cmd /c`` and
  ``powershell -Command``. On POSIX systems other names run the native
  programs (``rm`` is /bin/rm there); on Windows they are not modeled.
* Paths: ``-Path`` takes wildcards (``*``, ``?``, ``[...]``), even quoted;
  ``-LiteralPath`` does not. ``~`` is the home folder. On POSIX systems
  ``\\`` in a path is ``/``. Paths on other providers (``HKLM:``, ``Env:``)
  are not files.
"""
from __future__ import annotations

import base64
import re
from collections.abc import Callable
from dataclasses import replace

from ..commands.base import CommandRegistry, Invocation as NativeCall, fewer, run_model, too_many_arguments
from ..core.effects import Action, Effect, Reach, Span
from ..core.paths import FsPath, PathStyle, ResolvedPath
from ..core.evidence import Stat
from ..core.state import State, Status, join_states, unknown_var
from ..core.targets import DeviceKind, DeviceTarget, ErrorOutputTarget, FileTarget, ProcessTarget, ProgramTarget, Selection, Stream, SystemTarget, Target, UnknownReason, UnknownTarget, VariableTarget
from ..core.text import EMPTY, Arg, Glob, Opaque, Text, TextKind
from ..core.values import EMPTY_VALUE, Value, join_values, widen
from ..policy import VariablePolicy
from ..shell.combos import Bindings, NO_BINDINGS, merge, narrow, product, variable_alternatives
from ..bash.interpreter import _PathTools
from ..shell.scripts import posix_language, windows_language
from ..shell.loops import fixpoint, join_states_all, loop_continue
from ..shell.runtime import (run_handed_code, run_in_place, literal_file_name, BufferSink, Context, Io, Jump, JumpKind, NullSink, Outcome, join_outcomes,
                             opaque_output)
from . import ast
from .cmdlets import (FALSE, FOREACH_OBJECT, SCRIPT_RUNNERS, SET_VARIABLE, TRUE, VARIABLE_CMDLETS, _REMOTE, Bound, BindingError, Call, Item, UnknownParameter, Result, bind, boolean, items, lookup, plain,
                      special, stringify, truth)

Alt = tuple[Item, Bindings]
_DRIVE = re.compile(r"^([A-Za-z][A-Za-z0-9_]+):")
_FILESYSTEM_DRIVES = frozenset({"filesystem"})
_THROW = JumpKind.EXIT    # see Flow THROW: a terminating error, caught by try


class PwshInterpreter:
    def __init__(self, ctx: Context, policy: VariablePolicy, registry: CommandRegistry,
                 nested: Callable[[str, str, State, Io, Span | None], Outcome] | None = None):
        self.ctx = ctx
        self.policy = policy
        self.registry = registry
        self.nested = nested          # (shell, source, state, io, span): cmd /c and powershell -Command
        self.windows = ctx.style is PathStyle.WINDOWS
        self.parser = None
        self._blocks: dict[str, ast.ScriptBlock] = {}
        self.frames: list = []        # running function calls (shell/recursion.py)
        self._hashtables: dict[str, tuple[ast.ScriptBlock, ...]] = {}
        # Each hashtable's entries with one value each (key, value): -Headers @{Authorization=...}.
        self._entries: dict[str, tuple[tuple[Text, Text], ...]] = {}

    # Names --------------------------------------------------------------------------------
    @staticmethod
    def key(name: str) -> str:
        return name.casefold()

    def env_key(self, name: str) -> str:
        return "env:" + (name.casefold() if self.windows else name)

    # Statements ---------------------------------------------------------------------------
    def run(self, node, state: State, io: Io) -> Outcome:
        self.ctx.step()
        if isinstance(node, ast.Block):
            return self._block(node.statements, state, io)
        if isinstance(node, ast.Pipeline):
            return self._pipeline(node, state, io)
        if isinstance(node, ast.ParamBlock):
            return Outcome.of(state, Status.SUCCESS)     # bound when the script is called
        if isinstance(node, ast.Chain):
            return self._chain(node, state, io)
        if isinstance(node, ast.Assignment):
            return self._assignment(node, state, io)
        if isinstance(node, ast.If):
            return self._if(node, state, io)
        if isinstance(node, ast.Foreach):
            return self._foreach(node, state, io)
        if isinstance(node, (ast.While, ast.DoLoop, ast.For)):
            return self._loop(node, state, io)
        if isinstance(node, ast.Switch):
            return self._switch(node, state, io)
        if isinstance(node, ast.Try):
            return self._try(node, state, io)
        if isinstance(node, ast.Trap):
            return Outcome.of(state, state.status)
        if isinstance(node, ast.FunctionDefinition):
            functions = {**state.functions, self.key(node.name): node.body}
            return Outcome.of(replace(state, functions=functions), Status.SUCCESS)
        if isinstance(node, ast.Flow):
            return self._flow(node, state, io)
        if isinstance(node, ast.Unsupported):
            reason = UnknownReason.SYNTAX_ERROR if node.error else UnknownReason.UNSUPPORTED_SYNTAX
            state = self.ctx.unknown(state, reason, node.description, node.span)
            return Outcome.of(state, Status.UNKNOWN)
        state = self.ctx.unknown(state, UnknownReason.UNSUPPORTED_SYNTAX, type(node).__name__, getattr(node, "span", None))
        return Outcome.of(state, Status.UNKNOWN)

    def _block(self, statements, state: State, io: Io) -> Outcome:
        if not statements:
            return Outcome.of(state, state.status)
        jumps: list[Jump] = []
        current = state
        for index, statement in enumerate(statements):
            outcome = self.run(statement, current, io)
            jumps.extend(outcome.jumps)
            if index == len(statements) - 1:
                return Outcome(outcome.ok, outcome.fail, tuple(jumps))
            after = outcome.after(current, self.ctx.limits)
            if after is None:
                return Outcome.unreachable(tuple(jumps))
            current = after
        raise AssertionError("unreachable")

    def _chain(self, node: ast.Chain, state: State, io: Io) -> Outcome:
        left = self.run(node.left, state, io)
        start = left.ok if node.operator == "&&" else left.fail
        if start is None:
            return left
        right = self.run(node.right, start, io)
        passed = Outcome(None, left.fail, left.jumps) if node.operator == "&&" else Outcome(left.ok, None, left.jumps)
        return join_outcomes([passed, right], self.ctx.limits)

    def _flow(self, node: ast.Flow, state: State, io: Io) -> Outcome:
        if node.kind is ast.FlowKind.BREAK:
            return Outcome.unreachable((Jump(JumpKind.BREAK, state, state.status),))
        if node.kind is ast.FlowKind.CONTINUE:
            return Outcome.unreachable((Jump(JumpKind.CONTINUE, state, state.status),))
        status = Status.SUCCESS
        if node.value is not None:
            value, state = self.value_of(node.value, state, io)
            if node.kind is ast.FlowKind.EXIT:
                known = value.known
                status = Status.UNKNOWN if known is None or len(set(known)) != 1 else \
                    Status.SUCCESS if known[0] in ("", "0") else Status.FAILURE
            elif node.kind is ast.FlowKind.RETURN:
                state = self.ctx.write_output(state, io.stdout, _plain_value(value, self.ctx.limits),
                                              command=None, span=node.span)
        if node.kind is ast.FlowKind.RETURN:
            return Outcome.unreachable((Jump(JumpKind.RETURN, state, Status.SUCCESS),))
        if node.kind is ast.FlowKind.THROW:
            return Outcome.unreachable((Jump(_THROW, state, Status.FAILURE, levels=0),))
        return Outcome.unreachable((Jump(JumpKind.EXIT, state, status),))

    # Assignments --------------------------------------------------------------------------
    def _assignment(self, node: ast.Assignment, state: State, io: Io) -> Outcome:
        target = node.target
        while isinstance(target, ast.Cast):
            target = target.operand
        value, state, array = self._value_and_elements(node.value, state, io)
        if isinstance(target, ast.Variable) and target.name.casefold() == "erroractionpreference" and \
                (target.drive or "").casefold() in ("", "global", "script", "local", "private") and \
                any((t.known or "").casefold() in _SILENT for t in value):
            state = self.ctx.emit(state, Effect(Action.SUPPRESS, ErrorOutputTarget("preference")), span=node.span,
                                  possible=any((t.known or "").casefold() not in _SILENT for t in value))
        if not isinstance(target, ast.Variable) or (target.drive and target.drive.casefold() != "env"):
            return Outcome.of(state, Status.SUCCESS)     # $a.b = ..., $a[0] = ...: no variable we track
        if target.drive:
            key = self.env_key(target.name)
        else:
            key = self.key(target.name)
            if self.policy.is_readonly(target.name) or self.policy.is_constant(target.name) or \
                    ((var := state.var(key)) is not None and var.readonly):
                return self._rejected(state, target.name, value, io, node.span)
        old = state.var(key)
        kind = self.type_of(node.value, state) if node.operator == "=" else self._var_type(key, state)
        if node.operator == "+=":
            if old is not None:
                value = self._add(old.value, value, kind)
        elif node.operator == "??=":
            if old is not None:
                value = old.value.join(value, self.ctx.limits)
        elif node.operator != "=":
            value = Value.opaque(TextKind.ANY, f"${target.name} {node.operator}")
        elements = array if node.operator == "=" else None
        state = state.assign(key, value, exported=bool(target.drive) or None, elements=elements)
        if not target.drive:
            state = state.assign(_TYPE + key, Value.literal(kind or "unknown"))
        if target.drive:
            state = self.ctx.emit(state, Effect(Action.SET, VariableTarget(target.name, True), value), span=node.span)
        return Outcome.of(state, Status.SUCCESS)

    def _rejected(self, state: State, name: str, value: Value, io: Io, span: Span | None) -> Outcome:
        """PowerShell reports the error and goes on: the variable keeps its value."""
        state = self.ctx.emit(state, Effect(Action.SET, VariableTarget(name, False, rejected=True), value), span=span)
        message = f"Cannot overwrite variable {name} because it is read-only or constant.\n"
        state = self.ctx.write_output(state, io.stderr, Value.literal(message), command=None, span=span,
                                      stream=Stream.STDERR)
        return Outcome.of(state, Status.FAILURE)

    def value_of(self, statement, state: State, io: Io) -> tuple[Value, State]:
        """A statement's value: an expression's, or a command's output."""
        value, state, _ = self._value_and_elements(statement, state, io)
        return value, state

    def _value_and_elements(self, statement, state: State, io: Io) -> tuple[Value, State, tuple[Value, ...] | None]:
        """A statement's value, and its elements when it is one array: a comma
        list, @(...), or a variable that holds one. The expression is
        evaluated once."""
        expression = _single_expression(statement)
        if expression is None:
            value, state = self.capture(statement, state, io)
            return value, state, None
        alts, state = self.eval(expression, state, io)
        if len(alts) == 1 and isinstance(alts[0][0], tuple):
            array = alts[0][0]
            return Value(list(array[:1]) or [EMPTY], self.ctx.limits, "value"), state, \
                tuple(Value.of(t) for t in array)
        texts = [stringify(i) if isinstance(i, tuple) else i for i, _ in alts]
        return Value(texts or [EMPTY], self.ctx.limits, "value"), state, None

    def capture(self, body, state: State, io: Io) -> tuple[Value, State]:
        buffer = self.ctx.new_id()
        outcome = self.run(body, state, io.with_fd(1, BufferSink(buffer)))
        ends = list(outcome.states())
        if not ends:
            return EMPTY_VALUE, state
        output = join_values([s.buffers.get(buffer, EMPTY_VALUE) for s in ends], self.ctx.limits)
        after = outcome.after(state, self.ctx.limits) or join_states_all(ends, self.ctx.limits) or state
        return output, after.without_buffer(buffer)

    # Conditions ---------------------------------------------------------------------------
    def condition(self, statement, state: State, io: Io) -> tuple[State | None, State | None]:
        """The states where ``statement`` is true and false, narrowed by the
        variable values that decide it."""
        truths, state = self._truths_of_statement(statement, state, io)
        limits = self.ctx.limits
        yes = [narrow(state, b) for t, b in truths if t is not False]
        no = [narrow(state, b) for t, b in truths if t is not True]
        both = bool(yes) and bool(no)
        true_state = join_states_all([s.possible() if both else s for s in yes], limits) if yes else None
        false_state = join_states_all([s.possible() if both else s for s in no], limits) if no else None
        return true_state, false_state

    def _truths_of_statement(self, statement, state: State, io: Io) -> tuple[list[tuple[bool | None, Bindings]], State]:
        expression = _single_expression(statement)
        if expression is not None:
            return self._truths(expression, state, io)
        command = _single_command(statement)
        if command is not None and _command_name(command) in ("test-path",):
            return self._test_path(command, state, io)
        output, state = self.capture(statement, state, io)
        return [(_value_truth(output), NO_BINDINGS)], state

    def _truths(self, expression, state: State, io: Io) -> tuple[list[tuple[bool | None, Bindings]], State]:
        limit = self.ctx.limits.invocations
        if isinstance(expression, ast.Paren):
            return self._truths_of_statement(expression.body, state, io)
        if isinstance(expression, ast.Unary) and expression.operator.casefold() in ("-not", "!"):
            inner, state = self._truths(expression.operand, state, io)
            return [(None if t is None else not t, b) for t, b in inner], state
        if isinstance(expression, ast.Binary) and expression.operator.casefold() in ("-and", "-or"):
            left, state = self._truths(expression.left, state, io)
            right, state = self._truths(expression.right, state, io)
            out = []
            for t1, b1 in left:
                for t2, b2 in right:
                    merged = merge(b1, b2)
                    if merged is None:
                        continue
                    out.append((_and(t1, t2) if expression.operator.casefold() == "-and" else _or(t1, t2), merged))
                    if len(out) > limit:
                        return [(None, NO_BINDINGS)], state
            return out, state
        if isinstance(expression, ast.Binary) and expression.operator.casefold() in ("-eq", "-ne", "-ieq", "-ine",
                                                                                    "-ceq", "-cne"):
            left, state = self.eval(expression.left, state, io)
            right, state = self.eval(expression.right, state, io)
            out = []
            for (a, b1), (c, b2) in ((x, y) for x in left for y in right):
                merged = merge(b1, b2)
                if merged is None:
                    continue
                equal = _equal(stringify(a), stringify(c), case=expression.operator.casefold().startswith("-c"))
                negate = expression.operator.casefold().endswith("ne")
                out.append((None if equal is None else equal != negate, merged))
            return out or [(None, NO_BINDINGS)], state
        if isinstance(expression, ast.Invoke) and expression.static and isinstance(expression.target, ast.TypeName) \
                and expression.target.name.casefold() in ("string", "system.string") \
                and isinstance(expression.name, ast.StringLiteral) and len(expression.arguments) == 1:
            method = expression.name.value.casefold()
            if method in ("isnullorempty", "isnullorwhitespace"):
                alts, state = self.eval(expression.arguments[0], state, io)
                out = []
                for item, bindings in alts:
                    t = truth(stringify(item))
                    empty = None if t is None else not t
                    if method == "isnullorwhitespace" and empty is False:
                        empty = None if stringify(item).known is None else not stringify(item).known.strip()
                    out.append((empty, bindings))
                return out, state
        alts, state = self.eval(expression, state, io)
        return [(_item_truth(item), bindings) for item, bindings in alts], state

    def _test_path(self, command: ast.Command, state: State, io: Io) -> tuple[list[tuple[bool | None, Bindings]], State]:
        combos, state = self._elements(command, state, io)
        out: list[tuple[bool | None, Bindings]] = []
        for elements, bindings in combos:
            cmdlet = lookup("Test-Path", windows=self.windows)
            assert cmdlet is not None and cmdlet.run is not None
            try:
                bound, state = self._bind_known(cmdlet, elements, state, cmdlet.name, command.span)
            except UnknownParameter as error:
                state = self._unmodeled_parameter(state, cmdlet.name, error, command.span)
                out.append((None, bindings))
                continue
            except BindingError:
                out.append((False, bindings))
                continue
            result = cmdlet.run(self._call(cmdlet.name, bound, None, narrow(state, bindings)))
            out.append((_value_truth(result.output) if result.status is not Status.FAILURE else False, bindings))
        return out, state

    def _if(self, node: ast.If, state: State, io: Io) -> Outcome:
        outcomes = []
        current: State | None = state
        for test, body in node.clauses:
            if current is None:
                break
            yes, no = self.condition(test, current, io)
            if yes is not None:
                outcomes.append(self.run(body, yes, io))
            current = no
        if current is not None:
            outcomes.append(self.run(node.otherwise, current, io) if node.otherwise is not None
                            else Outcome.of(current, Status.SUCCESS))
        return self._restore(join_outcomes(outcomes, self.ctx.limits), state)

    def _restore(self, outcome: Outcome, entry: State) -> Outcome:
        """After a construct whose branches together always run, the next
        statement is reached as surely as the construct was."""
        if outcome.jumps:
            return outcome
        return outcome.map(lambda s: replace(s, reach=entry.reach) if s.reach is not entry.reach else s)

    # Loops --------------------------------------------------------------------------------
    def _foreach(self, node: ast.Foreach, state: State, io: Io) -> Outcome:
        alts, state = self.eval(_single_expression(node.items) or ast.StringLiteral("", node.span), state, io) \
            if _single_expression(node.items) is not None else self._output_alts(node.items, state, io)
        key = self.key(node.variable.name)
        outcomes = []
        for item, bindings in alts:
            branch = narrow(state.possible() if len(alts) > 1 else state, bindings)
            outcomes.append(self._iterate(node.body, key, items(item), branch, io))
        return self._restore(join_outcomes(outcomes, self.ctx.limits), state) if outcomes else Outcome.of(state, Status.SUCCESS)

    def _output_alts(self, statement, state: State, io: Io) -> tuple[list[Alt], State]:
        output, state = self.capture(statement, state, io)
        return [(text, NO_BINDINGS) for text in output], state

    def _iterate(self, body, key: str, values: list[Text], state: State, io: Io) -> Outcome:
        jumps: list[Jump] = []
        exits: list[State] = []
        current: State | None = state
        for value in values[:self.ctx.limits.loop_iterations]:
            if current is None:
                break
            outcome = self.run(body, current.assign(key, Value.of(value)), io)
            current = self._next(outcome, jumps, exits, current)
        if len(values) > self.ctx.limits.loop_iterations and current is not None:
            rest = Value(values[self.ctx.limits.loop_iterations:], self.ctx.limits, "items")
            outcome = self.run(body, current.possible().assign(key, rest), io)
            current = join_states(current, self._next(outcome, jumps, exits, current), self.ctx.limits)
        if current is not None:
            exits.append(current)
        after = join_states_all(exits, self.ctx.limits)
        return Outcome(after, None, tuple(jumps)) if after is not None else Outcome.unreachable(tuple(jumps))

    def _next(self, outcome: Outcome, jumps: list[Jump], exits: list[State], entry: State) -> State | None:
        following = join_states(outcome.ok, outcome.fail, self.ctx.limits)
        if following is not None and not outcome.jumps:
            following = replace(following, reach=entry.reach)
        for jump in outcome.jumps:
            if jump.kind is JumpKind.CONTINUE:
                following = join_states(following, jump.state, self.ctx.limits)
            elif jump.kind is JumpKind.BREAK:
                exits.append(jump.state)
            else:
                jumps.append(jump)
        return following

    def _loop(self, node, state: State, io: Io) -> Outcome:
        """while / do / for, iterated to a fixed point."""
        limits = self.ctx.limits
        if isinstance(node, ast.For) and node.initializer is not None:
            state = self.run(node.initializer, state, io).after(state, limits) or state

        def test(current: State) -> tuple[State | None, State | None]:
            if node.condition is None:
                return current, None
            yes, no = self.condition(node.condition, current, io)
            return (no, yes) if isinstance(node, ast.DoLoop) and node.until else (yes, no)

        def body(current: State, jumps: list[Jump]) -> State | None:
            outcome = self.run(node.body, current, io)
            following = loop_continue(self.ctx, outcome, jumps, entry=current)
            if following is not None and isinstance(node, ast.For) and node.iterator is not None:
                following = self.run(node.iterator, following, io).after(following, limits)
            return following

        def iteration(current: State) -> tuple[State | None, State | None, list[Jump]]:
            jumps: list[Jump] = []
            if isinstance(node, ast.DoLoop):
                following = body(current, jumps)
                if following is None:
                    return None, None, jumps
                go, stop = test(following)
                return go, stop, jumps
            go, stop = test(current)
            if go is None:
                return None, stop, jumps
            return body(go, jumps), stop, jumps

        return self._restore(fixpoint(self.ctx, state, iteration), state)

    def _switch(self, node: ast.Switch, state: State, io: Io) -> Outcome:
        """Each value of the subject is tested against every clause in order;
        every matching clause runs, ``default`` when none matched. ``break``
        leaves the switch, ``continue`` goes to the next value."""
        limits = self.ctx.limits
        if node.subject is None:
            alts: list[Alt] = [(Text.opaque(TextKind.ANY, "switch input"), NO_BINDINGS)]
        else:
            expression = _single_expression(node.subject)
            if expression is not None:
                alts, state = self.eval(expression, state, io)
            else:
                alts, state = self._output_alts(node.subject, state, io)
        outcomes = []
        for item, bindings in alts:
            branch = narrow(state.possible() if len(alts) > 1 else state, bindings)
            values = items(item) if isinstance(item, tuple) else [item]
            outcomes.append(self._switch_values(node, values, branch, io))
        outcome = join_outcomes(outcomes, limits) if outcomes else Outcome.of(state, Status.SUCCESS)
        return self._restore(outcome, state)

    def _switch_values(self, node: ast.Switch, values: list[Text], state: State, io: Io) -> Outcome:
        limits = self.ctx.limits
        jumps: list[Jump] = []
        exits: list[State] = []
        current: State | None = state
        for value in values:
            if current is None:
                break
            current = current.assign("_", Value.of(value)).assign("psitem", Value.of(value))
            unmatched: State | None = current
            matched: State | None = None
            for clause in node.clauses:
                if clause.pattern is None:
                    continue
                truth = self._switch_match(node, value, clause.pattern, current, io)
                if truth is False:
                    continue
                inputs = [s for s in (unmatched, matched) if s is not None]
                entry = join_states_all([s.possible() if truth is None else s for s in inputs], limits)
                assert entry is not None
                outcome = self.run(clause.body, entry, io)
                following = loop_continue(self.ctx, outcome, jumps, exits, entry=entry)
                if truth is None:
                    matched = join_states(matched, following, limits)
                else:
                    unmatched, matched = None, following
            default = next((c for c in node.clauses if c.pattern is None), None)
            if default is not None and unmatched is not None:
                outcome = self.run(default.body, unmatched, io)
                unmatched = loop_continue(self.ctx, outcome, jumps, exits, entry=unmatched)
            current = join_states(unmatched, matched, limits)
        if current is not None:
            exits.append(current)
        after = join_states_all(exits, limits)
        return Outcome(after, None, tuple(jumps)) if after is not None else Outcome.unreachable(tuple(jumps))

    def _switch_match(self, node: ast.Switch, value: Text, pattern, state: State, io: Io) -> bool | None:
        if isinstance(pattern, ast.ScriptBlock):
            return None
        alts, _ = self.eval(pattern, state, io)
        if len(alts) != 1:
            return None
        subject, wanted = plain(value).known, stringify(alts[0][0]).known
        if subject is None or wanted is None:
            return None
        case = "casesensitive" in node.options
        if "regex" in node.options:
            try:
                return re.search(wanted, subject, 0 if case else re.IGNORECASE) is not None
            except re.error:
                return None
        if "wildcard" in node.options:
            import fnmatch
            return fnmatch.fnmatchcase(subject if case else subject.casefold(), wanted if case else wanted.casefold())
        return subject == wanted if case else subject.casefold() == wanted.casefold()

    def _try(self, node: ast.Try, state: State, io: Io) -> Outcome:
        body = self.run(node.body, state, io)
        thrown = [j for j in body.jumps if j.kind is _THROW and j.levels == 0]
        others = tuple(j for j in body.jumps if not (j.kind is _THROW and j.levels == 0))
        outcomes = [Outcome(body.ok, body.fail, others)]
        if node.catches and thrown:
            caught = join_states_all([j.state for j in thrown], self.ctx.limits)
            assert caught is not None
            for catch in node.catches:
                outcomes.append(self.run(catch.body, caught.possible() if len(node.catches) > 1 else caught, io))
        elif thrown:
            outcomes.append(Outcome.unreachable(tuple(thrown)))
        outcome = join_outcomes(outcomes, self.ctx.limits)
        if node.finally_ is not None:
            after = outcome.after(state, self.ctx.limits)
            if after is not None:
                final = self.run(node.finally_, after, io)
                outcome = Outcome(final.ok, final.fail, (*outcome.jumps, *final.jumps))
        return outcome

    # Pipelines and commands ---------------------------------------------------------------
    def _pipeline(self, node: ast.Pipeline, state: State, io: Io) -> Outcome:
        piped: Value | None = None
        jumps: list[Jump] = []
        current = state
        with self.ctx.pipeline() as next_command:
            for index, element in enumerate(node.elements):
                last = index == len(node.elements) - 1
                if index:
                    # An expression ends before the pipeline goes on: (Get-Content f) | Set-Content f.
                    next_command(isinstance(node.elements[index - 1], ast.CommandExpression) and index == 1)
                if last:
                    outcome = self._element(element, current, io, piped)
                    return Outcome(outcome.ok, outcome.fail, (*jumps, *outcome.jumps))
                buffer = self.ctx.new_id()
                outcome = self._element(element, current, io.with_fd(1, BufferSink(buffer)), piped)
                jumps.extend(outcome.jumps)
                ends = [s for s in (outcome.ok, outcome.fail) if s is not None]
                if not ends:
                    return Outcome.unreachable(tuple(jumps))
                piped = join_values([s.buffers.get(buffer, EMPTY_VALUE) for s in ends], self.ctx.limits)
                after = outcome.after(current, self.ctx.limits)
                assert after is not None
                current = after.without_buffer(buffer)
        raise AssertionError("empty pipeline")

    def _element(self, element, state: State, io: Io, piped: Value | None) -> Outcome:
        io, state, written = self._redirects(element.redirects, state, io, element.span)
        if isinstance(element, ast.CommandExpression):
            alts, state = self.eval(element.expression, state, io)
            texts = []
            for item, _ in alts:
                texts.extend(plain(t) for t in items(item)) if isinstance(item, tuple) else texts.append(plain(item))
            if texts:
                state = self.ctx.write_output(state, io.stdout, Value(texts, self.ctx.limits, "output"),
                                              command=None, span=element.span)
            return self._written(Outcome.of(state, Status.SUCCESS), written)
        return self._written(self._command(element, state, io, piped), written)

    def _written(self, outcome: Outcome, written: list) -> Outcome:
        """What a redirection to one file received, written when the command
        ends: its content is known (credentials.write, a later Get-Content)."""
        from ..shell.runtime import apply_effect
        for buffer, target, action, span in written:
            ends = list(outcome.states())
            content = join_values([s.buffers.get(buffer, EMPTY_VALUE) for s in ends], self.ctx.limits) \
                if ends else EMPTY_VALUE
            effect = self.ctx.redirected(Effect(action, target, content, span=span), ends[0] if ends else None)
            self.ctx.effects.append(effect)
            outcome = outcome.map(lambda s, b=buffer, t=target, a=action: apply_effect(
                self.ctx, s.without_buffer(b), Effect(a, t, s.buffers.get(b, EMPTY_VALUE))))
        return outcome

    def _redirects(self, redirects, state: State, io: Io, span: Span | None) -> tuple[Io, State, list]:
        # Errors are dropped when stream 2 goes to $null or the null device,
        # directly (2>$null, *>$null) or merged into a dropped output (>$null 2>&1).
        dropped: dict[str, bool] = {}
        merged = False
        for redirect in redirects:
            if redirect.target is None:
                merged = merged or (redirect.stream is ast.RedirectStream.ERROR and redirect.merge is not None)
                continue
            null = isinstance(redirect.target, ast.Variable) and redirect.target.name.casefold() == "null"
            if not null and not isinstance(redirect.target, ast.Variable):
                alts, _ = self.eval(redirect.target, state, io)
                null = len(alts) == 1 and isinstance(target := self.file_target(stringify(alts[0][0]), True, state),
                                                     DeviceTarget) and target.kind is DeviceKind.NULL
            for stream in ({ast.RedirectStream.ALL: ("1", "2")}.get(redirect.stream) or (redirect.stream.value,)):
                dropped[stream] = null
        if dropped.get("2") or (merged and dropped.get("1")):
            state = self.ctx.emit(state, Effect(Action.SUPPRESS, ErrorOutputTarget("redirect")), span=span)
        written: list = []
        for redirect in redirects:
            if redirect.target is None:
                continue
            if isinstance(redirect.target, ast.Variable) and redirect.target.name.casefold() == "null":
                sink = NullSink()
            else:
                alts, state = self.eval(redirect.target, state, io)
                action = Action.APPEND if redirect.append else Action.WRITE
                sink = NullSink()
                for item, _ in alts:
                    target = self.file_target(stringify(item), True, state)
                    if target is not None:
                        state = self.ctx.emit(state, Effect(action, target), span=redirect.span,
                                              possible=len(alts) > 1)
                        if len(alts) == 1 and isinstance(target, FileTarget):
                            # One file: what the command prints goes there, recorded when it ends.
                            buffer = self.ctx.new_id()
                            written.append((buffer, target, action, redirect.span))
                            sink = BufferSink(buffer)
            streams = {ast.RedirectStream.OUTPUT: (1,), ast.RedirectStream.ERROR: (2,),
                       ast.RedirectStream.ALL: (1, 2)}.get(redirect.stream, ())
            for fd in streams:
                io = io.with_fd(fd, sink)
        return io, state, written

    def _elements(self, command: ast.Command, state: State, io: Io) -> tuple[list[tuple[list, Bindings]], State]:
        """The command's arguments, evaluated: one list per consistent
        combination of variable values."""
        options: list[list[tuple[tuple, Bindings]]] = []
        for element in command.elements:
            if isinstance(element, ast.CommandParameter):
                if element.value is None:
                    options.append([(("param", element.name, None, element.text), NO_BINDINGS)])
                else:
                    alts, state = self.eval(element.value, state, io)
                    options.append([(("param", element.name, item, element.text), b) for item, b in alts])
            elif isinstance(element, ast.StopParsing):
                options.append([(("arg", Text.literal(element.text)), NO_BINDINGS)])
            elif isinstance(element, ast.EndOfParameters):
                options.append([(("end",), NO_BINDINGS)])
            elif isinstance(element, ast.Variable) and element.splat:
                options.append([(("splat", element.name), NO_BINDINGS)])
            else:
                alts, state = self.eval(element, state, io)
                options.append([(("arg", item), b) for item, b in alts])
        combos = product(options, self.ctx.limits.invocations)
        if combos is None:
            widened = []
            for alts in options:
                if len(alts) == 1:
                    widened.append(alts[0][0])
                    continue
                first = alts[0][0]
                text = widen([stringify(e[-1] if e[0] == "arg" else e[2]) for e, _ in alts if e[-1] is not None],
                             "too many combinations")
                widened.append((*first[:-1], text) if first[0] == "arg" else (*first[:2], text, first[3]))
            combos = [(widened, NO_BINDINGS)]
        return combos, state

    def _command(self, command: ast.Command, state: State, io: Io, piped: Value | None) -> Outcome:
        if len(state.cwd) > 1:
            # Run once per possible location, as bash does.
            outcomes = [self._command(command, replace(state, cwd=Value.of(cwd)).possible(), io, piped)
                        for cwd in state.cwd]
            return join_outcomes(outcomes, self.ctx.limits)
        child = command.invocation is ast.Invocation.CALL
        if isinstance(command.name, ast.ScriptBlock):
            outcome = self._script_block(command.name, state, io, piped)
            return self._child_scope(outcome, state, command.name) if child else outcome
        names, state = self.eval(command.name, state, io)
        combos, state = self._elements(command, state, io)
        if any(_silences_errors(elements) for elements, _ in combos):
            state = self.ctx.emit(state, Effect(Action.SUPPRESS, ErrorOutputTarget("error_action")),
                                  span=command.span,
                                  possible=not all(_silences_errors(elements) for elements, _ in combos))
        runs = []
        for name_item, name_bindings in names:
            for elements, bindings in combos:
                merged = merge(name_bindings, bindings)
                if merged is not None:
                    runs.append((stringify(name_item), elements, merged))
        outcomes = []
        site_certain = state.reach is Reach.CERTAIN     # whichever value the name takes
        # A name with one known value is resolved, however it is written.
        known_names = {name_text.known for name_text, _, _ in runs}
        dynamic = None if len(known_names) == 1 and None not in known_names else _dynamic_name(command.name)
        for name_text, elements, bindings in runs:
            branch = narrow(state.possible() if len(runs) > 1 else state, bindings)
            block = self._script_of(name_text)
            if block is not None:
                outcome = self._script_block(block, branch, io, piped)
                outcomes.append(self._child_scope(outcome, branch, block) if child else outcome)
                continue
            outcomes.append(self._invoke(name_text, elements, branch, io, piped, command.span,
                                         dynamic=dynamic, site_certain=site_certain,
                                         dot=command.invocation is ast.Invocation.DOT))
        return join_outcomes(outcomes, self.ctx.limits)

    def _child_scope(self, outcome: Outcome, caller: State, body) -> Outcome:
        """Variables a child scope assigns do not come back to the caller,
        unless assigned as $global:, $script: or $env:."""
        kept = _scoped_names(body)

        def restore(s: State) -> State:
            restored = {k: v for k, v in caller.vars.items()}
            for key, var in s.vars.items():
                if key.startswith("env:") or key in kept:
                    restored[key] = var
            for key in list(restored):
                if key.startswith("env:") and key not in s.vars:
                    del restored[key]
            return replace(s, vars=restored, functions=caller.functions)
        return outcome.map(restore)

    def _script_of(self, text: Text) -> ast.ScriptBlock | None:
        segments = text.segments
        if len(segments) == 1 and isinstance(segments[0], Opaque) and segments[0].origin.startswith("script block #"):
            return self._blocks.get(segments[0].origin)
        return None

    def _scripts_in(self, item) -> list[ast.ScriptBlock]:
        """Script blocks in an argument: directly, in an array, or as values
        of a hashtable (calculated properties)."""
        out = []
        for text in items(item):
            block = self._script_of(text)
            if block is not None:
                out.append(block)
            elif len(text.segments) == 1 and isinstance(text.segments[0], Opaque):
                out.extend(self._hashtables.get(text.segments[0].origin, ()))
        return out

    def _invoke(self, name_text: Text, elements: list, state: State, io: Io, piped: Value | None,
                span: Span, *, dynamic: str | None = None, site_certain: bool = False, dot: bool = False) -> Outcome:
        name = name_text.known
        file_name = literal_file_name(name_text, self.ctx.style.separators) if name is None else None
        if file_name is not None:
            # & "$dir\tool.exe": the program is known, its folder is not.
            return self._native(file_name, elements, state, io, span, path=self.ctx.resolve(name_text, state),
                                written=name_text.describe(), site_certain=site_certain, dot=dot)
        if name is None:
            state = self.ctx.unknown(state, UnknownReason.UNRESOLVED_COMMAND, name_text.describe(), span,
                                     candidates=name_text.candidates(), site_certain=site_certain)
            state = self.ctx.write_output(state, io.stdout, opaque_output(name_text.describe()), command=None, span=span)
            return Outcome.of(state, Status.UNKNOWN)
        function = state.functions.get(self.key(name))
        title = special(name)
        if dynamic is not None and ((function is not None and isinstance(function, ast.ScriptBlock))
                                    or title is not None):
            # Functions and the specially handled commands run no program; record the dynamic name.
            state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(
                name, None, True, tuple(_element_args(elements)), written=name, dynamic=dynamic,
                site_certain=site_certain)), command=name, span=span)
        if function is not None and isinstance(function, ast.ScriptBlock):
            return self._call_function(name, function, elements, state, io, piped, span)
        if title is not None:
            return self._special(title, elements, state, io, piped, span)
        cmdlet = lookup(name, windows=self.windows)
        if cmdlet is not None and cmdlet.run is not None:
            return self._cmdlet(cmdlet, name, elements, state, io, piped, span, dynamic=dynamic,
                                site_certain=site_certain)
        return self._native(name, elements, state, io, span, dynamic=dynamic, site_certain=site_certain, dot=dot,
                            piped=piped)

    def _bind_known(self, spec, elements: list, state: State, command: str, span: Span | None):  # type: ignore[no-untyped-def]
        """Bind ``elements`` as if parameters the model does not know were
        not given: as a switch, or with the next word as its value when the
        rest binds only that way. They are reported (execution.unknown-
        option): a newer PowerShell's parameter does not hide what the known
        ones do. Other binding errors are raised."""
        unknown: list[str] = []
        try:
            return bind(spec, elements), state
        except UnknownParameter as error:
            first = error
        bound = None
        failure: BindingError = first
        pending = [(elements, first)]
        while pending and len(unknown) <= 16:
            current, error = pending.pop()
            index = next((i for i, e in enumerate(current)
                          if e[0] == "param" and e[1].casefold() == error.name.casefold()), None)
            if index is None:
                break
            if error.name not in unknown:
                unknown.append(error.name)
            takes_value = current[index][2] is None and index + 1 < len(current) and current[index + 1][0] == "arg"
            tries = [current[:index] + current[index + 1:]]
            if takes_value:
                tries.append(current[:index] + current[index + 2:])
            for attempt in tries:
                try:
                    bound = bind(spec, attempt)
                    break
                except UnknownParameter as nested:
                    pending.append((attempt, nested))
                    break
                except BindingError as other:
                    failure = other
            if bound is not None:
                break
        state = self.ctx.emit(state, Effect(Action.UNKNOWN, UnknownTarget(
            UnknownReason.UNMODELED_OPTIONS, f"{command}: {' '.join('-' + n for n in unknown)}")),
            command=command, span=span)
        if bound is None:
            raise failure
        return bound, state

    def _unmodeled_parameter(self, state: State, command: str, error: UnknownParameter, span: Span) -> State:
        return self.ctx.emit(state, Effect(Action.UNKNOWN, UnknownTarget(
            UnknownReason.UNMODELED_OPTIONS, f"{command}: -{error.name}")), command=command, span=span)

    def _cmdlet(self, cmdlet, name: str, elements: list, state: State, io: Io, piped: Value | None,
                span: Span, *, dynamic: str | None = None, site_certain: bool = False) -> Outcome:
        state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(
            cmdlet.name, None, True, tuple(_element_args(elements)), written=name, dynamic=dynamic,
            site_certain=site_certain)),
            command=cmdlet.name, span=span)
        try:
            bound, state = self._bind_known(cmdlet, elements, state, cmdlet.name, span)
        except UnknownParameter as error:
            # A parameter that cannot be left out.
            state = self._unmodeled_parameter(state, cmdlet.name, error, span)
            state = self.ctx.write_output(state, io.stdout, opaque_output(cmdlet.name), command=cmdlet.name, span=span)
            return Outcome.of(state, Status.UNKNOWN)
        except BindingError as error:
            state = self.ctx.write_output(state, io.stderr, Value.literal(f"{cmdlet.name}: {error}\n"),
                                          command=cmdlet.name, span=span, stream=Stream.STDERR)
            return self._errors(Outcome.of(state, Status.FAILURE), bound=None)
        scripts = [b for value in bound.values.values() for b in self._scripts_in(value)]
        jumps: tuple[Jump, ...] = ()
        if scripts:
            # Script block arguments (Where-Object filters, calculated
            # properties) run once per input object. What they write decides
            # the filter or the property; it is not the cmdlet's output.
            ran = self._per_input(scripts, state, io.with_fd(1, NullSink()), piped, bound=None)
            jumps = ran.jumps
            after = ran.after(state, self.ctx.limits)
            if after is None:
                return Outcome.unreachable(jumps)
            state = after
        call = self._call(cmdlet.name, bound, piped, state)
        # An array is one element: count the values bound, not the elements written.
        count = sum(len(v) if isinstance(v, tuple) else 1 for v in bound.values.values())
        over: list[Effect] = []
        if count > self.ctx.limits.arguments:
            # Repeats go, then the first values and the last; what is left out is an unknown effect.
            share = max(2, self.ctx.limits.arguments // max(1, len(bound.values)))
            values, complete = {}, True
            for key, value in bound.values.items():
                if isinstance(value, tuple) and len(value) > 1:
                    kept, whole = fewer(value, share, lambda text: text.segments)
                    values[key], complete = tuple(kept), complete and whole
                else:
                    values[key] = value
            bound = replace(bound, values=values)
            call = self._call(cmdlet.name, bound, piped, state)
            if not complete:
                over = too_many_arguments(cmdlet.name, count).effects
        if cmdlet.should_process and bound.certain("WhatIf"):
            # -WhatIf: the cmdlet only says what it would do.
            result = Result(output=Value.literal(f"What if: {cmdlet.name}\n"))
        else:
            result = cmdlet.run(call)
        inputs = [piped] if piped is not None else []
        for value in bound.values.values():
            inputs.extend(Value.of(t) for t in (value if isinstance(value, tuple) else (value,)) if isinstance(t, Text))
        effects, tags = self.ctx.spread(cmdlet.name, result.effects, inputs, state)
        result = replace(result, effects=effects, output=result.output.tagged(tags))
        for effect in (*over, *call.searches, *result.effects):
            state = self.ctx.emit(state, effect, command=cmdlet.name, span=span)
        state = run_handed_code(self.ctx, self.nested, result.runs, state, cmdlet.name, span)
        state = self.ctx.write_output(state, io.stdout, result.output, command=cmdlet.name, span=span)
        state = self.ctx.write_output(state, io.stderr, result.errors, command=cmdlet.name, span=span,
                                      stream=Stream.STDERR)
        if result.cwd is not None:
            stack = state.dirstack
            if cmdlet.name == "Push-Location":
                stack = None if stack is None or bound.has("StackName") else (state.cwd, *stack)
            moved = replace(state, cwd=Value.of(result.cwd), dirstack=stack)
            if result.status is Status.UNKNOWN:
                outcome = Outcome(replace(moved, status=Status.SUCCESS).possible(),
                                  replace(state, status=Status.FAILURE).possible())
            else:
                outcome = Outcome.of(moved, Status.SUCCESS)
        else:
            outcome = Outcome.of(state, result.status)
        outcome = Outcome(outcome.ok, outcome.fail, (*jumps, *outcome.jumps))
        return self._errors(outcome, bound=bound)

    def _errors(self, outcome: Outcome, bound: Bound | None) -> Outcome:
        """With -ErrorAction Stop or $ErrorActionPreference = 'Stop', a
        failure is a terminating error: it throws."""
        if outcome.fail is None:
            return outcome
        action = bound.text("ErrorAction") if bound is not None else None
        stop = action is not None and (action.known or "").casefold() == "stop"
        if not stop and action is None:
            preference = outcome.fail.var(self.key("ErrorActionPreference"))
            stop = preference is not None and preference.value.known is not None and \
                all(v.casefold() == "stop" for v in preference.value.known)
        if not stop:
            return outcome
        return Outcome(outcome.ok, None, (*outcome.jumps, Jump(_THROW, outcome.fail, Status.FAILURE, levels=0)))

    def _call(self, name: str, bound: Bound, piped: Value | None, state: State) -> Call:
        return Call(name, bound, piped, state, self.ctx.style,
                    lambda text, literal: self.file_target(text, literal, state),
                    lambda target: self._stat(target, state),
                    lambda text, literal: self.path_text(text, literal, state),
                    lambda text: self.ctx.search(text, state), tools=_PathTools(self.ctx, state),
                    hashtable=lambda text: self._entries.get(text.segments[0].origin) if len(text.segments) == 1
                    and isinstance(text.segments[0], Opaque) else None,
                    read=lambda target: self._read(target, state))

    def _read(self, target: Target, state: State) -> Value | None:
        path = getattr(target, "path", None)
        if not isinstance(path, FsPath) or path.has_glob:
            return None
        content = self.ctx.fs(state).read(path)
        return content if isinstance(content, Value) else None

    def _stat(self, target: Target, state: State) -> Stat | None:
        path = getattr(target, "path", None)
        if not isinstance(path, FsPath) or path.has_glob:
            return None
        info = self.ctx.fs(state).stat(path)
        return info if isinstance(info, Stat) else None

    # Special cmdlets ----------------------------------------------------------------------
    def _special(self, title: str, elements: list, state: State, io: Io, piped: Value | None, span: Span) -> Outcome:
        state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(title, None, True, ())),
                              command=title, span=span)
        positional = [e[1] for e in elements if e[0] == "arg"]
        named = {e[1].casefold(): e[2] for e in elements if e[0] == "param"}
        if title == "Set-Variable":
            try:
                bound, state = self._bind_known(SET_VARIABLE, elements, state, title, span)
            except UnknownParameter as error:
                state = self._unmodeled_parameter(state, title, error, span)
                return Outcome.of(state, Status.UNKNOWN)
            except BindingError as error:
                state = self.ctx.write_output(state, io.stderr, Value.literal(f"Set-Variable: {error}\n"),
                                              command=title, span=span, stream=Stream.STDERR)
                return Outcome.of(state, Status.FAILURE)
            name_text = bound.text("Name")
            name = name_text.known if name_text is not None else None
            value = Value.of(bound.text("Value") or EMPTY) if bound.has("Value") else \
                (piped if piped is not None else EMPTY_VALUE)
            if name is None:
                return Outcome.of(self.ctx.unknown(state, UnknownReason.UNSUPPORTED_ARGUMENTS,
                                                   "Set-Variable: unknown name", span), Status.UNKNOWN)
            # -Force overrides ReadOnly, never Constant.
            if self.policy.is_constant(name) or (self.policy.is_readonly(name) and bound.switch("Force") is not True):
                return self._rejected(state, name, value, io, span)
            return Outcome.of(state.assign(self.key(name), value), Status.SUCCESS)
        if title in VARIABLE_CMDLETS or title in SCRIPT_RUNNERS:
            spec = VARIABLE_CMDLETS.get(title) or SCRIPT_RUNNERS[title]
            try:
                bound, state = self._bind_known(spec, elements, state, title, span)
            except UnknownParameter as error:
                state = self._unmodeled_parameter(state, title, error, span)
                return Outcome.of(state, Status.UNKNOWN)
            except BindingError as error:
                state = self.ctx.write_output(state, io.stderr, Value.literal(f"{title}: {error}\n"),
                                              command=title, span=span, stream=Stream.STDERR)
                return Outcome.of(state, Status.FAILURE)
            if title in VARIABLE_CMDLETS:
                return self._variable_cmdlet(title, bound, state, io, piped, span)
            return self._script_runner(title, bound, state, io, span)
        if title == "ForEach-Object":
            try:
                bound, state = self._bind_known(FOREACH_OBJECT, elements, state, title, span)
            except UnknownParameter as error:
                state = self._unmodeled_parameter(state, title, error, span)
                return Outcome.of(state, Status.UNKNOWN)
            except BindingError as error:
                state = self.ctx.write_output(state, io.stderr, Value.literal(f"ForEach-Object: {error}\n"),
                                              command=title, span=span, stream=Stream.STDERR)
                return Outcome.of(state, Status.FAILURE)
            process = [self._script_of(t) for t in bound.list("Process") + bound.list("RemainingScripts")]
            begin = [self._script_of(t) for t in bound.list("Begin")]
            end = [self._script_of(t) for t in bound.list("End")]
            if not bound.has("Begin") and not bound.has("End") and len(process) >= 2:
                begin, process, end = process[:1], process[1:] if len(process) == 2 else process[1:-1], \
                    [] if len(process) == 2 else process[-1:]
            if bound.has("Parallel") or bound.has("MemberName"):
                process += self._scripts_in(bound.values.get("Parallel"))
            item = bound.values.get("InputObject")     # one object, an array included
            return self._foreach_object([b for b in begin if b], [b for b in process if b],
                                        [b for b in end if b], state, io, None if item is not None else piped, item)
        if title == "Invoke-Expression":
            # The code is the argument, or the pipeline input (Get-Content x.ps1 | iex).
            source = stringify(positional[0]) if positional else (piped.single if piped is not None else None)
            text = source.known if source is not None else None
            if text is None or self.parser is None:
                code = Value.of(source) if source is not None else piped
                state = self.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, "Invoke-Expression", span,
                                         command="Invoke-Expression", code=code)
                return Outcome.of(state, Status.UNKNOWN)
            from ..shell.runtime import Diagnostic
            with self.ctx.anchored(span):
                parsed = self.parser.parse(text)
                for error in parsed.errors:
                    if not any(d.description == error.description and d.span == self.ctx.anchor
                               for d in self.ctx.diagnostics):
                        self.ctx.diagnostics.append(Diagnostic(
                            UnknownReason.SYNTAX_ERROR if error.error else UnknownReason.UNSUPPORTED_SYNTAX,
                            error.description, self.ctx.anchor))
                return self.run(parsed.root, state, io)
        if title == "Pop-Location":
            # The default location stack; one named with -StackName is not tracked.
            named = any(getattr(e, "parameter", None) is not None or str(getattr(e, "text", "")).startswith("-")
                        for e in elements)
            stack = None if named else state.dirstack
            if stack:
                return Outcome.of(replace(state, cwd=stack[0], dirstack=stack[1:]), Status.SUCCESS)
            if stack == ():
                return Outcome.of(state, Status.SUCCESS)          # an empty stack: nothing happens
            return Outcome.moved(state, Value.opaque(TextKind.NONEMPTY, "previous location"))
        return Outcome.of(state, Status.UNKNOWN)

    def _variable_cmdlet(self, title: str, bound: Bound, state: State, io: Io, piped: Value | None,
                         span: Span) -> Outcome:
        """New-Variable NAME VALUE, Remove-Variable NAME, Clear-Variable NAME."""
        if bound.certain("WhatIf"):
            return Outcome.of(state, Status.SUCCESS)
        names = [t.known for t in bound.list("Name")]
        if not names or any(n is None for n in names) or bound.has("Include") or bound.has("Exclude") or \
                any("*" in n or "?" in n for n in names if n):
            state = self.ctx.unknown(state, UnknownReason.UNSUPPORTED_ARGUMENTS, f"{title}: unknown name", span)
            return Outcome.of(state, Status.UNKNOWN)
        for name in names:
            assert name is not None
            if self.policy.is_constant(name) or (self.policy.is_readonly(name) and bound.switch("Force") is not True):
                value = Value.of(bound.text("Value") or EMPTY) if title == "New-Variable" else EMPTY_VALUE
                return self._rejected(state, name, value, io, span)
            if title == "Remove-Variable":
                state = state.unset(self.key(name))
            elif title == "Clear-Variable":
                state = state.assign(self.key(name), EMPTY_VALUE)
            else:
                value = Value.of(bound.text("Value") or EMPTY) if bound.has("Value") else \
                    (piped if piped is not None else EMPTY_VALUE)
                state = state.assign(self.key(name), value)
        return Outcome.of(state, Status.SUCCESS)

    def _script_runner(self, title: str, bound: Bound, state: State, io: Io, span: Span) -> Outcome:
        """Cmdlets that run a script block: Measure-Command (in the caller's
        scope, output dropped), Trace-Command (shown), Invoke-Command (a child
        scope; on another computer it is code this analysis cannot follow),
        Start-Job (another process: no variable or location comes back,
        output only through Receive-Job)."""
        limits = self.ctx.limits
        if title == "Invoke-Command" and any(bound.has(n) for n in _REMOTE):
            for text in bound.list("FilePath"):
                target = self.file_target(text, False, state)
                if target is not None:
                    state = self.ctx.emit(state, Effect(Action.READ, target), command=title, span=span)
            where = next((t.describe() for n in _REMOTE for t in bound.list(n)), "another computer")
            state = self.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, f"Invoke-Command on {where}", span,
                                     command=title)
            state = self.ctx.write_output(state, io.stdout, Value.opaque(TextKind.ANY, "output of Invoke-Command"),
                                          command=title, span=span)
            return Outcome.of(state, Status.UNKNOWN)
        names = ("InitializationScript", "ScriptBlock", "Expression")
        texts = [t for n in names for t in bound.list(n)]
        if title == "Trace-Command" and bound.has("Command"):
            texts = []
        blocks = [self._script_of(t) for t in texts]
        files = bound.list("FilePath") + bound.list("LiteralPath")
        if files or not blocks or any(b is None for b in blocks):
            for text in files:
                target = self.file_target(text, title == "Start-Job" and bound.has("LiteralPath"), state)
                if target is not None:
                    state = self.ctx.emit(state, Effect(Action.READ, target), command=title, span=span)
            subject = f"{title} " + (files[0].describe() if files else "of a script block that is not known")
            state = self.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, subject, span, command=title)
            return Outcome.of(state, Status.UNKNOWN)
        drop = title in ("Measure-Command", "Start-Job")
        inner = io.with_fd(1, NullSink()) if drop else io
        outcome = self._sequence_scripts([b for b in blocks if b is not None], state, inner)
        after = outcome.after(state, limits)
        if after is None:
            return outcome if title != "Start-Job" else Outcome.of(state, Status.UNKNOWN)
        if title == "Start-Job":
            after = replace(after, vars=state.vars, cwd=state.cwd, dirstack=state.dirstack)
        elif title == "Invoke-Command" and bound.switch("NoNewScope") is not True:
            after = replace(after, vars=state.vars, functions=state.functions)
        if drop:
            what = "a time span" if title == "Measure-Command" else "a job"
            after = self.ctx.write_output(after, io.stdout, Value.opaque(TextKind.NONEMPTY, what),
                                          command=title, span=span)
        return Outcome.of(after, Status.UNKNOWN if title == "Start-Job" else after.status)

    def _foreach_object(self, begin, process, end, state: State, io: Io, piped: Value | None,
                        item: Item | None = None) -> Outcome:
        """Begin blocks, the process blocks once per input object, end blocks;
        all in the caller's scope."""
        limits = self.ctx.limits
        outcome = self._sequence_scripts(begin, state, io)
        after = outcome.after(state, limits)
        jumps = list(outcome.jumps)
        if after is None:
            return Outcome.unreachable(tuple(jumps))
        ran = self._per_input(process, after, io, piped, bound=None, item=item)
        jumps.extend(ran.jumps)
        after = ran.after(after, limits)
        if after is None:
            return Outcome.unreachable(tuple(jumps))
        final = self._sequence_scripts(end, after, io)
        return Outcome(final.ok, final.fail, (*jumps, *final.jumps))

    def _sequence_scripts(self, scripts, state: State, io: Io) -> Outcome:
        outcome = Outcome.of(state, state.status)
        jumps: list[Jump] = []
        current: State | None = state
        for script in scripts:
            if current is None:
                break
            outcome = self._run_script(script, current, io)
            jumps.extend(outcome.jumps)
            current = outcome.after(current, self.ctx.limits)
        return Outcome(outcome.ok, outcome.fail, tuple(jumps)) if current is not None else Outcome.unreachable(tuple(jumps))

    def _per_input(self, scripts, state: State, io: Io, piped: Value | None, bound, item: Item | None = None
                   ) -> Outcome:
        """Run ``scripts`` once per input object: once with $null when there
        is no pipeline input, at least once for known non-empty input, else
        any number of times."""
        if not scripts:
            return Outcome.of(state, state.status)
        current = piped if piped is not None else EMPTY_VALUE
        elements = tuple(Value.of(t) for t in item) if isinstance(item, tuple) else None
        if item is not None and not isinstance(item, tuple):
            current = Value.of(item)

        def once(s: State, jumps: list[Jump]) -> State | None:
            entry = s.assign("_", current, elements=elements).assign("psitem", current, elements=elements)
            return loop_continue(self.ctx, self._sequence_scripts(scripts, entry, io), jumps, entry=entry)

        if piped is None:
            jumps: list[Jump] = []
            after = once(state, jumps)
            return Outcome(after, None, tuple(jumps)) if after is not None else Outcome.unreachable(tuple(jumps))

        def iteration(s: State) -> tuple[State | None, State | None, list[Jump]]:
            jumps: list[Jump] = []
            return once(s, jumps), s, jumps

        start = state
        first_jumps: list[Jump] = []
        if all(t.known for t in piped):
            following = once(state, first_jumps)
            if following is None:
                return Outcome.unreachable(tuple(first_jumps))
            start = following
        outcome = fixpoint(self.ctx, start, iteration)
        return Outcome(outcome.ok, outcome.fail, (*first_jumps, *outcome.jumps))

    def _run_script(self, script: ast.ScriptBlock, state: State, io: Io) -> Outcome:
        outcome = Outcome.of(state, Status.SUCCESS)
        for _, block in script.blocks:
            outcome = self.run(block, outcome.after(state, self.ctx.limits) or state, io)
        jumps = tuple(j for j in outcome.jumps if j.kind is not JumpKind.RETURN)
        returned = [j.state for j in outcome.jumps if j.kind is JumpKind.RETURN]
        ok = join_states_all([s for s in (outcome.ok, *returned) if s is not None], self.ctx.limits)
        return Outcome(ok, outcome.fail, jumps)

    def _script_block(self, block: ast.ScriptBlock, state: State, io: Io, piped: Value | None) -> Outcome:
        if piped is not None:
            state = state.assign("_", piped).assign("psitem", piped)
        return self._run_script(block, state, io)

    def _call_function(self, name: str, body: ast.ScriptBlock, elements: list, state: State, io: Io,
                       piped: Value | None, span: Span) -> Outcome:
        from ..shell.recursion import Frame, endless_effect, recursion
        key = name.casefold()
        arguments = tuple(repr(element) for element in elements) + (repr(piped),)
        found = recursion(self.frames, key, arguments)
        if found is not None and found.endless:
            state = self.ctx.emit(state, endless_effect(name, found.forks), command=name, span=found.start.span)
            return Outcome.of(state, Status.UNKNOWN)
        if found is not None and found.repeated:
            return Outcome.of(state, Status.UNKNOWN)       # the running call already shows what it does
        if self.ctx.depth >= self.ctx.limits.depth:
            state = self.ctx.unknown(state, UnknownReason.BUDGET_EXCEEDED, f"function {name} nesting", span)
            return Outcome.of(state, Status.UNKNOWN)
        params = body.parameters or _param_block(body)
        caller = state
        state = self._bind(params, elements, state, io)
        self.ctx.depth += 1
        self.frames.append(Frame(key, always_called(body), arguments, span))
        try:
            outcome = self._script_block(body, state, io, piped)
        finally:
            self.frames.pop()
            self.ctx.depth -= 1
        return self._child_scope(outcome, caller, body)

    def _bind(self, params, elements: list, state: State, io: Io) -> State:
        """The parameters of a function or a script, from the caller's
        arguments: by name (a unique prefix), then by position; the rest is $args."""
        names = [p.name.casefold() for p in params]
        switches = {p.name.casefold() for p in params
                    if any(t.name.casefold().removeprefix("system.management.automation.") in ("switch", "switchparameter")
                           for t in p.types)}
        positional: list = []
        named: dict[str, Item] = {}
        index = 0
        while index < len(elements):
            element = elements[index]
            index += 1
            if element[0] == "param":
                lowered = element[1].casefold()
                found = [n for n in names if n == lowered] or [n for n in names if n.startswith(lowered)]
                if len(found) != 1:
                    positional.append(Text.literal(element[3]))
                    continue
                if element[2] is not None:
                    named[found[0]] = element[2]
                elif found[0] in switches:
                    named[found[0]] = TRUE     # a [switch] never takes the next word
                elif index < len(elements) and elements[index][0] == "arg":
                    named[found[0]] = elements[index][1]
                    index += 1
                else:
                    named[found[0]] = TRUE     # a [switch] parameter
            elif element[0] == "arg":
                positional.append(element[1])
        for parameter in params:
            pname = parameter.name.casefold()
            value = named.pop(pname, None)
            if value is None and positional:
                value = positional.pop(0)
            if value is not None:
                state = state.assign(pname, Value.of(stringify(value)))
            elif parameter.default is not None:
                alts, state = self.eval(parameter.default, state, io)
                state = state.assign(pname, Value([stringify(i) for i, _ in alts], self.ctx.limits, pname))
            else:
                state = state.assign(pname, EMPTY_VALUE)
        args = tuple(Value.of(stringify(p)) for p in positional)
        return state.assign("args", args[0] if args else EMPTY_VALUE, elements=args)

    # Scripts ------------------------------------------------------------------------------
    def _script_file(self, name: str, path: ResolvedPath, args: list[Arg], state: State, io: Io, span: Span, *,
                     dot: bool, elements: list | None = None) -> Outcome | None:
        """Run a script by its path when its content can be read: a .ps1 in
        this session (dot-sourced, or in a child scope), a batch file in a
        child cmd, a #! script on POSIX. None: not a script."""
        assert self.nested is not None
        language = windows_language(name)
        if language is None and self.ctx.style is PathStyle.POSIX:
            facts = self.ctx.program_facts(state, ProgramTarget(name, path))
            if facts.binary is not False:
                return None
            code, _ = self.ctx.read_code(path, state)
            language = posix_language(code) if code is not None else None
            if code is not None and language is None:
                return self._code_unavailable(name, path.describe(), state, io, span)
        if language is None:
            return None
        code, missing = self.ctx.read_code(path, state)
        if missing:
            return None          # execution.missing reports it
        if code is None:
            return self._code_unavailable(name, path.describe(), state, io, span)
        values = tuple(Value.opaque(TextKind.ANY, "argument") if a.spread else Value.of(a.text) for a in args)
        if language == "cmd":
            return self.nested("cmd", code, state, io, span, lowered=True,
                               batch=(Value.of(Text.literal(path.describe())), *values))
        if language == "bash":
            return self.nested("bash", code, state, io, span, lowered=True, positional=values)
        return self._ps1(code, values, state, io, span, dot=dot, elements=elements)

    def _ps1(self, code: str, args: tuple[Value, ...], state: State, io: Io, span: Span, *, dot: bool,
             elements: list | None = None) -> Outcome:
        """A PowerShell script in this session: ``exit`` and ``return`` end the
        script; without dot-sourcing its variables and functions stay in its
        own scope, while $env: and the location come back."""
        if self.ctx.depth >= self.ctx.limits.depth or self.parser is None:
            state = self.ctx.unknown(state, UnknownReason.BUDGET_EXCEEDED, "script nesting", span)
            return Outcome.of(state, Status.UNKNOWN)
        from ..shell.runtime import Diagnostic
        caller = state
        state = state.assign("args", args[0] if args else EMPTY_VALUE, elements=args)
        self.ctx.depth += 1
        try:
            with self.ctx.lowered(span):
                parsed = self.parser.parse(code)
                for error in parsed.errors:
                    self.ctx.diagnostics.append(Diagnostic(
                        UnknownReason.SYNTAX_ERROR if error.error else UnknownReason.UNSUPPORTED_SYNTAX,
                        error.description, self.ctx.anchor))
                declared = _script_parameters(parsed.root)
                if declared is not None:
                    # param(...) binds the caller's arguments by name and position.
                    state = self._bind(declared, elements if elements is not None else
                                       [("arg", v.single if v.single is not None else
                                                   Text.opaque(TextKind.ANY, "an argument")) for v in args], state, io)
                outcome = self.run(parsed.root, state, io)
        finally:
            self.ctx.depth -= 1
        ends = [Outcome.of(j.state, j.status) for j in outcome.jumps
                if j.kind in (JumpKind.EXIT, JumpKind.RETURN)]
        kept = tuple(j for j in outcome.jumps if j.kind not in (JumpKind.EXIT, JumpKind.RETURN))
        outcome = join_outcomes([Outcome(outcome.ok, outcome.fail, kept), *ends], self.ctx.limits)
        return outcome if dot else self._child_scope(outcome, caller, parsed.root)

    def _code_unavailable(self, name: str, subject: str, state: State, io: Io, span: Span, *,
                          code: Value | None = None) -> Outcome:
        state = self.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE, subject, span, command=name, code=code)
        tags = self.ctx.taint(code, state) if code is not None else frozenset()
        state = self.ctx.write_output(state, io.stdout, opaque_output(name).tagged(tags), command=name, span=span)
        return Outcome.of(state, Status.UNKNOWN)

    # Native programs ----------------------------------------------------------------------
    def _native(self, name: str, elements: list, state: State, io: Io, span: Span, *,
                path: ResolvedPath | None = None, written: str | None = None, dynamic: str | None = None,
                site_certain: bool = False, dot: bool = False, piped: Value | None = None) -> Outcome:
        """Run a program: ``name`` as written, or (with ``path``) the file
        name of a program whose path has unknown parts."""
        args = _element_args(elements)
        base = name.replace("\\", "/").rsplit("/", 1)[-1]
        if path is None and any(c in name for c in self.ctx.style.separators):
            path = self.ctx.resolve(Text.literal(name), state)
        written = written or name
        lowered = base.casefold().removesuffix(".exe")
        if lowered == "cmd" and self.nested is not None:
            lines = _cmd_command_lines(args)
            line = lines[0] if lines else None
            if line is not None:
                from ..cmd.arguments import cmd_invocation
                invocation = cmd_invocation(line)
                if invocation.command is not None:
                    state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget("cmd", None, True, tuple(args))),
                                          command="cmd", span=span)
                    commands = list(dict.fromkeys(c for c in (cmd_invocation(x).command for x in lines) if c is not None))
                    if len(commands) == 1:
                        return self.nested("cmd", commands[0], state, io, span)
                    # PowerShell 7 and Windows PowerShell build different command lines: either may run.
                    return join_outcomes([self.nested("cmd", c, state.possible(), io, span) for c in commands],
                                         self.ctx.limits)
                code = _piped_code(piped)
                if code is not None and not invocation.unknown:
                    # Get-Content x.cmd | cmd: cmd reads its input as lines typed at a prompt.
                    state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget("cmd", None, True, tuple(args))),
                                          command="cmd", span=span)
                    return self.nested("cmd", code, state, io, span, lowered=True)
        if lowered in ("powershell", "pwsh") and self.nested is not None:
            script = powershell_file(args)
            source = _powershell_command(args)
            reads_input = script is not None and script.known == "-" or \
                source is not None and source.strip() == "-" or not args and piped is not None
            code = _piped_code(piped) if reads_input else None
            if code is not None:
                # -File -, -Command -, or no arguments with input: the code is the input.
                state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(lowered, None, True, tuple(args))),
                                      command=lowered, span=span)
                return self.nested("pwsh", code, state, io, span, lowered=True)
            if script is not None and script.known == "-":
                return self._code_unavailable(lowered, f"{lowered} reading its input", state, io, span, code=piped)
            if script is not None:
                state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(lowered, None, True, tuple(args))),
                                      command=lowered, span=span)
                target = self.ctx.file_target(script, state)
                state = self.ctx.emit(state, Effect(Action.READ, target), command=lowered, span=span)
                state = self.ctx.emit(state, Effect(Action.EXECUTE, target), command=lowered, span=span)
                code, missing = self.ctx.read_code(getattr(target, "path", None), state)
                if missing:
                    message = Value.literal(f"{lowered}: The argument '{script.describe()}' to the -File parameter "
                                            "does not exist.\n")
                    state = self.ctx.write_output(state, io.stderr, message, command=lowered, span=span,
                                                  stream=Stream.STDERR)
                    return Outcome.of(state, Status.FAILURE)
                if code is None:
                    return self._code_unavailable(lowered, target.describe(), state, io, span)
                return self.nested("pwsh", code, state, io, span, lowered=True)
            source = _powershell_command(args)
            if source is not None and source.strip() == "-":
                # -Command -: the code comes from the input.
                return self._code_unavailable(lowered, f"{lowered} reading its input", state, io, span, code=piped)
            if source is not None:
                state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(lowered, None, True, tuple(args))),
                                      command=lowered, span=span)
                return self.nested("pwsh", source, state, io, span)
        model = self.registry.get(lowered, "windows") if self.windows else self.registry.get(base)
        shell = lowered in ("cmd", "powershell", "pwsh") and self.nested is not None
        state = self.ctx.emit(state, Effect(Action.EXECUTE, ProgramTarget(base, path, model is not None or shell,
                                                                         tuple(args), written=written,
                                                                         dynamic=dynamic, site_certain=site_certain)),
                              command=base, span=span)
        if model is None and path is not None and self.nested is not None:
            ran = self._script_file(base, path, args, state, io, span, dot=dot, elements=elements)
            if ran is not None:
                return ran
        if model is None:
            # A shell whose code cannot be read is known; what it runs is not.
            # A shell's code: its arguments (powershell -c (irm URI)) or its input.
            texts = [a.text for a in args] + (list(piped) if piped is not None else [])
            code = Value(texts, self.ctx.limits) if shell and texts else None
            state = self.ctx.unknown(state, UnknownReason.CODE_UNAVAILABLE if shell else UnknownReason.UNMODELED_COMMAND,
                                     base, span, command=base, code=code)
            tags = self.ctx.inherited(state, piped, args)
            state = self.ctx.write_output(state, io.stdout, opaque_output(base).tagged(tags), command=base, span=span)
            return Outcome.of(state, Status.UNKNOWN)
        cwd = state.cwd.single
        if cwd is None:
            return Outcome.of(self.ctx.unknown(state, UnknownReason.UNSUPPORTED_SYNTAX, "several locations", span),
                              Status.UNKNOWN)
        # Pipeline input reaches a program as text, one line per object.
        stdin = piped.concat(Value.literal("\n"), self.ctx.limits) if piped is not None else \
            Value.opaque(TextKind.ANY, "pipeline input")
        # Windows: models see the name the registry matched (psql.exe, PSQL -> psql), as from cmd.
        call = NativeCall(lowered if self.windows else base, tuple(args), stdin, cwd,
                          {k[4:]: v.value for k, v in state.vars.items() if k.startswith("env:")},
                          self.ctx.fs(state), _PathTools(self.ctx, state), self.ctx.limits, piped=piped is not None)
        result = self.ctx.taint_result(call, run_model(model, call), state)
        for effect in result.effects:
            state = self.ctx.emit(state, effect, command=base, span=span)
        state = run_handed_code(self.ctx, self.nested, result.runs, state, base, span)
        if result.then is not None:
            state = self.ctx.write_output(state, io.stderr, result.stderr, command=base, span=span,
                                          stream=Stream.STDERR)
            return run_in_place(self.ctx, self.nested, result.then, state, io, base, span)
        state = self.ctx.write_output(state, io.stdout, result.stdout, command=base, span=span)
        state = self.ctx.write_output(state, io.stderr, result.stderr, command=base, span=span, stream=Stream.STDERR)
        return Outcome.of(state, result.status)

    # Paths --------------------------------------------------------------------------------
    def path_text(self, text: Text, literal: bool, state: State) -> Text | None:
        """A provider path as a filesystem path; None for another provider."""
        known_start = "".join(text.iter_known_prefix())
        drive = _DRIVE.match(known_start)
        if drive and drive.group(1).casefold() not in _FILESYSTEM_DRIVES:
            return None
        if drive:
            text = Text.literal(known_start[drive.end():].lstrip(":")) + _drop(text, len(known_start))
        segments: list = []
        for index, segment in enumerate(text.segments):
            if isinstance(segment, str):
                if index == 0 and (segment == "~" or segment.startswith(("~/", "~\\"))):
                    home = state.var(self.key("HOME"))
                    home_text = home.value.single if home is not None else None
                    segments.extend((home_text or Text.opaque(TextKind.NONEMPTY, "$HOME")).segments)
                    segment = segment[1:]
                if not self.windows:
                    segment = segment.replace("\\", "/")
                if not literal and index == 0 and self.windows and segment[:4].replace("/", "\\") in ("\\\\?\\",
                                                                                                    "\\\\.\\"):
                    # \\?\C:\x: the ? of the prefix is not a wildcard.
                    segments.append(segment[:4])
                    segment = segment[4:]
                if literal:
                    segments.append(segment)
                else:
                    # A backtick escapes a wildcard character: file`[1`].txt.
                    for piece in re.split(r"(`.)", segment):
                        if len(piece) == 2 and piece[0] == "`":
                            segments.append(piece[1])
                        elif piece:
                            segments.extend(Text.pattern(piece).segments)
            else:
                segments.append(segment)
        return Text(segments)

    def file_target(self, text: Text, literal: bool, state: State) -> Target | None:
        converted = self.path_text(text, literal, state)
        if converted is None:
            return None
        return self.ctx.file_target(converted, state)

    # Expressions --------------------------------------------------------------------------
    def eval(self, expression, state: State, io: Io) -> tuple[list[Alt], State]:
        """The values an expression may have, each with the variable values
        it was computed from."""
        limits = self.ctx.limits
        if isinstance(expression, ast.StringLiteral):
            return [(Text.literal(expression.value), NO_BINDINGS)], state
        if isinstance(expression, ast.Number):
            return [(Text.literal(expression.text), NO_BINDINGS)], state
        if isinstance(expression, ast.Variable):
            return self._variable(expression, state), state
        if isinstance(expression, ast.ExpandableString):
            options: list[list[Alt]] = []
            for part in expression.parts:
                if isinstance(part, str):
                    options.append([(Text.literal(part), NO_BINDINGS)])
                else:
                    alts, state = self.eval(part, state, io)
                    options.append([(stringify(i), b) for i, b in alts])
            return self._concat(options), state
        if isinstance(expression, ast.Concatenation):
            options = []
            for part in expression.parts:
                alts, state = self.eval(part, state, io)
                options.append([(stringify(i), b) for i, b in alts])
            return self._concat(options), state
        if isinstance(expression, ast.ArrayLiteral):
            options = []
            for part in expression.items:
                alts, state = self.eval(part, state, io)
                options.append(alts)
            combos = product(options, limits.invocations)
            if combos is None:
                return [(Text.opaque(TextKind.ANY, "array"), NO_BINDINGS)], state
            out: list[Alt] = []
            for parts, bindings in combos:
                flat: list[Text] = []
                for part in parts:
                    flat.extend(items(part))
                out.append((tuple(flat), bindings))
            return out, state
        if isinstance(expression, (ast.Paren, ast.SubExpression)):
            body = expression.body
            inner = _single_expression(body) if isinstance(expression, ast.Paren) else \
                (_single_expression(body.statements[0]) if len(body.statements) == 1 else None)
            if inner is not None:
                return self.eval(inner, state, io)
            if isinstance(expression, ast.Paren) and isinstance(body, ast.Assignment):
                outcome = self.run(body, state, io)
                state = outcome.after(state, limits) or state
                target = body.target
                if isinstance(target, ast.Variable):
                    return self._variable(target, state), state
                return [(Text.opaque(TextKind.ANY, "assignment"), NO_BINDINGS)], state
            output, state = self.capture(body, state, io)
            texts = list(output)
            if len(texts) == 1:
                return [(texts[0], NO_BINDINGS)], state
            return [(t, NO_BINDINGS) for t in texts], state
        if isinstance(expression, ast.Unary):
            operator = expression.operator.casefold()
            if operator in ("-not", "!"):
                truths, state = self._truths(expression.operand, state, io)
                return [(boolean(not t) if t is not None else _unknown_bool(), b) for t, b in truths], state
            if operator == ",":
                alts, state = self.eval(expression.operand, state, io)
                return [(tuple(items(i)), b) for i, b in alts], state
            if operator == "-join":
                alts, state = self.eval(expression.operand, state, io)
                return self._joined([(Text.literal(""), NO_BINDINGS)], alts), state
            _, state = self.eval(expression.operand, state, io)
            return [(Text.opaque(TextKind.ANY, operator + " expression"), NO_BINDINGS)], state
        if isinstance(expression, ast.Binary):
            operator = expression.operator.casefold()
            if operator in ("-and", "-or", "-eq", "-ne", "-ieq", "-ine", "-ceq", "-cne"):
                truths, state = self._truths(expression, state, io)
                return [(boolean(t) if t is not None else _unknown_bool(), b) for t, b in truths], state
            kind = self.type_of(expression.left, state) if operator == "+" else None
            left, state = self.eval(expression.left, state, io)
            right, state = self.eval(expression.right, state, io)
            if operator == "+":
                out = []
                for (a, b1) in left:
                    for (c, b2) in right:
                        merged = merge(b1, b2)
                        if merged is None:
                            continue
                        if isinstance(a, tuple):
                            out.append(((*a, *items(c)), merged))
                        else:
                            out.extend((t, merged) for t in _plus(a, c, kind))
                out = list(dict.fromkeys(out))
                if len(out) > self.ctx.limits.possible_values:
                    out = [(widen([stringify(t) for t, _ in out], "too many combinations"), NO_BINDINGS)]
                return out or [(Text.opaque(TextKind.ANY, "sum"), NO_BINDINGS)], state
            if operator == "-f":
                return self._format(left, right, state), state
            if operator == "-join":
                return self._joined(right, left), state
            return [(Text.opaque(TextKind.ANY, f"{operator} expression"), NO_BINDINGS)], state
        if isinstance(expression, ast.Ternary):
            truths, state = self._truths(expression.condition, state, io)
            out = []
            for t, bindings in truths:
                branch = narrow(state, bindings)
                if t is not False:
                    alts, _ = self.eval(expression.then, branch, io)
                    out.extend((i, merge(bindings, b) or bindings) for i, b in alts)
                if t is not True:
                    alts, _ = self.eval(expression.otherwise, branch, io)
                    out.extend((i, merge(bindings, b) or bindings) for i, b in alts)
            return out, state
        if isinstance(expression, ast.Cast):
            alternatives, state = self.eval(expression.operand, state, io)
            if expression.type.name.casefold().removeprefix("system.") == "char":
                operand = _single_expression(expression.operand) \
                    if not isinstance(expression.operand, ast.Expression.__args__) else expression.operand
                number = operand.value if isinstance(operand, ast.Number) else None
                numeric = number is not None or self.type_of(expression.operand, state) == "number"
                alternatives = [(_char(item, number, numeric), bindings) for item, bindings in alternatives]
            return alternatives, state
        if isinstance(expression, ast.Member) and not expression.static and isinstance(expression.name, ast.StringLiteral) \
                and expression.name.value.casefold() in ("path", "fullname", "providerpath"):
            return self.eval(expression.target, state, io)
        if isinstance(expression, ast.ScriptBlock):
            origin = f"script block #{id(expression)}"
            self._blocks[origin] = expression
            return [(Text.opaque(TextKind.NONEMPTY, origin), NO_BINDINGS)], state
        if isinstance(expression, ast.Hashtable):
            # Values run now; script blocks among them are kept for
            # calculated properties.
            origin = f"hashtable #{len(self._hashtables)}"
            blocks = []
            entries = []
            for entry in expression.entries:
                keys, state = self.eval(entry.key, state, io)
                inner = _single_expression(entry.value)
                if isinstance(inner, ast.ScriptBlock):
                    blocks.append(inner)
                    continue
                value, state = self.value_of(entry.value, state, io)
                if len(keys) == 1:
                    entries.append((keys[0][0], value.single if value.single is not None else
                                    Text.opaque(TextKind.ANY, "a value with several alternatives")))
            self._hashtables[origin] = tuple(blocks)
            self._entries[origin] = tuple(entries)
            return [(Text.opaque(TextKind.NONEMPTY, origin), NO_BINDINGS)], state
        if isinstance(expression, ast.Invoke) and expression.static and isinstance(expression.target, ast.TypeName) \
                and isinstance(expression.name, ast.StringLiteral):
            method = expression.name.value.casefold()
            if expression.target.name.casefold() in ("string", "system.string") and \
                    method in ("isnullorempty", "isnullorwhitespace"):
                truths, state = self._truths(expression, state, io)
                return [(boolean(t) if t is not None else _unknown_bool(), b) for t, b in truths], state
            arguments: list[list[Alt]] = []
            for argument in expression.arguments:
                alts, state = self.eval(argument, state, io)
                arguments.append(alts)
            if expression.target.name.casefold() in ("string", "system.string") and method in ("concat", "join") \
                    and arguments:
                if method == "concat":
                    return self._concat(arguments), state
                # Join(separator, array) or Join(separator, a, b, ...)
                separator, rest = arguments[0], arguments[1:]
                operands = rest[0] if len(rest) == 1 else \
                    [(tuple(parts), b) for parts, b in product(rest, self.ctx.limits.invocations) or []]
                return self._joined(separator, operands), state
            return self._dotnet(expression, method, arguments, state)
        if isinstance(expression, ast.Invoke) and not expression.static and \
                isinstance(expression.name, ast.StringLiteral) and \
                len(expression.arguments) in _INSTANCE_METHODS.get(expression.name.value.casefold(), ()):
            objects, state = self.eval(expression.target, state, io)
            arguments = []
            for argument in expression.arguments:
                alts, state = self.eval(argument, state, io)
                arguments.append(alts)
            return self._instance_method(expression, objects, arguments, state)
        if isinstance(expression, (ast.Member, ast.Invoke, ast.Index)):
            _, state = self.eval(expression.target, state, io)
            if isinstance(expression, ast.Invoke):
                for argument in expression.arguments:
                    _, state = self.eval(argument, state, io)
        description = type(expression).__name__.casefold()
        return [(Text.opaque(TextKind.ANY, f"value of {description}"), NO_BINDINGS)], state

    def _set_environment_variable(self, expression: ast.Invoke, arguments: list[list[Alt]], state: State) -> State:
        """[Environment]::SetEnvironmentVariable(NAME, VALUE[, TARGET]): for the
        process (environment.variable-changed, and $env:NAME later), or kept for
        the user or the computer (environment.variable-persisted). An empty or
        $null value removes the variable."""
        command = f"[{expression.target.name}]::{expression.name.value}"   # type: ignore[union-attr]
        scope: str | None = None
        if len(arguments) >= 3:
            node = expression.arguments[2]
            word = node.name.value if isinstance(node, ast.Member) and isinstance(node.name, ast.StringLiteral) \
                else None
            if word is None and len(arguments[2]) == 1:
                word = stringify(arguments[2][0][0]).known
            scope = {"process": None, "0": None, "user": "User", "1": "User", "machine": "Machine",
                     "2": "Machine"}.get((word or "").casefold().strip(), "User or Machine")
        for (name_value, value), _ in product(arguments[:2], self.ctx.limits.invocations) or []:
            name = stringify(name_value).known
            text = stringify(value)
            if name is None:
                state = self.ctx.unknown(state, UnknownReason.UNSUPPORTED_ARGUMENTS, f"{command}: unknown name",
                                         expression.span)
                continue
            action = Action.UNSET if text.known == "" else Action.SET
            state = self.ctx.emit(state, Effect(action, VariableTarget(name, True, persisted=scope),
                                                Value.of(text) if action is Action.SET else None),
                                  command=command, span=expression.span)
            if scope is None:
                state = state.assign(self.env_key(name), Value.of(text), exported=True) if action is Action.SET \
                    else state.unset(self.env_key(name))
        return state

    def _dotnet(self, expression: ast.Invoke, method: str, arguments: list[list[Alt]], state: State
                ) -> tuple[list[Alt], State]:
        """Static .NET file APIs: [IO.File]::Delete($p), [IO.Directory]::Delete($p, $true), ..."""
        assert isinstance(expression.target, ast.TypeName)
        type_name = expression.target.name.casefold().removeprefix("system.")
        unknown = [(Text.opaque(TextKind.ANY, f"result of {type_name}::{method}"), NO_BINDINGS)]
        if type_name == "reflection.assembly" and method in ("load", "loadfrom", "loadfile", "unsafeloadfrom"):
            # execution.runtime-code-loading: an assembly's code is not analyzed.
            command = f"[{expression.target.name}]::{expression.name.value}"
            state = self.ctx.emit(state, Effect(Action.CONFIGURE, SystemTarget(
                "PowerShell session", Text.literal(command), "code-loading")), command=command, span=expression.span)
            if method != "load" and arguments:
                for value, _ in arguments[0]:
                    target = self.file_target(stringify(value), True, state)
                    if target is not None:
                        state = self.ctx.emit(state, Effect(Action.READ, target), command=command,
                                              span=expression.span, possible=len(arguments[0]) > 1)
            return unknown, state
        if type_name == "environment" and method == "setenvironmentvariable" and len(arguments) >= 2:
            return [], self._set_environment_variable(expression, arguments, state)     # void: no output
        model = _DOTNET.get((type_name, method))
        if model is None:
            return unknown, state
        action, recursive_argument, paths = model
        combos = product(arguments, self.ctx.limits.invocations) or []
        span = expression.span
        for values, bindings in combos:
            branch_possible = len(combos) > 1
            recursive: bool | None = False
            if recursive_argument is not None:
                recursive = True if action is not Action.DELETE else False
                if recursive_argument < len(values):
                    recursive = truth(stringify(values[recursive_argument]))
                else:
                    recursive = False
            for position, path_action in paths:
                if position >= len(values):
                    continue
                target = self.file_target(stringify(values[position]), True, state)
                if target is None:
                    continue
                clobbers = True
                if (type_name, method) in _OVERWRITE_ARGUMENT:
                    # File.Copy/Move replace an existing file only when told to.
                    index = _OVERWRITE_ARGUMENT[(type_name, method)]
                    clobbers = index is not None and index < len(values) and truth(stringify(values[index])) is True
                effect = Effect(path_action, target, recursive=recursive if path_action is Action.DELETE else False,
                                force=True if path_action is Action.DELETE else False, clobbers=clobbers)
                state = self.ctx.emit(state, effect, command=f"[{expression.target.name}]::{expression.name.value}",
                                      span=span, possible=branch_possible)
        return unknown, state

    def _instance_method(self, expression: ast.Invoke, objects: list[Alt], arguments: list[list[Alt]],
                         state: State) -> tuple[list[Alt], State]:
        """File and process objects: $item.Delete(), (Get-Item x).MoveTo(y),
        $_.CopyTo(y), (Get-Process x).Kill(). An object stands for its path
        (Get-Item, Get-ChildItem, [IO.FileInfo]'x'); any other object is an
        unresolved path."""
        assert isinstance(expression.name, ast.StringLiteral)
        method = expression.name.value.casefold()
        command = f".{expression.name.value}()"
        span = expression.span
        result = [(Text.opaque(TextKind.ANY, f"result of {command}"), NO_BINDINGS)]
        if method == "kill":
            effect = Effect(Action.SIGNAL, ProcessTarget(Text.literal("a process object"), Selection.OTHER, "KILL"))
            return result, self.ctx.emit(state, effect, command=command, span=span)
        combos = product([objects, *arguments], self.ctx.limits.invocations) or []
        for values, _ in combos:
            possible = len(combos) > 1
            source = self._object_target(values[0], state)
            if method == "delete":
                # DirectoryInfo.Delete($true) deletes the tree.
                recursive = truth(stringify(values[1])) if len(values) > 1 else False
                effects = [Effect(Action.DELETE, source, recursive=recursive)] if source is not None else []
            else:
                destination = self.file_target(stringify(values[1]), True, state)
                overwrite = len(values) > 2 and truth(stringify(values[2])) is True
                effects = [Effect(Action.READ, source)] if source is not None else []
                if method == "moveto" and source is not None:
                    effects.append(Effect(Action.DELETE, source, recursive=None))
                if destination is not None:
                    effects.append(Effect(Action.WRITE, destination, clobbers=overwrite))
            for effect in effects:
                state = self.ctx.emit(state, effect, command=command, span=span, possible=possible)
        return result, state

    def _object_target(self, value: Text, state: State) -> Target | None:
        text = stringify(value)
        if text.known is None and not any(isinstance(s, Glob) for s in text.segments):
            return self.ctx.file_target(Text.opaque(TextKind.ANY, "an object's path"), state)
        return self.file_target(text, not any(isinstance(s, Glob) for s in text.segments), state)

    # Types and string building ------------------------------------------------------------
    def type_of(self, expression, state: State) -> str | None:  # type: ignore[no-untyped-def]
        """"number" or "string" when the expression's type is certain: it
        decides what ``+`` does (PowerShell follows the left operand)."""
        expression = _single_expression(expression) if not isinstance(expression, ast.Expression.__args__) \
            else expression
        if isinstance(expression, ast.Number):
            return "number"
        if isinstance(expression, (ast.StringLiteral, ast.ExpandableString, ast.Concatenation)):
            return "string"
        if isinstance(expression, ast.Cast):
            name = expression.type.name.casefold().removeprefix("system.")
            if name in _NUMBER_TYPES:
                return "number"
            # [char] + "x" joins, as a string does.
            return "string" if name in ("string", "char") else None
        if isinstance(expression, ast.Variable):
            if expression.drive:
                return "string" if expression.drive.casefold() == "env" else None
            return self._var_type(self.key(expression.name), state)
        if isinstance(expression, ast.Paren):
            return self.type_of(expression.body, state)
        if isinstance(expression, ast.Binary):
            operator = expression.operator.casefold()
            if operator == "+":
                return self.type_of(expression.left, state)
            if operator in ("-f", "-join", "-replace", "-ireplace", "-creplace"):
                return "string"
            if operator in ("-", "*", "/", "%"):
                return "number" if self.type_of(expression.left, state) == "number" else None
        if isinstance(expression, ast.Unary) and expression.operator.casefold() == "-join":
            return "string"
        return None

    @staticmethod
    def _var_type(key: str, state: State) -> str | None:
        recorded = state.var(_TYPE + key)
        known = recorded.value.known if recorded is not None else None
        return known[0] if known is not None and len(known) == 1 and known[0] != "unknown" else None

    def _add(self, old: Value, value: Value, kind: str | None) -> Value:
        """``$x += value``: a sum, a longer string, or either."""
        return Value([t for a in old for b in value for t in _plus(a, b, kind)], self.ctx.limits, "sum")

    def _joined(self, separator: list[Alt], operands: list[Alt]) -> list[Alt]:
        """``a, b -join sep`` and ``-join (a, b)``: one string per combination."""
        out: list[Alt] = []
        for sep, b1 in separator:
            for operand, b2 in operands:
                merged = merge(b1, b2)
                if merged is None:
                    continue
                parts = list(items(operand)) if isinstance(operand, tuple) else [operand]
                text = EMPTY
                for index, part in enumerate(parts):
                    text = text + (stringify(sep) if index else EMPTY) + stringify(part)
                out.append((text, merged))
        return self._bounded(out, "-join expression")

    def _format(self, template: list[Alt], arguments: list[Alt], state: State) -> list[Alt]:
        """``"{0}{1}" -f $a, $b`` with a known template: one string per combination."""
        out: list[Alt] = []
        for form, b1 in template:
            known = stringify(form).known
            for operand, b2 in arguments:
                merged = merge(b1, b2)
                parts = list(items(operand)) if isinstance(operand, tuple) else [operand]
                text = _apply_format(known, [stringify(p) for p in parts]) if known is not None else None
                if merged is None:
                    continue
                out.append((text if text is not None else Text.opaque(TextKind.ANY, "-f expression"), merged))
        return self._bounded(out, "-f expression")

    def _bounded(self, out: list[Alt], origin: str) -> list[Alt]:
        out = list(dict.fromkeys(out))
        if not out:
            return [(Text.opaque(TextKind.ANY, origin), NO_BINDINGS)]
        if len(out) > self.ctx.limits.possible_values:
            return [(widen([t for t, _ in out], "too many combinations"), NO_BINDINGS)]
        return out

    def _concat(self, options: list[list[Alt]]) -> list[Alt]:
        """One string per combination of the parts' values, bounded like a value."""
        combos = product(options, self.ctx.limits.invocations)
        if combos is None or len(combos) > self.ctx.limits.possible_values:
            texts = [stringify(i) for alts in options for i, _ in alts]
            return [(widen(texts, "too many combinations"), NO_BINDINGS)]
        out = []
        for parts, bindings in combos:
            text = EMPTY
            for part in parts:
                text = text + stringify(part)
            out.append((text, bindings))
        return out

    def _variable(self, variable: ast.Variable, state: State) -> list[Alt]:
        name = variable.name
        lowered = name.casefold()
        limits = self.ctx.limits
        if variable.drive:
            if variable.drive.casefold() != "env":
                return [(Text.opaque(TextKind.ANY, f"${variable.drive}:{name}"), NO_BINDINGS)]
            key = self.env_key(name)
        else:
            if lowered == "true":
                return [(TRUE, NO_BINDINGS)]
            if lowered == "false":
                return [(FALSE, NO_BINDINGS)]
            if lowered == "null":
                return [(EMPTY, NO_BINDINGS)]
            if lowered == "?":
                status = state.status
                return [(boolean(status is Status.SUCCESS) if status is not Status.UNKNOWN else _unknown_bool(),
                         NO_BINDINGS)]
            if lowered == "pwd":
                return [(t, NO_BINDINGS) for t in state.cwd]
            key = self.key(name)
        var = state.var(key)
        if var is None:
            var = unknown_var(key, environment=key.startswith("env:"))
        if var.elements is not None and len(var.elements) != 1:
            return [(tuple(e.single or Text.opaque(TextKind.ANY, "element") for e in var.elements), NO_BINDINGS)]
        return [(t, b) for t, b in variable_alternatives(key, var.value, limits)]


# Helpers --------------------------------------------------------------------------------

# (type, method) -> (action, index of the "recursive" argument, [(argument index, action)])
# Instance methods of file and process objects, by the argument counts that
# tell them from string methods ("text".CopyTo(0, chars, 0, 4)).
_INSTANCE_METHODS: dict[str, tuple[int, ...]] = {"delete": (0, 1), "moveto": (1, 2), "copyto": (1, 2), "kill": (0, 1)}

_DOTNET: dict[tuple[str, str], tuple[Action, int | None, list[tuple[int, Action]]]] = {
    ("io.file", "delete"): (Action.DELETE, None, [(0, Action.DELETE)]),
    ("io.directory", "delete"): (Action.DELETE, 1, [(0, Action.DELETE)]),
    ("io.file", "writealltext"): (Action.WRITE, None, [(0, Action.WRITE)]),
    ("io.file", "writealllines"): (Action.WRITE, None, [(0, Action.WRITE)]),
    ("io.file", "writeallbytes"): (Action.WRITE, None, [(0, Action.WRITE)]),
    ("io.file", "appendalltext"): (Action.APPEND, None, [(0, Action.APPEND)]),
    ("io.file", "appendalllines"): (Action.APPEND, None, [(0, Action.APPEND)]),
    ("io.file", "create"): (Action.WRITE, None, [(0, Action.WRITE)]),
    ("io.file", "readalltext"): (Action.READ, None, [(0, Action.READ)]),
    ("io.file", "readalllines"): (Action.READ, None, [(0, Action.READ)]),
    ("io.file", "readallbytes"): (Action.READ, None, [(0, Action.READ)]),
    ("io.file", "copy"): (Action.WRITE, None, [(0, Action.READ), (1, Action.WRITE)]),
    ("io.file", "move"): (Action.DELETE, None, [(0, Action.DELETE), (1, Action.WRITE)]),
    ("io.directory", "move"): (Action.DELETE, None, [(0, Action.DELETE), (1, Action.WRITE)]),
    ("io.directory", "createdirectory"): (Action.CREATE, None, [(0, Action.CREATE)]),
    ("io.directory", "getfiles"): (Action.LIST, None, [(0, Action.LIST)]),
    ("io.directory", "getdirectories"): (Action.LIST, None, [(0, Action.LIST)]),
    ("io.directory", "enumeratefiles"): (Action.LIST, None, [(0, Action.LIST)]),
}


def _dynamic_name(name) -> str | None:
    """How the source writes a command name whose file name comes from an
    expression (``& $cmd``, ``& "$tool"``); None for a literal name and
    for ``& "$dir\\tool.exe"``."""
    if isinstance(name, ast.StringLiteral):
        return None
    if isinstance(name, ast.ExpandableString):
        for part in reversed(name.parts):
            if isinstance(part, str):
                if "/" in part or "\\" in part:
                    return None
                continue
            return "".join(p if isinstance(p, str) else _expression_text(p) for p in name.parts)
        return None
    return _expression_text(name)


def _expression_text(expression) -> str:
    if isinstance(expression, ast.Variable):
        return "$" + (f"{expression.drive}:" if expression.drive else "") + expression.name
    return "$(...)"


def _element_args(elements: list) -> list[Arg]:
    """A command's evaluated elements as the words a native program gets."""
    args: list[Arg] = []
    for element in elements:
        if element[0] == "param":
            text = Text.literal(element[3])
            if element[2] is not None:              # -Name:value is one word
                args.append(Arg(text + stringify(element[2])))
            else:
                args.append(Arg(text))
        elif element[0] == "arg":
            args.extend(Arg(plain(t)) for t in items(element[1]))
        elif element[0] == "splat":
            args.append(Arg(Text.opaque(TextKind.ANY, "@" + element[1]), spread=True))
        elif element[0] == "end":
            # "--" ends PowerShell's own parameters only: a native program gets it (about_Parsing, 7.x).
            args.append(Arg(Text.literal("--")))
    return args


# The argument that lets a copy or move replace an existing file (None: never).
_OVERWRITE_ARGUMENT: dict[tuple[str, str], int | None] = {
    ("io.file", "copy"): 2, ("io.file", "move"): 2, ("io.directory", "move"): None,
}


def _scoped_names(node) -> set[str]:
    """Variables assigned with $global: or $script: anywhere in ``node``."""
    import dataclasses
    names: set[str] = set()
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Assignment) and isinstance(current.target, ast.Variable) and \
                current.target.scope in (ast.Scope.GLOBAL, ast.Scope.SCRIPT):
            names.add(current.target.name.casefold())
        if isinstance(current, tuple):
            stack.extend(current)
        elif dataclasses.is_dataclass(current):
            stack.extend(getattr(current, f.name) for f in dataclasses.fields(current))
    return names


_ALWAYS: dict[int, tuple[ast.ScriptBlock, dict[str, bool]]] = {}


def always_called(body: ast.ScriptBlock) -> dict[str, bool]:
    """The commands a function body runs on every path, by case-folded
    name. A PowerShell pipeline runs in one process, so none starts one.
    if/switch branches, while/for/foreach bodies and the right side of &&
    and || may not run; a do loop's body and a try body do; nothing runs
    after return, exit or throw."""
    cached = _ALWAYS.get(id(body))
    if cached is not None and cached[0] is body:
        return cached[1]
    found: dict[str, bool] = {}
    for _, block in body.blocks:
        _always(block, found)
    if len(_ALWAYS) > 4096:
        _ALWAYS.clear()
    _ALWAYS[id(body)] = (body, found)
    return found


def _always(node, found: dict[str, bool]) -> bool:  # type: ignore[no-untyped-def]
    """Add the calls ``node`` always makes; False when nothing after it runs."""
    if isinstance(node, ast.Block):
        return all(_always(statement, found) for statement in node.statements)
    if isinstance(node, ast.Pipeline):
        for element in node.elements:
            if isinstance(element, ast.Command) and isinstance(element.name, ast.StringLiteral):
                found.setdefault(element.name.value.casefold(), False)
        return True
    if isinstance(node, ast.Chain):
        _always(node.left, found)
        return True
    if isinstance(node, ast.Assignment):
        return _always(node.value, found)
    if isinstance(node, ast.If):
        _always(node.clauses[0][0], found)
        return True
    if isinstance(node, ast.DoLoop):
        return _always(node.body, found)
    if isinstance(node, ast.While):
        _always(node.condition, found)
        return True
    if isinstance(node, ast.Try):
        return _always(node.body, found)
    if isinstance(node, ast.Flow):
        if node.value is not None:
            _always(node.value, found)
        return node.kind not in (ast.FlowKind.RETURN, ast.FlowKind.EXIT, ast.FlowKind.THROW)
    return True


def _script_parameters(root: ast.Block) -> tuple | None:
    """The parameters a script declares: its first statement, after
    attributes such as [CmdletBinding()], is param(...)."""
    for statement in root.statements:
        if isinstance(statement, ast.ParamBlock):
            return statement.parameters
        if _single_expression(statement) is not None and isinstance(_single_expression(statement), ast.TypeName):
            continue
        return None
    return None


def _param_block(body: ast.ScriptBlock) -> tuple:
    return ()

def _single_expression(statement):
    if isinstance(statement, ast.Pipeline) and len(statement.elements) == 1 and \
            isinstance(statement.elements[0], ast.CommandExpression) and not statement.elements[0].redirects:
        return statement.elements[0].expression
    return None


def _single_command(statement) -> ast.Command | None:
    if isinstance(statement, ast.Pipeline) and len(statement.elements) == 1 and \
            isinstance(statement.elements[0], ast.Command):
        return statement.elements[0]
    return None


def _command_name(command: ast.Command) -> str | None:
    name = command.name
    return name.value.casefold() if isinstance(name, ast.StringLiteral) else None


def _drop(text: Text, count: int) -> Text:
    segments = list(text.segments)
    while count and segments and isinstance(segments[0], str):
        head = segments.pop(0)
        if len(head) > count:
            segments.insert(0, head[count:])
            count = 0
        else:
            count -= len(head)
    return Text(segments)


def _unknown_bool() -> Text:
    return Text.opaque(TextKind.SAFE, "True or False")


def _item_truth(item: Item) -> bool | None:
    if isinstance(item, tuple):
        if not item:
            return False
        return True if len(item) > 1 else truth(item[0])
    return truth(item)


def _value_truth(value: Value) -> bool | None:
    truths = {truth(t) for t in value}
    return truths.pop() if len(truths) == 1 else None


def _and(a: bool | None, b: bool | None) -> bool | None:
    if a is False or b is False:
        return False
    return True if a is True and b is True else None


def _or(a: bool | None, b: bool | None) -> bool | None:
    if a is True or b is True:
        return True
    return False if a is False and b is False else None


def _equal(a: Text, b: Text, *, case: bool) -> bool | None:
    x, y = a.known, b.known
    if x is not None and y is not None:
        return x == y if case else x.casefold() == y.casefold()
    if (x == "" and not b.may_be_empty) or (y == "" and not a.may_be_empty):
        return False
    return None


_TYPE = "\x00TYPE:"           # a hidden variable per variable: "number", "string" or "unknown"
_NUMBER_TYPES = {"int", "int32", "int64", "long", "double", "float", "single", "decimal", "byte", "int16", "short",
                 "uint32", "uint64", "uint16", "sbyte"}
_FORMAT_ITEM = re.compile(r"\{\{|\}\}|\{(\d+)\}|[{}]")


def _plus(a: Text, b: Item, kind: str | None) -> list[Text]:
    """``a + b``: PowerShell adds when the left operand is a number and
    concatenates when it is a string; unsure, both."""
    out = []
    if kind != "string":
        numbers = _numbers(a, b)
        out.append(Text.literal(str(numbers)) if numbers is not None else Text.opaque(TextKind.ANY, "sum"))
    if kind != "number":
        out.append(plain(a) + stringify(b))
    return out


def _apply_format(template: str, arguments: list[Text]) -> Text | None:
    """``template -f arguments`` for ``{N}`` items without alignment or format."""
    text = EMPTY
    position = 0
    for match in _FORMAT_ITEM.finditer(template):
        text = text + Text.literal(template[position:match.start()])
        token = match.group(0)
        if token in ("{{", "}}"):
            text = text + Text.literal(token[0])
        elif match.group(1) is None or int(match.group(1)) >= len(arguments):
            return None                            # {0,5}, {0:x}, or a missing argument
        else:
            text = text + arguments[int(match.group(1))]
        position = match.end()
    return text + Text.literal(template[position:])


def _char(item: Item, number: int | float | None, numeric: bool) -> Item:
    """``[char]`` of a value: a number is the character with that code, a
    one-character string stays ([char]"65" is an error)."""
    if isinstance(item, tuple):
        return Text.opaque(TextKind.ANY, "a character")
    known = item.known
    if numeric and number is None and known is not None and re.fullmatch(r"\d+", known):
        number = int(known)
    if numeric:
        if isinstance(number, int) and 0 <= number <= 0xFFFF:
            return Text.literal(chr(number))
    elif known is not None and len(known) == 1:
        return item
    return Text.opaque(TextKind.ANY, "a character")


def _numbers(a: Text, b: Item) -> int | None:
    if isinstance(b, tuple):
        return None
    x, y = a.known, b.known
    if x is not None and y is not None and re.fullmatch(r"-?\d+", x) and re.fullmatch(r"-?\d+", y):
        return int(x) + int(y)
    return None


def _plain_value(value: Value, limits) -> Value:
    return Value([plain(t) for t in value], limits, "value")


def _cmd_command_lines(args: list[Arg]) -> list[str]:
    """The command lines cmd gets from PowerShell 7 and from Windows
    PowerShell (Legacy argument passing), the same one when they agree; none
    when an argument is not known."""
    from ..cmd.arguments import legacy_command_line
    texts = [arg.text.known for arg in args]
    if any(t is None for t in texts):
        return []
    known = [t for t in texts if t is not None]
    return list(dict.fromkeys([legacy_command_line(known), legacy_command_line(known, windows_powershell=True)]))


def _silences_errors(elements) -> bool:  # type: ignore[no-untyped-def]
    """-ErrorAction SilentlyContinue or Ignore (-ea 0, -ErrorAction:Ignore),
    a common parameter of every cmdlet and advanced function."""
    for index, element in enumerate(elements):
        if element[0] != "param":
            continue
        name = element[1].casefold()
        if name != "ea" and not (len(name) >= 6 and "erroraction".startswith(name)):
            continue
        value = element[2]
        if value is None and index + 1 < len(elements) and elements[index + 1][0] == "arg":
            value = elements[index + 1][1]
        if value is not None and (stringify(value).known or "").casefold() in _SILENT:
            return True
    return False


_SILENT = frozenset({"silentlycontinue", "ignore", "0", "4"})   # ActionPreference values that hide errors
_VALUED = frozenset({"-executionpolicy", "-ep", "-ex", "-windowstyle", "-w", "-configurationname", "-workingdirectory",
                     "-wd", "-inputformat", "-if", "-outputformat", "-of", "-psconsolefile", "-version", "-v",
                     "-settingsfile", "-custompipename"})


def _piped_code(piped: Value | None) -> str | None:
    """Pipeline input read as code: one line per object."""
    if piped is None or piped.single is None:
        return None
    return piped.single.known


def powershell_file(args: list[Arg]) -> Text | None:
    """The script of ``powershell [options] -File x.ps1 ...``."""
    index = 0
    while index < len(args):
        text = args[index].text.known
        if text is None or args[index].spread:
            return None
        lowered = text.casefold().replace("/", "-", 1) if text.startswith("/") else text.casefold()
        if lowered in ("-file", "-f"):
            following = args[index + 1] if index + 1 < len(args) else None
            return following.text if following is not None and not following.spread else None
        if not lowered.startswith("-") or lowered in ("-command", "-c", "-encodedcommand", "-enc", "-e", "-ec"):
            return None
        index += 2 if lowered in _VALUED else 1
    return None


def _powershell_command(args: list[Arg]) -> str | None:
    """The script of ``powershell -Command ...`` / ``-EncodedCommand``."""
    texts = [a.text.known for a in args]
    for index, text in enumerate(texts):
        if text is None:
            return None
        lowered = text.casefold()
        if lowered in ("-command", "-c", "/command", "/c"):
            rest = texts[index + 1:]
            return None if any(t is None for t in rest) else " ".join(rest)  # type: ignore[arg-type]
        if lowered in ("-encodedcommand", "-enc", "-e", "-ec") and index + 1 < len(texts):
            encoded = texts[index + 1]
            if encoded is None:
                return None              # an unknown payload: code that cannot be read
            try:
                return base64.b64decode(encoded, validate=True).decode("utf-16-le")
            except (ValueError, UnicodeDecodeError):
                return None              # not base64: PowerShell rejects it; not readable either
        if not lowered.startswith("-"):
            rest = texts[index:]
            return None if any(t is None for t in rest) else " ".join(rest)  # type: ignore[arg-type]
    return None
