"""Bash word expansion over possible values.

A word expands in two steps:

1. Every part becomes a list of alternatives, and the parts are combined
   into alternatives for the whole word (bounded by ``Limits.invocations``).
   Each alternative is a list of :class:`Chunk` pieces that remember whether
   they were quoted and whether they came from an expansion.
2. Depending on where the word is used, the chunks become fields (split on
   whitespace, then globbed), a single text, or a pattern.

Unquoted unknown text (``$x`` with ``x`` unknown) may split into any number of
fields; the resulting :class:`~..commands.base.Arg` is marked ``spread``.
Safe text never contains whitespace or glob characters, so it never splits.
"""
from __future__ import annotations

import re

from collections.abc import Iterator
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from ..commands.base import Arg
from ..core.effects import Action, Effect, Span
from ..core.limits import Limits
from ..core.paths import FsPath
from ..core.state import ShellOption, State, Status, Var, unknown_var
from ..core.text import EMPTY, Glob, Opaque, Text, TextKind
from ..core.values import EMPTY_VALUE, Value, split_empty, widen
from ..shell import ast
from ..shell.patterns import compile_pattern, expand_pathname
from ..shell.runtime import Io
from .arith import ArithError, evaluate

if TYPE_CHECKING:
    from .interpreter import BashInterpreter

IFS_WHITESPACE = " \t\n"
_SAFE_SPECIALS = {"$", "!", "PPID", "RANDOM", "SRANDOM", "BASHPID", "SECONDS", "LINENO", "UID", "EUID",
                  "EPOCHSECONDS", "PIPESTATUS"}


@dataclass(frozen=True, slots=True)
class Chunk:
    text: Text
    quoted: bool
    expansion: bool
    binding: tuple[str, Text] | None = None   # "$X" expanded to this alternative of X


class _Break:
    """Field boundary produced by ``"$@"``."""


BREAK = _Break()
Item = Chunk | _Break


def _bindings(items: list[Item]) -> tuple[tuple[str, Text], ...] | None:
    """The variable values one combination used; None if inconsistent."""
    chosen: dict[str, Text] = {}
    for item in items:
        if isinstance(item, Chunk) and item.binding is not None:
            name, text = item.binding
            if chosen.setdefault(name, text) != text:
                return None
    return tuple(sorted(chosen.items(), key=lambda pair: pair[0]))


def _is_variable_name(name: str) -> bool:
    return bool(name) and (name[0].isalpha() or name[0] == "_") and name not in _SAFE_SPECIALS


def _merge_literals(items: list[Item]) -> list[Item]:
    """Join adjacent unquoted literal chunks. The parser may hand over
    ``[``, ``bs`` and ``]`` as separate parts; a bracket expression is only
    recognized when they are globbed as one text."""
    out: list[Item] = []
    for item in items:
        if (isinstance(item, Chunk) and not item.quoted and not item.expansion and out
                and isinstance(out[-1], Chunk) and not out[-1].quoted and not out[-1].expansion):
            out[-1] = Chunk(out[-1].text + item.text, False, False)
        else:
            out.append(item)
    return out


class Mode(Enum):
    FIELDS = "fields"      # command arguments: split and glob
    SINGLE = "single"      # assignments, redirection targets: one text
    PATTERN = "pattern"    # case patterns, [[ == ]]: one text, unquoted globs active


@dataclass
class Expansion:
    """The alternatives of one expanded word or word list, the state after
    expanding it, and whether expansion aborts the command (``${x:?}``):
    ``False`` never, ``True`` always, ``None`` on some paths."""
    alternatives: list[list[Item]]
    state: State
    aborts: bool | None = False


class Expander:
    def __init__(self, interpreter: BashInterpreter):
        self.interp = interpreter
        self.ctx = interpreter.ctx

    # Public entry points ------------------------------------------------------
    def fields(self, words: tuple[ast.Word, ...], state: State, io: Io,
               span: Span | None = None) -> tuple[list[tuple[Arg, ...]], State, bool | None]:
        """Argument vectors: one per combination of alternatives. Each glob
        that is expanded is recorded as a search of its directory at ``span``."""
        bound, state, aborts = self.bound_fields(words, state, io, span)
        return list(dict.fromkeys(vector for vector, _ in bound)), state, aborts

    def bound_fields(self, words: tuple[ast.Word, ...], state: State, io: Io, span: Span | None = None
                     ) -> tuple[list[tuple[tuple[Arg, ...], tuple[tuple[str, Text], ...]]], State, bool | None]:
        """As :meth:`fields`, each vector with the variable values it used:
        ``(name, text)`` pairs. Combinations that would give one variable two
        different values at once are left out."""
        combined: list[list[Item]] = [[]]
        aborts: bool | None = False
        for word in words:
            expansion = self._word(word, state, io)
            state = expansion.state
            aborts = _either(aborts, expansion.aborts)
            if len(combined) * len(expansion.alternatives) > self.ctx.limits.invocations:
                expansion.alternatives = [_collapse(expansion.alternatives, self.ctx.limits)]
            if len(expansion.alternatives) == 1:
                # The common case, extended in place: copying would be quadratic in the words.
                for items in combined:
                    items.append(BREAK)
                    items.extend(expansion.alternatives[0])
            else:
                combined = [a + [BREAK] + b for a in combined for b in expansion.alternatives]
            if len(combined) > self.ctx.limits.invocations:
                combined = [_collapse(combined, self.ctx.limits)]
        vectors = []
        for items in combined:
            bindings = _bindings(items)
            if bindings is None:
                continue                  # $X used twice with two different values
            args = self._split(items[1:] if items and items[0] is BREAK else items)
            expanded, state = self._glob(args, state, span)
            vectors.append((tuple(expanded), bindings))
        return list(dict.fromkeys(vectors)), state, aborts

    def single(self, word: ast.Word, state: State, io: Io, mode: Mode = Mode.SINGLE) -> tuple[Value, State, bool | None]:
        expansion = self._word(word, state, io)
        texts = [self._join(items, mode) for items in expansion.alternatives]
        return Value(texts, self.ctx.limits, f"value of {word.literal or 'word'}"), expansion.state, expansion.aborts

    # Word -> alternatives of chunks -----------------------------------------------
    def _word(self, word: ast.Word, state: State, io: Io) -> Expansion:
        alternatives: list[list[Item]] = [[]]
        aborts: bool | None = False
        for part in word.parts:
            part_alternatives, state, part_aborts = self._part(part, state, io)
            aborts = _either(aborts, part_aborts)
            alternatives = [a + b for a in alternatives for b in part_alternatives]
            # One word is one value: the product of its parts' values is
            # bounded like any value; more alternatives widen to one text.
            if len(alternatives) > self.ctx.limits.possible_values:
                alternatives = [_collapse(alternatives, self.ctx.limits)]
        return Expansion(alternatives, state, aborts)

    def _part(self, part: ast.Part, state: State, io: Io) -> tuple[list[list[Item]], State, bool | None]:
        if isinstance(part, ast.Lit):
            return [[Chunk(Text.literal(part.text), part.quoted, False)]], state, False
        if isinstance(part, ast.Tilde):
            if part.user is None:
                home = state.var("HOME") or unknown_var("HOME")
                return [[Chunk(t, True, False)] for t in home.value], state, False
            return [[Chunk(Text.opaque(TextKind.ANY, "~" + part.user), True, False)]], state, False
        if isinstance(part, ast.Param):
            return self._param(part, state, io)
        if isinstance(part, ast.CommandSub):
            output, state = self.interp.capture(part.body, state, io)
            return [[Chunk(t.strip_trailing("\n"), part.quoted, True)] for t in output], state, False
        if isinstance(part, ast.Arith):
            value, state, _ = self.arithmetic(part.expression, state, io)
            return [[Chunk(value, part.quoted, True)]], state, False
        if isinstance(part, ast.ProcessSub):
            path, state = self.interp.process_substitution(part, state, io)
            return [[Chunk(Text.literal(path), True, False)]], state, False
        return [[Chunk(Text.opaque(TextKind.ANY, part.description), part_quoted(part), True)]], state, False

    # Parameters ------------------------------------------------------------------
    def _param(self, part: ast.Param, state: State, io: Io) -> tuple[list[list[Item]], State, bool | None]:
        limits = self.ctx.limits
        if part.name in {"@", "*"} and part.op is None:
            return self._positional(part, state), state, False
        if part.elements is not None and part.op is None:
            return self._array(part, state), state, False
        var, base = self._lookup(part, state, io)
        base = split_empty(base, limits)        # an unknown value may be empty: say which
        op = part.op
        if op is None:
            if len(base) > 1 and var is not None and _is_variable_name(part.name) and part.subscript is None:
                # Remember which alternative each chunk is, so that the command
                # runs once per value of the variable and later commands see
                # the value on that run (``[ -n "$X" ] && rm -rf "$X/"``).
                return [[Chunk(t, part.quoted, True, (part.name, t))] for t in base], state, False
            return _chunks(base, part.quoted), state, False
        if op is ast.ParamOp.LENGTH:
            if part.elements is not None:
                elements = var.elements if var is not None else None
                text = Text.literal(str(len(elements))) if elements is not None else Text.opaque(TextKind.SAFE, f"${{#{part.name}[@]}}")
                return [[Chunk(text, part.quoted, True)]], state, False
            lengths = [Text.literal(str(len(t.known))) if t.known is not None else Text.opaque(TextKind.SAFE, f"${{#{part.name}}}")
                       for t in base]
            return _chunks(Value(lengths, limits), part.quoted), state, False
        if op is ast.ParamOp.OTHER:
            return [[Chunk(Text.opaque(TextKind.ANY, f"${{{part.name}...}}"), part.quoted, True)]], state, False
        is_set = None if var is None else var.is_set
        colon = op.value.startswith(":")
        empty = _emptiness(base)               # True / False / None
        unset_or_null = _or(_not(is_set), empty) if colon else _not(is_set)
        if op in {ast.ParamOp.DEFAULT, ast.ParamOp.DEFAULT_IF_EMPTY, ast.ParamOp.ASSIGN, ast.ParamOp.ASSIGN_IF_EMPTY}:
            fallback, state, aborts = self.single(part.arg or ast.Word((), _NO_SPAN), state, io)
            result = _choose(unset_or_null, fallback, _non_empty(base, limits) if colon else base, limits)
            if op in {ast.ParamOp.ASSIGN, ast.ParamOp.ASSIGN_IF_EMPTY} and unset_or_null is not False:
                state = state.assign(part.name, result)
            return _chunks(result, part.quoted), state, aborts
        if op in {ast.ParamOp.ALTERNATE, ast.ParamOp.ALTERNATE_IF_SET}:
            alternate, state, aborts = self.single(part.arg or ast.Word((), _NO_SPAN), state, io)
            return _chunks(_choose(unset_or_null, EMPTY_VALUE, alternate, limits), part.quoted), state, aborts
        if op in {ast.ParamOp.ERROR, ast.ParamOp.ERROR_IF_EMPTY}:
            # ${x:?}: a non-interactive shell exits when x is unset or empty.
            return _chunks(_non_empty(base, limits) if colon else base, part.quoted), state, unset_or_null
        pattern, state, aborts = self.single(part.arg or ast.Word((), _NO_SPAN), state, io, Mode.PATTERN)
        if op in {ast.ParamOp.REPLACE_FIRST, ast.ParamOp.REPLACE_ALL}:
            replacement, state, more = self.single(part.replacement or ast.Word((), _NO_SPAN), state, io)
            aborts = _either(aborts, more)
            result = Value([_replace(t, p, r, op is ast.ParamOp.REPLACE_ALL) for t in base for p in pattern for r in replacement], limits)
            return _chunks(result, part.quoted), state, aborts
        if op in {ast.ParamOp.UPPER_ALL, ast.ParamOp.UPPER_FIRST, ast.ParamOp.LOWER_ALL, ast.ParamOp.LOWER_FIRST}:
            return _chunks(Value([_case(t, op) for t in base], limits), part.quoted), state, aborts
        result = Value([_remove(t, p, op) for t in base for p in pattern], limits)
        return _chunks(result, part.quoted), state, aborts

    def _lookup(self, part: ast.Param, state: State, io: Io) -> tuple[Var | None, Value]:
        name = part.name
        if name == "?":
            text = {Status.SUCCESS: Text.literal("0")}.get(state.status, Text.opaque(TextKind.SAFE, "$?"))
            return Var(Value.of(text)), Value.of(text)
        if name == "#":
            value = Value.literal(str(len(state.positional)))
            return Var(value), value
        if name == "0":
            value = Value.literal("bash")
            return Var(value), value
        if name == "-":
            value = Value.literal("hB")
            return Var(value), value
        if name.isdigit():
            index = int(name) - 1
            if index < len(state.positional):
                return Var(state.positional[index]), state.positional[index]
            return Var(EMPTY_VALUE, is_set=False), EMPTY_VALUE
        if name in _SAFE_SPECIALS and name not in state.vars:
            value = Value.opaque(TextKind.SAFE, "$" + name)
            return Var(value), value
        var = state.var(name)
        if var is None:
            var = unknown_var(name)
        if part.subscript is not None:
            index_value, _, _ = self.single(part.subscript, state, io)
            known = index_value.known
            if var.elements is not None and known is not None and len(known) == 1 and known[0].isdigit():
                position = int(known[0])
                element = var.elements[position] if position < len(var.elements) else EMPTY_VALUE
                return Var(element, is_set=position < len(var.elements)), element
            if name == "PIPESTATUS":
                value = Value.opaque(TextKind.SAFE, "${PIPESTATUS[...]}")
                return Var(value), value
            value = Value.opaque(TextKind.ANY, f"${{{name}[...]}}")
            return Var(value, is_set=None), value
        return var, var.value

    def _positional(self, part: ast.Param, state: State) -> list[list[Item]]:
        values = state.positional
        if part.quoted and part.name == "@":
            combined: list[list[Item]] = [[]]
            for index, value in enumerate(values):
                prefix: list[Item] = [BREAK] if index else []
                combined = [a + prefix + [Chunk(t, True, True)] for a in combined for t in value]
                if len(combined) > self.ctx.limits.invocations:
                    combined = [_collapse(combined, self.ctx.limits)]
            return combined
        joined: list[Text] = [EMPTY]
        for index, value in enumerate(values):
            joined = [a + (Text.literal(" ") if index else EMPTY) + t for a in joined for t in value]
        return [[Chunk(t, part.quoted, True)] for t in Value(joined, self.ctx.limits)]

    def _array(self, part: ast.Param, state: State) -> list[list[Item]]:
        var = state.var(part.name)
        if var is None or var.elements is None:
            origin = f"${{{part.name}[{part.elements}]}}"
            if part.name == "PIPESTATUS":
                return [[Chunk(Text.opaque(TextKind.SAFE, origin), part.quoted, True)]]
            return [[Chunk(Text.opaque(TextKind.ANY, origin), False, True)]]   # any number of fields
        items: list[list[Item]] = [[]]
        for index, value in enumerate(var.elements):
            separator: list[Item] = [BREAK] if part.quoted and part.elements == "@" else \
                [Chunk(Text.literal(" "), part.quoted, True)]
            items = [a + (separator if index else []) + [Chunk(t, part.quoted, True)] for a in items for t in value]
            if len(items) > self.ctx.limits.invocations:
                items = [_collapse(items, self.ctx.limits)]
        return items

    # Arithmetic --------------------------------------------------------------------
    def arithmetic(self, expression: str, state: State, io: Io) -> tuple[Text, State, bool]:
        """Evaluate after expanding ``$`` references in the expression text.

        Returns the result, the new state and whether evaluation certainly
        failed (a syntax error, or a variable whose value is not a valid
        expression: Bash evaluates variable values recursively)."""
        unknown = Text.opaque(TextKind.SAFE, f"$(({expression}))")
        if "$" in expression or "`" in expression:
            word = self.interp.parser_word(expression)
            if word is None:
                return unknown, state, False
            value, state, _ = self.single(word, state, io)
            known = value.known
            if known is None or len(known) != 1:
                return unknown, state, False
            expression = known[0]
        depth = self.interp.ctx.limits.depth
        active: list[str] = []

        def lookup(name: str) -> int | None:
            var = state.var(name)
            if var is None:
                return None
            texts = var.value.known
            if texts is None or len(texts) != 1:
                return None
            text = texts[0].strip()
            if text == "":
                return 0
            if re.fullmatch(r"[0-9]+", text):
                return int(text, 8) if len(text) > 1 and text.startswith("0") else int(text)
            if name in active or len(active) >= depth:
                raise ArithError("expression recursion level exceeded")
            active.append(name)
            try:
                return evaluate(text, lookup).value
            finally:
                active.pop()

        try:
            result = evaluate(expression, lookup)
        except ArithError:
            return unknown, state, True
        for name, number in result.assignments:
            new = Value.literal(str(number)) if number is not None else Value.opaque(TextKind.SAFE, f"${name} after arithmetic")
            # A read-only variable makes the expression fail; it keeps its value.
            state, rejected = self.interp.guarded_assign(state, name, new, None, None, io)
            if rejected:
                return unknown, state, True
        if result.value is None:
            return unknown, state, False
        return Text.literal(str(result.value)), state, False

    # Chunks -> fields / text -------------------------------------------------------
    def _split(self, items: list[Item]) -> list[Arg]:
        items = _merge_literals(items)
        fields: list[Arg] = []
        segments: list = []
        keep = False      # a quoted part makes even an empty field count
        spread = False

        def close() -> None:
            nonlocal segments, keep, spread
            if segments or keep:
                fields.append(Arg(Text(segments), spread))
            segments, keep, spread = [], False, False

        for item in items:
            if isinstance(item, _Break):
                close()
                continue
            text = item.text
            if item.quoted:
                segments.extend(text.segments)
                keep = True
            elif not item.expansion:
                segments.extend(_globify(text).segments)
            elif any(isinstance(s, Opaque) and s.kind is not TextKind.SAFE for s in text.segments):
                segments.extend(_globify(text).segments)
                spread = True
            else:
                pieces = text.split(IFS_WHITESPACE)
                assert pieces is not None   # safe text never contains whitespace
                for index, piece in enumerate(pieces):
                    if index:
                        close()
                    segments.extend(_globify(piece).segments)
        close()
        return fields

    def _glob(self, args: list[Arg], state: State, span: Span | None) -> tuple[list[Arg], State]:
        out: list[Arg] = []
        for arg in args:
            if arg.spread or not arg.text.has_glob or ShellOption.NOGLOB in state.options:
                out.append(arg)
                continue
            cwd = state.cwd.single
            base = self.ctx.resolve(Text.literal("."), state) if cwd is not None else None
            matches = expand_pathname(arg.text, base if isinstance(base, FsPath) else None,
                                      self.ctx.fs(state), self.ctx.style, self.ctx.limits)
            found = tuple(self.ctx.file_target(m, state) for m in matches or ())
            state = self.ctx.emit(state, Effect(Action.SEARCH, self.ctx.file_target(arg.text, state),
                                                found=found), span=span)
            if matches is None:
                out.append(arg)                               # unknown: the pattern stays a pattern
            elif not matches:
                out.append(Arg(_literal_pattern(arg.text)))   # no match: Bash passes the pattern text
            else:
                out.extend(Arg(match) for match in matches)
        return out, state

    @staticmethod
    def _join(items: list[Item], mode: Mode) -> Text:
        text = EMPTY
        for item in _merge_literals(items):
            if isinstance(item, _Break):
                text = text + Text.literal(" ")
            elif mode is Mode.PATTERN and not item.quoted:
                text = text + _globify(item.text)
            else:
                text = text + item.text
        return text


# Helpers --------------------------------------------------------------------------

_NO_SPAN = Span(0, 0)


def part_quoted(part: ast.Part) -> bool:
    return bool(getattr(part, "quoted", False))


def _chunks(value: Value, quoted: bool) -> list[list[Item]]:
    return [[Chunk(t, quoted, True)] for t in value]


def _collapse(alternatives: list[list[Item]], limits: Limits) -> list[Item]:
    """Too many combinations: one unquoted unknown chunk that may be anything."""
    texts = [Text(s for item in a if isinstance(item, Chunk) for s in item.text.segments) for a in alternatives]
    kind_text = widen(texts, "too many combinations")
    return [Chunk(Text.opaque(TextKind.ANY, "too many combinations") if kind_text.kind is TextKind.ANY
                  else kind_text, False, True)]


def _globify(text: Text) -> Text:
    """Unquoted text: glob characters in its literal parts become patterns."""
    segments: list = []
    for segment in text.segments:
        if isinstance(segment, str):
            segments.extend(Text.pattern(segment).segments)
        else:
            segments.append(segment)
    return Text(segments)


def _literal_pattern(text: Text) -> Text:
    return Text(s.pattern if isinstance(s, Glob) else s for s in text.segments)


def _either(a: bool | None, b: bool | None) -> bool | None:
    if a is True or b is True:
        return True
    if a is None or b is None:
        return None
    return False


def _not(value: bool | None) -> bool | None:
    return None if value is None else not value


def _or(a: bool | None, b: bool | None) -> bool | None:
    if a is True or b is True:
        return True
    if a is False and b is False:
        return False
    return None


def _emptiness(value: Value) -> bool | None:
    states = {t.known == "" if t.known is not None else (None if t.may_be_empty else False) for t in value}
    return states.pop() if len(states) == 1 else None


def _non_empty(value: Value, limits: Limits) -> Value:
    """The alternatives that are not known to be empty: what remains after a
    ``:``-operator established that the value is set and non-empty."""
    kept = [t for t in value if t.known != ""]
    return Value(kept, limits) if kept else value


def _choose(condition: bool | None, when_true: Value, when_false: Value, limits: Limits) -> Value:
    if condition is True:
        return when_true
    if condition is False:
        return when_false
    return when_true.join(when_false, limits)


def _remove(text: Text, pattern: Text, op: ast.ParamOp) -> Text:
    known = text.known
    regex = compile_pattern(pattern)
    if known is None or regex is None:
        # Trimming may leave anything, including the empty string.
        return Text.opaque(TextKind.ANY, "trimmed " + text.describe())
    if op in {ast.ParamOp.REMOVE_SHORT_PREFIX, ast.ParamOp.REMOVE_LONG_PREFIX}:
        lengths = range(len(known) + 1) if op is ast.ParamOp.REMOVE_SHORT_PREFIX else range(len(known), -1, -1)
        for length in lengths:
            if regex.fullmatch(known[:length]):
                return Text.literal(known[length:])
    else:
        starts = range(len(known), -1, -1) if op is ast.ParamOp.REMOVE_SHORT_SUFFIX else range(len(known) + 1)
        for start in starts:
            if regex.fullmatch(known[start:]):
                return Text.literal(known[:start])
    return text


def _replace(text: Text, pattern: Text, replacement: Text, everywhere: bool) -> Text:
    known, new = text.known, replacement.known
    regex = compile_pattern(pattern)
    if known is None or new is None or regex is None or pattern.known == "":
        return text if pattern.known == "" else Text.opaque(TextKind.ANY, "replaced " + text.describe())
    # Shell patterns match the longest text at the leftmost position.
    out, position, replaced = [], 0, False
    while position <= len(known):
        match = None
        if not replaced or everywhere:
            for end in range(len(known), position, -1):
                if regex.fullmatch(known[position:end]):
                    match = end
                    break
        if match is not None:
            out.append(new)
            position, replaced = match, True
        else:
            if position < len(known):
                out.append(known[position])
            position += 1
    return Text.literal("".join(out))


def _case(text: Text, op: ast.ParamOp) -> Text:
    known = text.known
    if known is None:
        return text if text.kind is TextKind.SAFE else Text.opaque(TextKind.ANY, "case-changed " + text.describe())
    if op is ast.ParamOp.UPPER_ALL:
        return Text.literal(known.upper())
    if op is ast.ParamOp.LOWER_ALL:
        return Text.literal(known.lower())
    if op is ast.ParamOp.UPPER_FIRST:
        return Text.literal(known[:1].upper() + known[1:])
    return Text.literal(known[:1].lower() + known[1:])

