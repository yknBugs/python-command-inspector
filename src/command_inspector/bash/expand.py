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

import dataclasses
import re

from collections.abc import Iterator
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from ..core.numbers import parse_int
from .braces import PAST_BUDGET, expand_braces, has_braces
from ..commands.base import Arg
from ..core.effects import Action, Effect, Span
from ..core.limits import Limits
from ..core.paths import FsPath
from ..core.state import UNKNOWN_REFERENCE, ShellOption, State, Status, Var, unknown_var
from ..core.targets import Stream
from ..core.text import EMPTY, Glob, Opaque, Text, TextKind
from ..core.values import EMPTY_VALUE, Value, split_empty, widen
from ..shell import ast
from ..shell.patterns import compile_pattern, expand_pathname
from ..shell.runtime import Io
from .arith import ArithError, evaluate
from .arith import _number as _arith_number
from .ifs import ifs_of, join_character, runs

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
        # failglob in the last bound_fields: True every reading had a pattern that matched
        # nothing, None some did, False none. The command fails without running; the shell goes on.
        self.unmatched: bool | None = False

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
        for word in self._braced(words):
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
        failed = 0
        for items in combined:
            bindings = _bindings(items)
            if bindings is None:
                continue                  # $X used twice with two different values
            args = self._split(items[1:] if items and items[0] is BREAK else items, ifs_of(state))
            expanded, state, unmatched = self._glob(args, state, span)
            if unmatched:
                failed += 1               # failglob: an expansion error, the command does not run
                continue
            vectors.append((tuple(expanded), bindings))
        self.unmatched = False
        if failed:
            # Bash skips the rest of the line. Whether a pattern matches is the evidence's answer,
            # and the evidence does not end the shell (user 2026-12-21): what follows is analyzed.
            state = self.ctx.write_output(state, io.stderr, Value.literal("no match\n"), command=None, span=span,
                                          stream=Stream.STDERR)
            self.unmatched = True if not vectors else None     # every reading fails, or some
        return list(dict.fromkeys(vectors)), state, aborts

    def _braced(self, words: tuple[ast.Word, ...]) -> list[ast.Word]:
        """Brace expansion, first of all (bash/braces.py): one word may become
        many arguments, as many as the argument budget allows in all; past
        it, a word that is not known stands for the rest."""
        budget = self.ctx.limits.arguments
        out: list[ast.Word] = []
        for word in words:
            if not has_braces(word):
                out.append(word)
                continue
            self.ctx.coverage.visit(word)        # expanded as the words its braces make
            limits = self.ctx.limits
            expanded, _ = expand_braces(word, max(budget, 0), limits.value_bytes, limits.syntax_nesting)
            if budget <= 0:
                expanded = [ast.Word((ast.Unknown(PAST_BUDGET),), word.span)]
            budget -= len(expanded)
            out.extend(expanded)
        return out

    def single(self, word: ast.Word, state: State, io: Io, mode: Mode = Mode.SINGLE) -> tuple[Value, State, bool | None]:
        expansion = self._word(word, state, io)
        texts = [self._join(items, mode) for items in expansion.alternatives]
        return Value(texts, self.ctx.limits, f"value of {word.literal or 'word'}"), expansion.state, expansion.aborts

    # Word -> alternatives of chunks -----------------------------------------------
    def _word(self, word: ast.Word, state: State, io: Io) -> Expansion:
        self.ctx.coverage.visit(word)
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
        if part.op is ast.ParamOp.NAMES:
            return self._names(part, state), state, False
        if part.op is ast.ParamOp.KEYS:
            return self._keys(part, state), state, False
        if part.indirect:
            return self._indirect(part, state, io)
        if part.name in {"@", "*"} and part.op is None:
            return self._positional(part, state), state, False
        if part.op is ast.ParamOp.SUBSTRING:
            return self._substring(part, state, io)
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
            # ${x:?message}: a non-interactive shell prints the message and exits when x is unset or empty.
            if part.arg is not None and unset_or_null is not False:
                message, state, _ = self.single(part.arg, state, io)
                if unset_or_null is True:
                    state = self.ctx.write_output(state, io.stderr, message, command=None, span=part.arg.span,
                                                  stream=Stream.STDERR)
            elif part.arg is not None:
                self.ctx.coverage.skip([part.arg])
            return _chunks(_non_empty(base, limits) if colon else base, part.quoted), state, unset_or_null
        pattern, state, aborts = self.single(part.arg or ast.Word((), _NO_SPAN), state, io, Mode.PATTERN)
        if op in {ast.ParamOp.REPLACE_FIRST, ast.ParamOp.REPLACE_ALL}:
            replacement, state, more = self.single(part.replacement or ast.Word((), _NO_SPAN), state, io)
            aborts = _either(aborts, more)
            # ${x/#p/r}, ${x/%p/r}: an unquoted # or % first anchors the pattern; a quoted one is a character.
            first = part.arg.parts[0] if part.arg is not None and part.arg.parts else None
            anchored = isinstance(first, ast.Lit) and not first.quoted and first.text[:1] in ("#", "%")
            result = Value([_replace(t, p, r, op is ast.ParamOp.REPLACE_ALL, anchored)
                            for t in base for p in pattern for r in replacement], limits)
            return _chunks(result, part.quoted), state, aborts
        if op in {ast.ParamOp.UPPER_ALL, ast.ParamOp.UPPER_FIRST, ast.ParamOp.LOWER_ALL, ast.ParamOp.LOWER_FIRST}:
            return _chunks(Value([_case(t, op) for t in base], limits), part.quoted), state, aborts
        result = Value([_remove(t, p, op) for t in base for p in pattern], limits)
        return _chunks(result, part.quoted), state, aborts

    def _lookup(self, part: ast.Param, state: State, io: Io) -> tuple[Var | None, Value]:
        name = part.name
        # The index is expanded whatever the name (${BASH_REMATCH[$(cmd)]} runs cmd).
        index_value = self.single(part.subscript, state, io)[0] if part.subscript is not None else None
        if name == "?":
            text = {Status.SUCCESS: Text.literal("0")}.get(state.status, Text.opaque(TextKind.SAFE, "$?"))
            return Var(Value.of(text)), Value.of(text)
        if name == "#":
            value = Value.literal(str(len(state.positional)))
            return Var(value), value
        if name == "0":
            value = state.arg0 or Value.literal("bash")
            return Var(value), value
        if name == "-":
            value = Value.literal("hB")
            return Var(value), value
        if name.isdigit() and parse_int(name) == 0:
            value = state.arg0 or Value.literal("bash")    # ${00} is $0
            return Var(value), value
        if name.isdigit():
            index = parse_int(name) - 1
            if index < len(state.positional):
                return Var(state.positional[index]), state.positional[index]
            return Var(EMPTY_VALUE, is_set=False), EMPTY_VALUE
        if name in _SAFE_SPECIALS and name not in state.vars:
            value = Value.opaque(TextKind.SAFE, "$" + name)
            return Var(value), value
        var = state.var(name)
        if var is None:
            var = unknown_var(name)
        if index_value is not None:
            known = index_value.known
            if var.elements is not None and known is not None and len(known) == 1 and known[0].isdigit():
                position = parse_int(known[0])
                element = var.elements[position] if position < len(var.elements) else EMPTY_VALUE
                return Var(element, is_set=position < len(var.elements)), element
            if name == "PIPESTATUS":
                value = Value.opaque(TextKind.SAFE, "${PIPESTATUS[...]}")
                return Var(value), value
            value = Value.opaque(TextKind.ANY, f"${{{name}[...]}}")
            return Var(value, is_set=None), value
        return var, var.value

    def _indirect(self, part: ast.Param, state: State, io: Io) -> tuple[list[list[Item]], State, bool | None]:
        """``${!n}`` (and ``${!n:-w}``...): the variable whose name ``$n`` holds,
        which may be ``a[1]``, ``@``, ``1``. A name that is not one is bash's
        "invalid variable name", an expansion error. On a name reference,
        ``${!r}`` is the name it references."""
        own = state.vars.get(part.name)
        if own is not None and own.ref is not None and own.is_set is not False and part.subscript is None:
            if own.ref == UNKNOWN_REFERENCE or part.op is not None:
                return [[Chunk(Text.opaque(TextKind.ANY, f"${{!{part.name}}}"), part.quoted, True)]], state, False
            return _chunks(Value.literal(own.ref), part.quoted), state, False
        direct = dataclasses.replace(part, op=None, arg=None, replacement=None, indirect=False)
        _, base = self._lookup(direct, state, io)
        name = base.single.known if base.single is not None else None
        if name is None:
            return [[Chunk(Text.opaque(TextKind.ANY, f"${{!{part.name}}}"), part.quoted, True)]], state, False
        named = _INDIRECT_NAME.fullmatch(name)
        if named is None:
            state = self.ctx.write_output(state, io.stderr, Value.literal(f"bash: {name}: invalid variable name\n"),
                                          command=None, span=part.arg.span if part.arg is not None else _NO_SPAN,
                                          stream=Stream.STDERR)
            return [], state, True
        index = named.group(2)
        target = dataclasses.replace(
            part, name=named.group(1), indirect=False, bare=False,
            subscript=ast.Word((ast.Lit(index, True),), _NO_SPAN) if index is not None and index not in "@*" else None,
            elements=index if index in ("@", "*") else None)
        return self._param(target, state, io)

    def _keys(self, part: ast.Param, state: State) -> list[list[Item]]:
        """``${!a[@]}``: the indices of an array (0 for a set scalar, none when unset)."""
        var = state.var(part.name)
        if var is None:
            var = unknown_var(part.name)
        if var.elements is not None:
            count = len(var.elements)
        elif var.is_set is False:
            count = 0
        elif var.is_set is True and var.value.known is not None:
            count = 1
        else:
            return [[Chunk(Text.opaque(TextKind.SAFE, f"${{!{part.name}[{part.elements}]}}"), False, True)]]
        keys = tuple(Value.literal(str(i)) for i in range(count))
        return self._array(dataclasses.replace(part, op=None), state, keys)

    def _names(self, part: ast.Param, state: State) -> list[list[Item]]:
        """``${!prefix*}``, ``${!prefix@}``: the names of the set variables that
        start with the prefix, sorted (as an array of names)."""
        names = sorted(name for name, var in state.vars.items()
                       if name.startswith(part.name) and var.is_set is not False and _VARIABLE.fullmatch(name))
        return self._array(dataclasses.replace(part, op=None), state, tuple(Value.literal(n) for n in names))

    def _substring(self, part: ast.Param, state: State, io: Io) -> tuple[list[list[Item]], State, bool | None]:
        """``${x:offset}``, ``${x:offset:length}`` (bash): characters of a value;
        of ``$@``/``$*`` (offset 0 is $0) and ``${a[@]}``, elements. A negative
        offset counts from the end; a negative length is an end counted from
        the end, and one before the offset is an error that ends the shell."""
        limits = self.ctx.limits
        origin = f"${{{part.name}:...}}"
        offset, state, failed = self._index(part.arg, state, io)
        length, state, length_failed = self._index(part.replacement, state, io) if part.replacement is not None \
            else (None, state, False)
        if failed or length_failed:
            return [], state, True                       # an arithmetic syntax error: an expansion error
        whole = part.name in {"@", "*"} or part.elements is not None
        if whole:
            if part.name in {"@", "*"}:
                # $0 first: ${@:0} starts with it, and ${@: -5} reaches it with four arguments.
                values: tuple[Value, ...] | None = (state.arg0 or Value.literal("bash"), *state.positional)
            else:
                var = state.var(part.name)
                values = var.elements if var is not None else None
            if values is None or offset == _UNKNOWN or length == _UNKNOWN:
                return [[Chunk(Text.opaque(TextKind.ANY, origin), False, True)]], state, False   # any fields
            assert isinstance(offset, int)
            if isinstance(length, int) and length < 0:
                return [], state, True                   # "substring expression < 0"
            start = offset + len(values) if offset < 0 else offset
            chosen = () if start < 0 else values[start:] if length is None else values[start:start + length]
            sliced = dataclasses.replace(part, op=None, arg=None, replacement=None)
            if part.name in {"@", "*"}:
                return self._positional(sliced, state, chosen), state, False
            return self._array(sliced, state, chosen), state, False
        _, base = self._lookup(part, state, io)
        texts: list[Text] = []
        errors: set[bool] = set()
        for text in base:
            known = text.known
            if known is None or offset == _UNKNOWN or length == _UNKNOWN:
                texts.append(Text.opaque(TextKind.ANY, origin))
                errors.add(False)
                continue
            cut = _cut(known, offset, length)           # type: ignore[arg-type]
            errors.add(cut is None)
            if cut is not None:
                texts.append(Text.literal(cut))
        aborts = errors.pop() if len(errors) == 1 else None
        if aborts is True:
            return [], state, True
        return _chunks(Value(texts, limits), part.quoted), state, aborts

    def _index(self, word: ast.Word | None, state: State, io: Io) -> tuple[int | object, State, bool]:
        """An offset or length: its arithmetic value, ``_UNKNOWN``, and whether it is a syntax error."""
        expression = word.parts[0].text if word is not None and word.parts else ""      # type: ignore[union-attr]
        if word is not None:
            self.ctx.coverage.visit(word)               # its text is evaluated here, as arithmetic
            for piece in word.parts:
                self.ctx.coverage.visit(piece)
        if not expression.strip():
            return 0, state, False
        value, state, failed = self.arithmetic(expression, state, io)
        known = value.known
        if failed:
            return _UNKNOWN, state, True
        return (int(known) if known is not None and re.fullmatch(r"-?[0-9]+", known) else _UNKNOWN), state, False

    def _positional(self, part: ast.Param, state: State,
                    chosen: tuple[Value, ...] | None = None) -> list[list[Item]]:
        values = state.positional if chosen is None else chosen
        ifs = ifs_of(state)
        # "$@" (and $@ / $* with IFS=): one field each. "$*": joined by IFS's first
        # character; unquoted $* and $@: so joined, then split.
        if (part.quoted and part.name == "@") or (not part.quoted and ifs == ""):
            combined: list[list[Item]] = [[]]
            for index, value in enumerate(values):
                prefix: list[Item] = [BREAK] if index else []
                combined = [a + prefix + [Chunk(t, part.quoted, True)] for a in combined for t in value]
                if len(combined) > self.ctx.limits.invocations:
                    combined = [_collapse(combined, self.ctx.limits)]
            return combined
        joiner = join_character(ifs)
        between = Text.literal(joiner) if joiner is not None else Text.opaque(TextKind.ANY, "first character of IFS")
        joined: list[Text] = [EMPTY]
        for index, value in enumerate(values):
            joined = [a + (between if index else EMPTY) + t for a in joined for t in value]
        return [[Chunk(t, part.quoted, True)] for t in Value(joined, self.ctx.limits)]

    def _array(self, part: ast.Param, state: State, chosen: tuple[Value, ...] | None = None) -> list[list[Item]]:
        var = state.var(part.name)
        if chosen is not None:
            var = Var(Value.literal(""), elements=chosen)
        if var is None or var.elements is None:
            origin = f"${{{part.name}[{part.elements}]}}"
            if part.name == "PIPESTATUS":
                return [[Chunk(Text.opaque(TextKind.SAFE, origin), part.quoted, True)]]
            return [[Chunk(Text.opaque(TextKind.ANY, origin), False, True)]]   # any number of fields
        items: list[list[Item]] = [[]]
        ifs = ifs_of(state)
        joiner = join_character(ifs)
        for index, value in enumerate(var.elements):
            # "${a[@]}" (and unquoted with IFS=): one field each. "${a[*]}": joined by IFS's
            # first character; unquoted ${a[@]} and ${a[*]}: so joined, then split.
            separator: list[Item] = [BREAK] if (part.quoted and part.elements == "@") or \
                (not part.quoted and ifs == "") else \
                [Chunk(Text.literal(joiner) if joiner is not None else Text.opaque(TextKind.ANY, "IFS"), part.quoted,
                       True)]
            texts = list(value)
            if len(items) == 1 and len(texts) == 1:       # one way so far: extend it, not copy it
                items[0] += (separator if index else []) + [Chunk(texts[0], part.quoted, True)]
                continue
            items = [a + (separator if index else []) + [Chunk(t, part.quoted, True)] for a in items for t in texts]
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
                return _arith_number(text)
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
    def _split(self, items: list[Item], ifs: str | None = IFS_WHITESPACE) -> list[Arg]:
        """Fields: unquoted expansions split by ``ifs`` (bash/ifs.py; None:
        IFS not known, so any expanded text may split anywhere)."""
        items = _merge_literals(items)
        fields: list[Arg] = []
        segments: list = []
        keep = False      # a quoted part makes even an empty field count
        spread = False

        def close(force: bool = False) -> None:
            nonlocal segments, keep, spread
            if segments or keep or force:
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
            elif not item.expansion or ifs == "":
                segments.extend(_globify(text).segments)
            elif ifs is None:
                # IFS is not known: the text may split anywhere, into any words.
                if text.segments:
                    segments.extend(Text.opaque(TextKind.ANY, "word split by an unknown IFS",
                                                tags=text.tags).segments)
                    spread = True
            elif any(isinstance(s, Opaque) and any(s.may_contain(c) for c in ifs) for s in text.segments):
                # Where it splits is not known: any number of fields.
                segments.extend(_globify(text).segments)
                spread = True
            else:
                for segment in text.segments:
                    if not isinstance(segment, str):
                        segments.extend(_globify(Text((segment,))).segments)
                        continue
                    for piece, hard in runs(segment, ifs):
                        if hard < 0:
                            segments.extend(_globify(Text.literal(piece)).segments)
                        elif hard == 0:
                            close()                      # IFS whitespace: ends a field that has text
                        else:
                            close(force=True)            # each other IFS character ends a field, empty too
                            for _ in range(hard - 1):
                                close(force=True)
        close()
        return fields

    def _glob(self, args: list[Arg], state: State, span: Span | None) -> tuple[list[Arg], State, bool]:
        """Pathname expansion, with the shopt glob options. The flag: a
        pattern matched nothing under failglob."""
        out: list[Arg] = []
        options = state.options
        unmatched = False
        for arg in args:
            if arg.spread or not arg.text.has_glob or ShellOption.NOGLOB in state.options:
                out.append(arg)
                continue
            cwd = state.cwd.single
            base = self.ctx.resolve(Text.literal("."), state) if cwd is not None else None
            matches = expand_pathname(arg.text, base if isinstance(base, FsPath) else None,
                                      self.ctx.fs(state), self.ctx.style, self.ctx.limits,
                                      dotglob=ShellOption.DOTGLOB in options, nocase=ShellOption.NOCASEGLOB in options,
                                      globstar=ShellOption.GLOBSTAR in options)
            found = tuple(self.ctx.file_target(m, state) for m in matches or ())
            state = self.ctx.emit(state, Effect(Action.SEARCH, self.ctx.file_target(arg.text, state),
                                                found=found), span=span)
            if matches is None:
                out.append(arg)                               # unknown: the pattern stays a pattern
            elif not matches:
                if ShellOption.FAILGLOB in options:
                    unmatched = True
                elif ShellOption.NULLGLOB not in options:
                    out.append(Arg(_literal_pattern(arg.text)))   # no match: Bash passes the pattern text
            else:
                out.extend(Arg(match) for match in matches)
        return out, state, unmatched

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


# A pattern with * is matched at each position against the rest of the text: on a longer
# text the work grows with its square, and the result is not followed.
_LONGEST_SCAN = 4096


def _fixed_width(pattern: Text) -> int | None:
    """How many characters ``pattern`` matches, when it has no ``*``."""
    width = 0
    for segment in pattern.segments:
        if isinstance(segment, str):
            width += len(segment)
        elif getattr(segment, "pattern", "*") == "*":
            return None
        else:
            width += 1                     # ? or [...]
    return width


def _remove(text: Text, pattern: Text, op: ast.ParamOp) -> Text:
    known = text.known
    regex = compile_pattern(pattern)
    if known is None or regex is None:
        # Trimming may leave anything, including the empty string.
        return Text.opaque(TextKind.ANY, "trimmed " + text.describe())
    width = _fixed_width(pattern)
    if width is not None:
        if op in {ast.ParamOp.REMOVE_SHORT_PREFIX, ast.ParamOp.REMOVE_LONG_PREFIX}:
            return Text.literal(known[width:]) if width <= len(known) and regex.fullmatch(known, 0, width) else text
        start = len(known) - width
        return Text.literal(known[:start]) if start >= 0 and regex.fullmatch(known, start) else text
    if len(known) > _LONGEST_SCAN:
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


def _replace(text: Text, pattern: Text, replacement: Text, everywhere: bool, anchored: bool = True) -> Text:
    first = pattern.segments[0] if pattern.segments else None
    if anchored and not everywhere and isinstance(first, str) and first[:1] in ("#", "%") \
            and text.known is not None and replacement.known is not None:
        # ${x/#p/r}: p only at the start; ${x/%p/r}: only at the end.
        return _replace_anchored(text.known, Text((first[1:], *pattern.segments[1:])), replacement.known,
                                 first[0] == "#", text)
    known, new = text.known, replacement.known
    regex = compile_pattern(pattern)
    if known is None or new is None or regex is None or pattern.known == "":
        return text if pattern.known == "" else Text.opaque(TextKind.ANY, "replaced " + text.describe())
    # Shell patterns match the longest text at the leftmost position. A pattern of literals,
    # ?, [...] and * is one regular expression whose greedy match is the longest; one with
    # no * has a fixed width.
    width = _fixed_width(pattern)
    if width is None and len(known) > _LONGEST_SCAN:
        return Text.opaque(TextKind.ANY, "replaced " + text.describe())
    out, position, replaced = [], 0, False
    while position <= len(known):
        match = None
        if not replaced or everywhere:
            if width is not None:
                if width and position + width <= len(known) and regex.fullmatch(known, position, position + width):
                    match = position + width
            else:
                found = regex.match(known, position)
                if found is not None and found.end() > position:
                    match = found.end()
        if match is not None:
            out.append(new)
            position, replaced = match, True
        else:
            if position < len(known):
                out.append(known[position])
            position += 1
    return Text.literal("".join(out))


def _replace_anchored(known: str, pattern: Text, new: str, start: bool, text: Text) -> Text:
    regex = compile_pattern(pattern)
    if regex is None:
        return Text.opaque(TextKind.ANY, "replaced " + text.describe())
    width = _fixed_width(pattern)
    if width is None and len(known) > _LONGEST_SCAN:
        return Text.opaque(TextKind.ANY, "replaced " + text.describe())
    if start:
        found = regex.match(known)          # greedy: the longest prefix
        return Text.literal(new + known[found.end():]) if found is not None else text
    for begin in range(len(known) + 1) if width is None else [len(known) - width]:
        if begin >= 0 and regex.fullmatch(known, begin):
            return Text.literal(known[:begin] + new)     # the leftmost start: the longest suffix
    return text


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



_UNKNOWN = object()          # an offset or length whose value is not known


def _cut(text: str, offset: int, length: int | None) -> str | None:
    """``${x:offset:length}`` of a known value; None for bash's "substring
    expression < 0" (a negative length that ends before the offset)."""
    size = len(text)
    if offset < 0:
        offset += size
        if offset < 0:
            return ""
    if offset > size:
        return ""
    if length is None:
        return text[offset:]
    if length < 0:
        end = size + length
        return None if end < offset else text[offset:end]
    return text[offset:offset + length]


_INDIRECT_NAME = re.compile(r"([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!-])(?:\[(.+)\])?")
_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
