"""Bash source to :mod:`..shell.ast`, using tree-sitter-bash.

The converter works on byte ranges. Several grammar nodes (strings, heredoc
bodies, expansion arguments) leave literal text *between* their children, so
:meth:`BashParser._parts_between` fills those gaps from the source instead of
relying on child nodes alone.

Known grammar limitations handled here:

* ``! a | b`` parses as a negated first command; Bash negates the pipeline.
* ``[ ... ]`` parses as a test expression, like ``[[ ... ]]``.
* ``time A=1 cmd`` parses ``time`` as a command name; ``A=1`` is cmd's assignment.
* ``<>`` (open for reading and writing) and ``;;&``/``;&`` ending the last
  case item are not in the grammar: see :meth:`BashParser._mask_grammar_gaps`.
* ``{fd}>file`` (a descriptor whose number goes to ``$fd``) parses as a word
  ``{fd}`` followed by a redirection: see :func:`_fd_variables`.
"""
from __future__ import annotations

import bisect
import dataclasses
import itertools
import re
from dataclasses import dataclass, field
from collections.abc import Iterator
from typing import Any

from ..core.numbers import parse_int
from ..core.effects import Span
from ..core.limits import Limits, SourceTooLarge
from ..shell import ast

try:  # Optional dependency: the "bash" extra.
    import tree_sitter
    import tree_sitter_bash
except ImportError:  # pragma: no cover - exercised only without the extra
    tree_sitter = None  # type: ignore[assignment]
    tree_sitter_bash = None  # type: ignore[assignment]


class ParserUnavailable(RuntimeError):
    pass


@dataclass
class ParseResult:
    root: ast.Node
    errors: list[ast.Unsupported] = field(default_factory=list)
    # Grammar nodes the conversion did not use: (their type, how many, the first one's span).
    unprocessed: list[tuple[str, int, Span]] = field(default_factory=list)


_NAME_WORD = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")
_COPROC_BODIES = {b"{", b"(", b"((", b"[[", b"if", b"while", b"until", b"for", b"select", b"case"}
_EXTGLOB_START = re.compile(rb"(?<![$<>\\])[?*+@!]\(")
_TERNARY_OFFSET = re.compile(rb"\$\{[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?:(?![-=+?])([^}]*\?[^}]*)\}")
_STATEMENT_SEPARATORS = {";", "&", "\n", ";;", ";&", ";;&"}
_DECLARATION_KEYWORDS = {"export", "local", "declare", "readonly", "typeset"}
_PARAM_OPS = sorted((op for op in ast.ParamOp if op not in {ast.ParamOp.LENGTH, ast.ParamOp.OTHER,
                                                              ast.ParamOp.KEYS, ast.ParamOp.NAMES}),
                    key=lambda op: -len(op.value))
_REDIRECT_OPS = {op.value: op for op in ast.RedirectOp}
_SPECIAL_IN_GAP = re.compile(r"(?<!\\)\$([$!?#@*0-9-])")
_SPECIAL_PARAM = re.compile(r"[0-9]+|[@*#?$!-]|[A-Za-z_][A-Za-z0-9_]*")
_DOUBLE_QUOTE_ESCAPES = {"$", "`", '"', "\\"}
_ANSI_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
                 "f": "\f", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


def _converts(method):  # type: ignore[no-untyped-def]
    """A conversion step: the node it is given is handled (BashParser._unprocessed)."""
    def wrapper(self, node, *args, **kwargs):  # type: ignore[no-untyped-def]
        if node is not None and hasattr(node, "id"):
            self._used.add(node.id)
        return method(self, node, *args, **kwargs)
    wrapper.__name__, wrapper.__doc__ = method.__name__, method.__doc__
    return wrapper


class BashParser:
    def __init__(self, limits: Limits):
        if tree_sitter is None or tree_sitter_bash is None:
            raise ParserUnavailable("install the 'bash' extra: tree-sitter and tree-sitter-bash")
        self.limits = limits
        self._parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_bash.language()))

    # Entry point -------------------------------------------------------------
    def parse(self, source: str) -> ParseResult:
        data = source.encode("utf-8")
        if len(data) > self.limits.source_bytes:
            raise SourceTooLarge(f"source exceeds {self.limits.source_bytes} bytes")
        self._source = data
        self._chars = _char_offsets(source)
        self._errors: list[ast.Unsupported] = []
        self._nodes = 0
        self._extra: list[ast.Word] = []      # words after a redirection's target: see _redirect
        self._heredocs: dict[int, tuple[Any, bytes]] = {}   # placeholder start -> (heredoc node, its source)
        self._used: set[int] = set()          # grammar nodes the conversion handled (see _unprocessed)
        self._accepted: set[int] = set()      # ERROR nodes that are syntax bash accepts, converted as such
        self._read: list[tuple[int, int]] = []    # byte ranges it read as text
        tree = self._parser.parse(data)
        if tree.root_node.has_error:
            # Bash accepts a heredoc that runs to the end of the input; the
            # grammar does not. Supply the missing delimiter and keep the
            # reparse only when it parses better.
            repaired = _close_heredocs(source)
            if repaired != source:
                candidate = self._parser.parse(repaired.encode("utf-8"))
                if _error_count(candidate.root_node) < _error_count(tree.root_node):
                    tree = candidate
                    self._source = repaired.encode("utf-8")
                    self._chars = _char_offsets(repaired)
        self._read_write: set[int] = set()    # byte offsets of "<>" masked as ">>"
        tree = self._mask_unmodeled_syntax(tree)
        if tree.root_node.has_error:
            tree = self._mask_grammar_gaps(tree)
        tree = self._mask_timed_compounds(tree)
        self._negated: set[int] = set()       # start bytes of compound commands after a masked "!"
        tree = self._mask_negated_compounds(tree)
        tree = self._mask_heredocs(tree)
        root = self._statements(tree.root_node.children, tree.root_node)
        return ParseResult(root, self._errors, self._unprocessed(tree.root_node))

    def _unprocessed(self, root: Any) -> list[tuple[str, int, Span]]:
        """Named grammar nodes the conversion neither handled nor read as
        text: syntax that does not reach the analysis (shell/coverage.py
        reports it). Errors and comments are not counted: errors are reported
        as such, comments do nothing."""
        starts, ends = [], []
        for start, end in sorted(self._read):
            if starts and start <= ends[-1]:
                ends[-1] = max(ends[-1], end)
            else:
                starts.append(start)
                ends.append(end)

        def read(node: Any) -> bool:
            index = bisect.bisect_right(starts, node.start_byte) - 1
            return index >= 0 and ends[index] >= node.end_byte

        found: dict[str, list[Any]] = {}
        stack = [root]
        while stack:
            for child in reversed(stack.pop().named_children):
                if child.type in _NOT_CONVERTED or child.is_error or child.is_missing or child.has_error:
                    continue
                if child.id in self._used:
                    stack.append(child)
                elif not read(child):
                    found.setdefault(child.type, []).append(child)
        return [(kind, len(nodes), self._span(nodes[0])) for kind, nodes in found.items()]

    def _mask_unmodeled_syntax(self, tree: Any) -> Any:
        """Syntax the grammar does not know, masked byte for byte (offsets do
        not move) so that the rest parses as bash does; the reparse is kept
        unless it has more errors.

        ``coproc [NAME] command``: the command runs (in the background, its
        input and output piped to the shell, not modeled): ``coproc`` and its
        NAME become blanks and the command is analyzed as written. Reported
        as execution.unknown-syntax.
        Extended globs (``!(x)``, ``+(a|b)``, ``@(..)``, ``*(..)``, ``?(..)``,
        shopt -s extglob): the grammar reads ``(..)`` as a subshell. The
        pattern becomes ``*`` characters, a glob of the same length matching
        any name (more than it does: never less). Reported as
        execution.unknown-syntax.
        ``${v:i?2:0:1}``: a ``?:`` in a substring offset; the ``?`` is parsed as
        ``+`` and read back (_substring_colon splits the offset)."""
        data = self._source
        masked = bytearray(data)
        unmodeled: list[tuple[str, int, int]] = []
        questions: list[int] = []
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            stack.extend(node.children)
            if node.type == "command":
                name = node.child_by_field_name("name")
                words = [c for c in node.children if c.is_named and name is not None and c.start_byte != name.start_byte]
                if name is not None and self._source[name.start_byte:name.end_byte] == b"coproc" and \
                        name.named_children and name.named_children[0].type == "word":
                    end = name.end_byte
                    if len(words) >= 2 and words[0].type == "word" and \
                            _NAME_WORD.fullmatch(data[words[0].start_byte:words[0].end_byte]) and \
                            data[words[1].start_byte:words[1].end_byte] in _COPROC_BODIES:
                        end = words[0].end_byte                    # coproc NAME { ...; }
                    masked[name.start_byte:end] = b" " * (end - name.start_byte)
                    unmodeled.append(("coproc", name.start_byte, end))
        for match in _EXTGLOB_START.finditer(data):
            at = match.start()
            node = tree.root_node.descendant_for_byte_range(at + 1, at + 2)
            types = []
            while node is not None and len(types) < 4:
                types.append(node.type)
                node = node.parent
            if "subshell" not in types and "ERROR" not in types:
                continue                                           # the grammar read it (case patterns, [[ ]])
            close = _closing_paren(data, at + 1)
            if close is None:
                continue
            masked[at:close + 1] = b"*" * (close + 1 - at)
            unmodeled.append(("extended glob pattern", at, close + 1))
        if tree.root_node.has_error:
            for match in _TERNARY_OFFSET.finditer(data):
                inside = match.group(1).decode("utf-8", errors="replace")
                split = _substring_colon(inside)
                split_at = None if split is None else match.start(1) + len(inside[:split].encode())
                for index in range(match.start(1), match.end(1)):
                    if data[index:index + 1] in (b"?", b":") and index != split_at:
                        questions.append(index)                   # read back as written
                        masked[index] = 0x2B                       # "+": the grammar takes one ":" only
        if bytes(masked) == data:
            return tree
        candidate = self._parser.parse(bytes(masked))
        if _error_count(candidate.root_node) > _error_count(tree.root_node):
            return tree
        for index in questions:
            masked[index] = data[index]
        self._source = bytes(masked)
        for description, start, end in unmodeled:
            self._errors.append(ast.Unsupported(description, False, self._range_span(start, end)))
        return candidate

    def _mask_timed_compounds(self, tree: Any) -> Any:
        """``time { ...; }``, ``time ( ... )``, ``time ! x``, ``time if ...``:
        the reserved word times a compound command, which the grammar does
        not take after it. ``time`` (with ``-p``, ``--``) becomes spaces, so
        the command runs as written alone (see _untimed); the reparse is kept
        only when it has fewer errors."""
        data = self._source
        if b"time" not in data:
            return tree
        masked = bytearray(data)
        for match in _TIMED_COMPOUND.finditer(data):
            # Only a "time" the grammar took for a command name or could not parse: not quoted text.
            node = tree.root_node.descendant_for_byte_range(match.start(1), match.start(1) + 4)
            parents = []
            while node is not None:
                parents.append(node.type)
                node = node.parent
            if "ERROR" not in parents and "command_name" not in parents[:3]:
                continue
            masked[match.start(1):match.end(1)] = b" " * (match.end(1) - match.start(1))
        if bytes(masked) == data:
            return tree
        candidate = self._parser.parse(bytes(masked))
        if _error_count(candidate.root_node) > _error_count(tree.root_node):
            return tree
        self._source = bytes(masked)
        return candidate

    def _mask_grammar_gaps(self, tree: Any) -> Any:
        """Syntax bash accepts and the grammar does not, masked byte for byte
        (offsets do not move) and parsed again; the reparse is kept only
        when it has fewer errors.

        ``<>``: the grammar leaves its ``<`` or ``>`` as a one-byte ERROR. It
        becomes ``>>`` (open without truncating), and _redirect reads it back
        as READ_WRITE from :attr:`_read_write`.
        ``;;&`` and ``;&`` ending the last case item (before ``esac``): with
        no item after them, they do what ``;;`` does, and become that.
        A ``{`` glued to a command word (``{r,}m -rf /etc``): the grammar
        takes it for the start of a ``{ list }``. It is parsed as ``_`` and
        read back as ``{``: the word is brace-expanded (bash/braces.py).
        A ``[`` command its test grammar rejects (``[ a b c ] || rm x``):
        bash runs it (status 2, "too many arguments") and goes on. It is
        parsed as ``_`` and read back as ``[``: a plain command, the test
        builtin."""
        data = self._source
        masked = bytearray(data)
        read_write: set[int] = set()
        braces: list[int] = []
        brackets: list[int] = []
        for node in _error_nodes(tree.root_node):
            for brace in _glued_braces(node):
                masked[brace] = 0x5F                            # "_"
                braces.append(brace)
            for bracket in self._bad_tests(node):
                masked[bracket] = 0x5F                          # "_", read back as "["
                brackets.append(bracket)
            if node.end_byte - node.start_byte == 1:
                start = node.start_byte - 1 if data[node.start_byte:node.start_byte + 1] == b">" else node.start_byte
                if start >= 0 and data[start:start + 2] == b"<>":
                    masked[start:start + 2] = b">>"
                    read_write.add(start)
                continue
            for match in re.finditer(rb"(;;&|;&)(\s*esac)\b", data[node.start_byte:node.end_byte]):
                at = node.start_byte + match.start(1)
                masked[at:at + len(match.group(1))] = b";; " if match.group(1) == b";;&" else b";;"
        if bytes(masked) == data:
            return tree
        candidate = self._parser.parse(bytes(masked))
        if _error_count(candidate.root_node) >= _error_count(tree.root_node):
            return tree
        for brace in braces:
            masked[brace] = 0x7B                                # the text read back is "{"
        for bracket in brackets:
            masked[bracket] = 0x5B                              # "["
        self._source, self._read_write = bytes(masked), read_write
        return candidate

    def _bad_tests(self, error: Any) -> list[int]:
        """``[`` tokens the grammar left loose in an ERROR node, followed by
        a blank: a test command it rejected."""
        return [child.start_byte for child in error.children
                if child.type == "[" and not child.is_named
                and self._source[child.end_byte:child.end_byte + 1] in (b" ", b"\t")]

    def _mask_negated_compounds(self, tree: Any) -> Any:
        """``! { ...; }``, ``! if ...; fi``, ``! while ...``: the grammar takes
        the reserved word after ``!`` for a command name, and the rest of the
        construct for loose words (``then``, ``fi``), so its body is lost.
        The ``!`` is masked as a blank (offsets do not move) and the source
        parsed again; _statement negates the construct that starts where the
        command name did."""
        starts = []
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type == "negated_command" and node.named_children:
                inner = node.named_children[0]
                name = inner.child_by_field_name("name") if inner.type == "command" else None
                if name is not None and self._text(name) in _COMPOUND_OPENERS and \
                        self._source[node.start_byte:node.start_byte + 1] == b"!":
                    starts.append((node.start_byte, name.start_byte))
                    continue
            stack.extend(node.children)
        if not starts:
            return tree
        masked = bytearray(self._source)
        for bang, _ in starts:
            masked[bang] = 0x20
        self._source = bytes(masked)
        self._negated = {start for _, start in starts}
        return self._parser.parse(self._source)

    def _mask_heredocs(self, tree: Any) -> Any:
        """tree-sitter-bash reads what follows a heredoc on its line as part
        of it, and often wrongly: ``cat <<EOF | sh``, ``&& rm x``, ``; rm x``,
        ``2>&1 | tail``, a delimiter glued to ``|`` are lost or become words.
        Then the heredocs are found by :func:`_scan_heredocs` and the source
        is parsed again with each masked, byte for byte: the operator and
        delimiter become a redirect from a placeholder file (``<<'EOF'`` is
        ``<______``) and the body and delimiter lines become blanks. Offsets
        do not move. Each heredoc's own node comes from a parse of a copy
        that keeps only it (``<<EOF``, its body and its delimiter line);
        _redirect reads the placeholder back as it."""
        data = self._source
        if b"<<" not in data:
            return tree
        found = _scan_heredocs(data)
        if not found:
            return tree
        def line_end(at: int) -> int:
            end = data.find(b"\n", at)
            return end if end >= 0 else len(data)
        trailing = any(data[h.word_end:line_end(h.word_end)].strip(b" \t") for h in found)
        if not trailing and not tree.root_node.has_error:
            return tree
        masked = bytearray(data)
        originals: dict[int, tuple[Any, bytes]] = {}
        blank = data.translate(_BLANK)
        newlines = [i for i, b in enumerate(data) if b == 0x0A]
        for heredoc in found:
            masked[heredoc.start:heredoc.word_end] = b"<" + b"_" * (heredoc.word_end - heredoc.start - 1)
            alone = bytearray(blank)
            alone[heredoc.start:heredoc.word_end] = data[heredoc.start:heredoc.word_end]
            line_start = data.rfind(b"\n", 0, heredoc.start) + 1
            if line_start == heredoc.start:
                return tree                                     # "<<EOF cmd": no room for a command
            alone[line_start] = 0x3A                            # ":" <<EOF: the grammar wants a command
            alone[heredoc.body_start:heredoc.end] = data[heredoc.body_start:heredoc.end]
            for index in range(heredoc.body_start, heredoc.end):
                if masked[index] != 0x0A:
                    masked[index] = 0x20
            # Only the heredoc's own lines are parsed (the rest is blank); offsets stay those of the source.
            first_row = bisect.bisect_left(newlines, line_start)
            last_row = bisect.bisect_left(newlines, heredoc.end)
            last_column = heredoc.end - (newlines[last_row - 1] + 1 if last_row else 0)
            self._parser.included_ranges = [tree_sitter.Range((first_row, 0), (last_row, last_column), line_start, heredoc.end)]
            try:
                parsed = self._parser.parse(bytes(alone))
            finally:
                self._parser.included_ranges = []
            node = next((h for h in _heredoc_nodes(parsed) if h.start_byte <= heredoc.start < h.end_byte), None)
            if node is None:
                return tree
            originals[heredoc.start] = (node, bytes(alone))
        candidate = self._parser.parse(bytes(masked))
        if _error_count(candidate.root_node) > _error_count(tree.root_node):
            return tree
        self._source, self._heredocs = bytes(masked), originals
        return candidate

    # Helpers -----------------------------------------------------------------
    def _span(self, node: Any) -> Span:
        return Span(self._chars[node.start_byte], self._chars[node.end_byte])

    def _range_span(self, start: int, end: int) -> Span:
        return Span(self._chars[start], self._chars[end])

    def _text(self, node: Any) -> str:
        self._read.append((node.start_byte, node.end_byte))
        return self._source[self._start(node):node.end_byte].decode("utf-8", errors="replace")

    def _start(self, node: Any) -> int:
        """Where ``node`` really starts. Inside strings the grammar lets the
        opening ``$(``/``${`` token swallow preceding whitespace."""
        start = node.start_byte
        if node.type in _DOLLAR_NODES:
            while start < node.end_byte and self._source[start:start + 1] in (b" ", b"\t", b"\n"):
                start += 1
        return start

    def _bytes(self, start: int, end: int) -> str:
        self._read.append((start, end))
        return self._source[start:end].decode("utf-8", errors="replace")

    def _count(self) -> None:
        self._nodes += 1
        if self._nodes > self.limits.source_nodes:
            raise SourceTooLarge(f"syntax tree exceeds {self.limits.source_nodes} nodes")

    def _unsupported(self, node: Any, description: str, error: bool = False) -> ast.Unsupported:
        self._read.append((node.start_byte, node.end_byte))      # reported as unsupported: not a gap
        result = ast.Unsupported(description, error, self._span(node))
        self._errors.append(result)
        return result

    # Statements --------------------------------------------------------------
    def _statements(self, children: Any, parent: Any) -> ast.Node:
        self._used.add(parent.id)
        items: list[ast.Node] = []
        background: list[bool] = []
        lines: list[bool] = []
        previous_end: int | None = None
        for child in children:
            if not child.is_named:
                if child.type == "&" and items:
                    background[-1] = True
                continue
            if child.type in {"comment", "heredoc_body"}:
                continue
            items.append(self._statement(child))
            background.append(False)
            lines.append(previous_end is not None and b"\n" in self._source[previous_end:child.start_byte])
            previous_end = child.end_byte
        if len(items) == 1 and not background[0]:
            return items[0]
        return ast.Sequence(tuple(items), tuple(background), self._span(parent), tuple(lines))

    @_converts
    def _statement(self, node: Any) -> ast.Node:
        self._count()
        if node.is_error or node.is_missing or node.type == "ERROR":
            return self._unsupported(node, "syntax error", error=True)
        method = getattr(self, "_stmt_" + node.type, None)
        if method is None:
            return self._unsupported(node, f"unsupported statement: {node.type}")
        result: ast.Node = method(node)
        if node.start_byte in self._negated and not isinstance(result, ast.Unsupported):
            self._negated.discard(node.start_byte)             # "! if ...": see _mask_negated_compounds
            result = ast.Pipeline((result,), True, (), self._span(node))
        if node.has_error and not isinstance(result, ast.Unsupported) and not self._all_accepted(node):
            # A nested ERROR may have swallowed text; the parts we kept still run.
            self._errors.append(ast.Unsupported("syntax error inside statement", True, self._span(node)))
        return result

    def _all_accepted(self, node: Any) -> bool:
        errors = _error_nodes(node)
        return bool(errors) and all(error.id in self._accepted for error in errors)

    @_converts
    def _stmt_command(self, node: Any) -> ast.Node:
        name = node.child_by_field_name("name")
        if name is not None and node.children and node.children[0] == name:
            word = self._text(name)
            if word in _CLOSERS:
                # A reserved word that ends a construct, where a command starts: bash -n
                # rejects the line ("echo a; fi"). Quoted, escaped or after an assignment
                # ("fi", \fi, x=1 fi) it is an ordinary word, and tree-sitter-bash keeps it one.
                return self._unsupported(node, f"unexpected '{word}'", error=True)
        assignments: list[ast.Assignment] = []
        words: list[ast.Word] = []
        redirects: list[ast.Redirect] = []
        previous_end = -1          # end byte of the last word or assignment
        for index, child in enumerate(node.children):
            name = node.field_name_for_child(index)
            if child.type == "variable_assignment" and not words:
                assignments.append(self._assignment(child))
                previous_end = child.end_byte
                continue
            if child.type in {"file_redirect", "herestring_redirect", "heredoc_redirect"}:
                redirects.extend(self._redirect(child))
                words.extend(self._take_extra())
                previous_end = -1
                continue
            if name == "name":
                inner = child.named_children[0] if len(child.named_children) == 1 else child
                if (inner.type == "arithmetic_expansion" and self._text(inner).startswith("((")
                        and len(node.named_children) == 1):
                    # "while ((i < 3))": the grammar reads the arithmetic
                    # command as a command named by an expansion.
                    return ast.ArithCommand(self._text(inner)[2:-2], self._span(node))
                word = self._word(inner) if inner is not child else self._word_of_children(child)
            elif name == "argument" or (child.is_named and (words or assignments)):
                word = self._word(child)
            else:
                continue
            if child.start_byte == previous_end:
                # The grammar sometimes splits one word in two ("$W/a:$W/b"):
                # shell words never touch, so touching pieces are one word.
                if words:
                    words[-1] = _merge_words(words[-1], word)
                elif assignments and assignments[-1].value is not None:
                    last = assignments[-1]
                    assignments[-1] = dataclasses.replace(last, value=_merge_words(last.value, word))  # type: ignore[arg-type]
                else:
                    words.append(word)
            else:
                assignment = _as_assignment(word) if not words and assignments else None
                if assignment is not None:
                    assignments.append(assignment)
                else:
                    words.append(word)
            previous_end = child.end_byte
        if not assignments:
            assignments, words = _timed_assignments(words)
        words = _untimed(words)
        return ast.SimpleCommand(tuple(assignments), tuple(words), tuple(redirects), self._span(node))

    @_converts
    def _word_of_children(self, node: Any) -> ast.Word:
        return ast.Word(tuple(self._parts_between(node, node.start_byte, node.end_byte, quoted=False)), self._span(node))

    @_converts
    def _stmt_file_redirect(self, node: Any) -> ast.Node:
        """A command of redirections only (``< f``, ``> f``): the grammar gives
        the redirection alone. Its files are opened and nothing runs; ``$(< f)``
        is the file's content (BashInterpreter.capture)."""
        redirects = self._redirect(node)
        return ast.SimpleCommand((), tuple(self._take_extra()), tuple(redirects), self._span(node))

    _stmt_herestring_redirect = _stmt_file_redirect

    @_converts
    def _stmt_variable_assignment(self, node: Any) -> ast.Node:
        return ast.SimpleCommand((self._assignment(node),), (), (), self._span(node))

    @_converts
    def _stmt_variable_assignments(self, node: Any) -> ast.Node:
        assignments = tuple(self._assignment(c) for c in node.named_children if c.type == "variable_assignment")
        return ast.SimpleCommand(assignments, (), (), self._span(node))

    @_converts
    def _stmt_declaration_command(self, node: Any) -> ast.Node:
        keyword = node.children[0].type
        options: list[ast.Word] = []
        operands: list[ast.Assignment | ast.Word] = []
        for child in node.named_children:
            if child.type == "variable_assignment":
                operands.append(self._assignment(child))
            elif child.type == "word" and self._text(child).startswith(("-", "+")) and not operands:
                options.append(self._word(child))
            else:
                operands.append(self._word(child))
        if keyword not in _DECLARATION_KEYWORDS:
            return self._unsupported(node, f"unsupported declaration: {keyword}")
        return ast.Declaration(keyword, tuple(options), tuple(operands), self._span(node))

    @_converts
    def _stmt_unset_command(self, node: Any) -> ast.Node:
        words = [ast.Word((ast.Lit(node.children[0].type, True),), self._span(node.children[0]))]
        words.extend(self._word(c) for c in node.named_children)
        return ast.SimpleCommand((), tuple(words), (), self._span(node))

    @_converts
    def _stmt_redirected_statement(self, node: Any) -> ast.Node:
        body = node.child_by_field_name("body")
        redirects: list[ast.Redirect] = []
        children = node.children
        for index, child in enumerate(children):
            following = children[index + 1] if index + 1 < len(children) else None
            if child.type == "ERROR" and self._text(child) == "<<" and following is not None and \
                    following.type == "file_redirect" and following.start_byte == child.end_byte and \
                    following.children and following.children[0].type == "<":
                # "{ ...; } <<< x", "( ... ) <<< x": the grammar reads "<<<" after a group as an
                # error "<<" and a redirection "< x". It is a here-string of x.
                self._accepted.add(child.id)
                self._used.update((following.id, following.children[0].id))
                word = following.named_children[-1]
                redirects.append(ast.Redirect(ast.RedirectOp.HERESTRING, None, None, self._word(word),
                                              self._span(following)))
                continue
            if index and children[index - 1].id in self._accepted:
                continue                                   # the "< x" of that here-string
            # A here-string after a compound command ("done <<< hi") has no field name.
            if node.field_name_for_child(index) == "redirect" or \
                    child.type == "herestring_redirect" and child is not body:
                redirects.extend(self._redirect(child))
        extra = tuple(self._skipped_words(node, body)) + tuple(self._take_extra())
        if body is None:
            # Only redirections, e.g. "> file": truncates the file and runs nothing.
            # "> out echo hi": the words after the target are the command.
            return ast.SimpleCommand((), extra, tuple(redirects), self._span(node))
        inner = self._statement(body)
        if extra:
            inner = self._append_words(inner, extra, node)
        if isinstance(inner, ast.SimpleCommand):
            words, redirects = _fd_variables(inner.words, redirects)
            inner = dataclasses.replace(inner, words=words)
        if body.type in {"list", "pipeline", "negated_command"}:
            # The grammar attaches "a && b > f", "a | b > f" and "! a > f" redirections
            # to the whole list; in Bash they belong to the last command only.
            return _redirect_last(inner, tuple(redirects), self._span(node))
        return _attach(inner, tuple(redirects), self._span(node))

    @_converts
    def _skipped_words(self, node: Any, body: Any) -> list[ast.Word]:
        """Plain words the grammar leaves out of every node: before a
        heredoc, "psql -f - <<EOF" loses its "-", and so does the last
        command of a list or pipeline ("git add x && git commit -F - <<EOF")."""
        last = body
        while last is not None and last.type in {"list", "pipeline"} and last.named_children:
            last = last.named_children[-1]
        if last is None or last.type != "command":
            return []
        words: list[ast.Word] = []
        position = body.end_byte
        for child in node.children:
            if child.start_byte < position:
                continue
            gap = self._source[position:child.start_byte]
            for match in re.finditer(rb"[^\s'\"$`\\<>|&;()]+", gap):
                start, end = position + match.start(), position + match.end()
                words.append(ast.Word(tuple(_unquoted_word(match.group().decode("utf-8", errors="replace"))),
                                      self._range_span(start, end)))
            position = child.end_byte
        return words

    @_converts
    def _stmt_list(self, node: Any) -> ast.Node:
        named = node.named_children
        operator = next(c.type for c in node.children if not c.is_named and c.type in {"&&", "||"})
        connector = ast.Connector.AND if operator == "&&" else ast.Connector.OR
        return ast.AndOr(self._statement(named[0]), connector, self._statement(named[-1]), self._span(node))

    @_converts
    def _stmt_pipeline(self, node: Any) -> ast.Node:
        commands: list[ast.Node] = []
        stderr: list[bool] = []
        negated = False
        for child in node.children:
            if not child.is_named:
                if child.type in {"|", "|&"}:
                    stderr.append(child.type == "|&")
                continue
            if not commands and child.type == "negated_command":
                negated = True
                self._used.add(child.id)            # "! a | b": the "!" negates the whole pipeline
                child = child.named_children[0]
            commands.append(self._statement(child))
        return ast.Pipeline(tuple(commands), negated, tuple(stderr), self._span(node))

    @_converts
    def _stmt_negated_command(self, node: Any) -> ast.Node:
        inner = self._statement(node.named_children[0])
        if isinstance(inner, ast.Pipeline) and not inner.negated:
            return ast.Pipeline(inner.commands, True, inner.stderr_piped, self._span(node))
        return ast.Pipeline((inner,), True, (), self._span(node))

    @_converts
    def _stmt_subshell(self, node: Any) -> ast.Node:
        return ast.Subshell(self._statements(node.children, node), self._span(node))

    @_converts
    def _stmt_compound_statement(self, node: Any) -> ast.Node:
        opener = node.children[0] if node.children else None
        if opener is not None and opener.type == "{":
            following = self._source[opener.end_byte:opener.end_byte + 1].decode("latin-1")
            if following and following not in _METACHARACTERS:
                # "{" is a reserved word only as a word of its own: bash reads "{:" or
                # "{echo" as a command word, and the line is a syntax error (:(){:|:&};:).
                return self._unsupported(node, "'{' is not followed by a blank, so it is not a block", error=True)
        return ast.Group(self._statements(node.children, node), self._span(node))

    @_converts
    def _stmt_do_group(self, node: Any) -> ast.Node:
        return self._statements(node.children, node)

    @_converts
    def _stmt_if_statement(self, node: Any) -> ast.Node:
        clauses: list[tuple[ast.Node, ast.Node]] = []
        otherwise: ast.Node | None = None
        condition, body = self._split_then(node, [c for c in node.children if c.type not in {"elif_clause", "else_clause"}])
        clauses.append((condition, body))
        for child in node.named_children:
            if child.type == "elif_clause":
                clauses.append(self._split_then(child, child.children))
            elif child.type == "else_clause":
                otherwise = self._statements(child.children, child)
        return ast.If(tuple(clauses), otherwise, self._span(node))

    @_converts
    def _split_then(self, node: Any, children: list[Any]) -> tuple[ast.Node, ast.Node]:
        position = next((i for i, c in enumerate(children) if not c.is_named and c.type == "then"), len(children))
        return self._statements(children[:position], node), self._statements(children[position + 1:], node)

    @_converts
    def _stmt_for_statement(self, node: Any) -> ast.Node:
        variable = self._text(node.child_by_field_name("variable"))
        has_in = any(not c.is_named and c.type == "in" for c in node.children)
        items = None
        if has_in:
            items = tuple(self._word(node.children[i]) for i in range(node.child_count)
                          if node.field_name_for_child(i) == "value")
        body = self._statement(node.child_by_field_name("body"))
        return ast.ForIn(variable, items, body, self._span(node), select=node.children[0].type == "select")

    @_converts
    def _stmt_c_style_for_statement(self, node: Any) -> ast.Node:
        def arith(name: str) -> ast.Node | None:
            # A field may hold several comma-separated parts: i=0,j=2.
            parts = [node.children[i] for i in range(node.child_count) if node.field_name_for_child(i) == name]
            if not parts:
                return None
            text = self._bytes(self._start(parts[0]), parts[-1].end_byte)
            return ast.ArithCommand(text, self._range_span(parts[0].start_byte, parts[-1].end_byte))
        body = self._statement(node.child_by_field_name("body"))
        initializer, condition, update = arith("initializer"), arith("condition"), arith("update")
        loop: ast.Node = ast.While(condition or ast.ArithCommand("1", self._span(node)), body, False, self._span(node),
                                   update)
        if initializer is not None:
            loop = ast.Sequence((initializer, loop), (False, False), self._span(node))
        return loop

    @_converts
    def _stmt_while_statement(self, node: Any) -> ast.Node:
        until = node.children[0].type == "until"
        conditions = [node.children[i] for i in range(node.child_count) if node.field_name_for_child(i) == "condition"]
        body = self._statement(node.child_by_field_name("body"))
        return ast.While(self._statements(conditions, node), body, until, self._span(node))

    @_converts
    def _stmt_case_statement(self, node: Any) -> ast.Node:
        subject = self._word(node.child_by_field_name("value"))
        arms: list[ast.CaseArm] = []
        for item in node.named_children:
            if item.type != "case_item":
                continue
            self._used.add(item.id)
            patterns: list[ast.Word] = []
            statements: list[Any] = []
            terminator = ast.CaseTerminator.BREAK
            seen_paren = False
            for index, child in enumerate(item.children):
                field_name = item.field_name_for_child(index)
                if field_name == "value":
                    patterns.append(self._word(child))
                elif not child.is_named and child.type == ")":
                    seen_paren = True
                elif field_name in {"termination", "fallthrough"}:
                    terminator = {";;": ast.CaseTerminator.BREAK, ";&": ast.CaseTerminator.FALLTHROUGH,
                                  ";;&": ast.CaseTerminator.CONTINUE_MATCHING}[child.type]
                elif seen_paren:
                    statements.append(child)
            body = self._statements(statements, item) if any(c.is_named for c in statements) else None
            arms.append(ast.CaseArm(tuple(patterns), body, terminator))
        return ast.Case(subject, tuple(arms), self._span(node))

    @_converts
    def _stmt_function_definition(self, node: Any) -> ast.Node:
        name = self._text(node.child_by_field_name("name"))
        body = self._statement(node.child_by_field_name("body"))
        if isinstance(body, ast.Unsupported) and body.error:
            return body              # bash defines nothing from a body it cannot parse
        return ast.FunctionDef(name, body, self._span(node))

    @_converts
    def _stmt_test_command(self, node: Any) -> ast.Node:
        opener = node.children[0].type
        inner = [c for c in node.named_children]
        if opener == "((":
            return ast.ArithCommand(self._bytes(node.children[0].end_byte, node.children[-1].start_byte), self._span(node))
        if len(inner) != 1:
            return self._unsupported(node, "unsupported test expression")
        expression = self._test(inner[0])
        if opener == "[":
            # The "[" builtin: keep it a command so its arguments expand normally.
            words = [ast.Word((ast.Lit("[", True),), self._span(node.children[0]))]
            words.extend(self._test_words(inner[0]))
            words.append(ast.Word((ast.Lit("]", True),), self._span(node.children[-1])))
            return ast.SimpleCommand((), tuple(words), (), self._span(node))
        return ast.TestCommand(expression, self._span(node))

    @_converts
    def _test_words(self, node: Any) -> list[ast.Word]:
        if node.type in {"unary_expression", "binary_expression", "parenthesized_expression"}:
            words: list[ast.Word] = []
            for child in node.children:
                if child.is_named and child.type != "test_operator":
                    words.extend(self._test_words(child))
                else:
                    words.append(ast.Word((ast.Lit(self._text(child), True),), self._span(child)))
            return words
        return [self._word(node)]

    @_converts
    def _test(self, node: Any) -> ast.TestExpr:
        span = self._span(node)
        if node.type == "parenthesized_expression":
            return self._test(node.named_children[0])
        if node.type == "unary_expression":
            operator = node.child_by_field_name("operator") or node.children[0]
            operand = node.named_children[-1]
            if self._text(operator) == "!":
                return ast.TestExpr(ast.TestOp.NOT, (self._test(operand),), (), span)
            op_word = ast.Word((ast.Lit(self._text(operator), True),), self._span(operator))
            return ast.TestExpr(None, (), (op_word, self._word(operand)), span)
        if node.type == "binary_expression":
            operator = self._text(node.child_by_field_name("operator"))
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if operator in {"&&", "||", "-a", "-o"}:
                op = ast.TestOp.AND if operator in {"&&", "-a"} else ast.TestOp.OR
                return ast.TestExpr(op, (self._test(left), self._test(right)), (), span)
            op_word = ast.Word((ast.Lit(operator, True),), span)
            return ast.TestExpr(None, (), (self._word(left), op_word, self._word(right)), span)
        return ast.TestExpr(None, (), (self._word(node),), span)

    # Assignments and redirections ---------------------------------------------
    @_converts
    def _assignment(self, node: Any) -> ast.Assignment:
        name_node = node.child_by_field_name("name")
        value_node = node.child_by_field_name("value")
        append = any(not c.is_named and c.type == "+=" for c in node.children)
        if name_node is not None and name_node.type == "subscript":
            # a[i]=v: element assignment; tracked as the whole array changing.
            self._used.add(name_node.id)
            name = self._text(name_node.child_by_field_name("name"))
            index_node = name_node.child_by_field_name("index")
            index = self._word(index_node) if index_node is not None else ast.Word((), self._span(name_node))
            value = self._word(value_node) if value_node is not None else None
            return ast.Assignment(name, value, append, self._span(node), index=index)
        name = self._text(name_node) if name_node is not None else ""
        if value_node is not None and value_node.type == "array":
            self._used.add(value_node.id)
            elements = tuple(self._word(c) for c in value_node.named_children if c.type != "comment")
            return ast.Assignment(name, None, append, self._span(node), array=elements)
        value = self._word(value_node) if value_node is not None else None
        return ast.Assignment(name, value, append, self._span(node))

    @_converts
    def _redirect(self, node: Any) -> list[ast.Redirect]:
        span = self._span(node)
        if node.type == "herestring_redirect":
            body = self._word(node.named_children[-1])
            return [ast.Redirect(ast.RedirectOp.HERESTRING, self._descriptor(node), None, body, span)]
        if node.type == "heredoc_redirect":
            return self._heredoc(node)
        original = next((self._heredocs[c.start_byte] for c in node.children if c.start_byte in self._heredocs), None)
        if original is not None:
            # A masked heredoc (_mask_heredocs): words after it are arguments.
            destinations = [c for i, c in enumerate(node.children) if node.field_name_for_child(i) == "destination"]
            if destinations:
                self._used.add(destinations[0].id)     # the placeholder: the heredoc's own node stands for it
            self._extra.extend(self._word(child) for child in destinations[1:])
            fd = self._descriptor(node)
            redirects = self._heredoc(*original)
            return [dataclasses.replace(r, fd=fd) for r in redirects]
        fd = None
        op = None
        destinations = []
        close = None
        for index, child in enumerate(node.children):
            field_name = node.field_name_for_child(index)
            if field_name == "descriptor":
                fd = self._fd_number(node, child)
            elif field_name == "destination":
                destinations.append(child)
            elif not child.is_named and child.type in ("<&-", ">&-"):
                close = child.type
            elif not child.is_named and child.type in _REDIRECT_OPS:
                op = _REDIRECT_OPS[child.type]
                if child.start_byte in self._read_write:
                    op = ast.RedirectOp.READ_WRITE          # "<>", masked as ">>"
        # The grammar puts the words after a redirection in its node ("ls > a b":
        # b is an argument of ls); only the first destination is the target.
        if close is not None:
            # <&- and >&-: close the descriptor ("duplicate" it to "-").
            op = ast.RedirectOp.DUPLICATE_INPUT if close == "<&-" else ast.RedirectOp.DUPLICATE_OUTPUT
            target: ast.Word | None = ast.Word((ast.Lit("-", False),), span)
            extra = destinations
        else:
            target = self._word(destinations[0]) if destinations else None
            extra = destinations[1:]
        self._extra.extend(self._word(child) for child in extra)
        if op is None:
            text = self._text(node)
            op = ast.RedirectOp.WRITE if ">" in text else ast.RedirectOp.READ
        return [ast.Redirect(op, fd, target, None, span)]

    def _append_words(self, inner: ast.Node, words: tuple[ast.Word, ...], node: Any) -> ast.Node:
        appended = _with_words(inner, words)
        if appended is None:
            # "{ ls; } > a b": a syntax error in bash.
            self._errors.append(ast.Unsupported(f"unexpected word after a redirection: {self._text(node)}", True,
                                                self._span(node)))
            return inner
        return appended

    def _take_extra(self) -> list[ast.Word]:
        """Words the last redirections carried (see _redirect)."""
        words, self._extra = self._extra, []
        return words

    @_converts
    def _heredoc(self, node: Any, alone: bytes | None = None, *, follows: bool = True) -> list[ast.Redirect]:
        if alone is not None:
            # A masked heredoc: its node and text come from the copy that keeps only it.
            current, self._source = self._source, alone
            try:
                return self._heredoc(node, follows=False)
            finally:
                self._source = current
        start = next((c for c in node.children if c.type == "heredoc_start"), None)
        body = next((c for c in node.children if c.type == "heredoc_body"), None)
        strip_tabs = any(not c.is_named and c.type == "<<-" for c in node.children)
        delimiter = self._text(start) if start is not None else ""
        quoted = any(q in delimiter for q in "'\"\\")
        if body is None:
            word = ast.Word((), self._span(node))
        elif quoted:
            word = ast.Word((ast.Lit(self._text(body), True),), self._span(body))
        else:
            parts = self._parts_between(body, body.start_byte, body.end_byte, quoted=True, heredoc=True)
            word = ast.Word(tuple(parts), self._span(body))
        if strip_tabs:
            word = ast.Word(_strip_heredoc_tabs(word.parts), word.span)
        redirects = [ast.Redirect(ast.RedirectOp.HEREDOC, self._descriptor(node), None, word, self._span(node))]
        for index, child in enumerate(node.children if follows else ()):
            if child.type in {"file_redirect", "herestring_redirect"}:
                redirects.extend(self._redirect(child))
            elif node.field_name_for_child(index) == "argument":
                self._extra.append(self._word(child))      # cat <<EOF a b: a and b are cat's arguments
        return redirects

    def _fd_number(self, node: Any, child: Any) -> int | None:
        """The descriptor before an operator. The grammar loses digits after a
        leading 0 (``00<``: an empty descriptor and an error); bash reads them
        all as one number."""
        text = self._text(child)
        if not text.isdigit():
            op = next((c for c in node.children if not c.is_named and c.start_byte >= child.start_byte), None)
            text = self._source[node.start_byte:op.start_byte if op is not None else child.end_byte] \
                .decode("utf-8", errors="replace").strip()
        return parse_int(text) if text.isdigit() and text.isascii() else None

    def _descriptor(self, node: Any) -> int | None:
        """The descriptor written before a heredoc or herestring (2<<EOF)."""
        fd = next((c for c in node.children if c.type == "file_descriptor"), None)
        return parse_int(self._text(fd)) if fd is not None and self._text(fd).isdigit() else None

    # Words ---------------------------------------------------------------------
    @_converts
    def _word(self, node: Any) -> ast.Word:
        self._count()
        return ast.Word(tuple(self._parts(node, quoted=False)), self._span(node))

    @_converts
    def _parts(self, node: Any, quoted: bool) -> list[ast.Part]:
        kind = node.type
        if kind == "extglob_pattern" and _EXTGLOB_START.search(self._source[node.start_byte:node.end_byte]):
            # case x in @(a|b)): matched as bash does with extglob on, not modeled: it may match.
            self._unsupported(node, "extended glob pattern")
            return [ast.Unknown("extended glob pattern")]
        if kind in {"word", "number", "extglob_pattern", "regex", "variable_name", "test_operator"}:
            return _unquoted_word(self._text(node)) if not quoted else [ast.Lit(_unescape_double(self._text(node)), True)]
        if kind == "string":
            # "" is a quoted empty field: it stays one (empty) argument.
            return self._parts_between(node, node.start_byte + 1, node.end_byte - 1, quoted=True) or [ast.Lit("", True)]
        if kind == "translated_string":
            return self._parts_between(node, node.start_byte + 2, node.end_byte - 1, quoted=True) or [ast.Lit("", True)]
        if kind == "raw_string":
            return [ast.Lit(self._text(node)[1:-1], True)]
        if kind == "ansi_c_string":
            return [ast.Lit(_ansi_c(self._text(node)[2:-1]), True)]
        if kind == "string_content":
            return [ast.Lit(_unescape_double(self._text(node)), True)]
        if kind == "concatenation":
            return self._parts_between(node, node.start_byte, node.end_byte, quoted=quoted)
        if kind == "simple_expansion":
            name = self._text(node)[1:]
            if len(name) > 1 and name.isdigit() and name.isascii():
                # $10 is $1 then "0": without braces a positional parameter is one digit.
                return [ast.Param(name[0], quoted, bare=True), ast.Lit(name[1:], quoted)]
            return [ast.Param(name, quoted, bare=True)]
        if kind == "brace_expression":
            return [ast.Lit(self._text(node), quoted)]         # {1..3}: expanded with the word (bash/braces.py)
        if kind == "expansion":
            return [self._expansion(node, quoted)]
        if kind == "command_substitution":
            body = [c for c in node.children if c.is_named]
            return [ast.CommandSub(self._statements(body, node) if body else
                                   ast.Sequence((), (), self._span(node)), quoted)]
        if kind == "arithmetic_expansion":
            text = self._text(node)
            inner = text[3:-2] if text.startswith("$((") else text[2:-2] if text.startswith("((") else text[2:-1]
            return [ast.Arith(inner, quoted)]
        if kind == "process_substitution":
            body = [c for c in node.children if c.is_named]
            direction = ast.ProcessDirection.INPUT if self._text(node).startswith("<") else ast.ProcessDirection.OUTPUT
            return [ast.ProcessSub(self._statements(body, node), direction)]
        if kind == "array":
            self._unsupported(node, "array literal in word position")
            return [ast.Unknown("array literal")]
        self._unsupported(node, f"unsupported word: {kind}")
        return [ast.Unknown(kind)]

    @_converts
    def _parts_between(self, node: Any, start: int, end: int, *, quoted: bool, heredoc: bool = False) -> list[ast.Part]:
        """Parts for the byte range [start, end) of ``node``: named children
        are converted, and the source text between them is literal."""
        parts: list[ast.Part] = []
        position = start
        for child in node.children:
            if child.end_byte <= start or child.start_byte >= end:
                continue
            if not child.is_named:
                continue
            if child.type in _PLAIN_TEXT and not child.named_children:
                # Plain text: read with the text around it, so that a backslash before it escapes it
                # (\/ in ${x/\/e/E}) and a node crossing the range's ends is cut there.
                self._used.add(child.id)
                continue
            child_start = self._start(child)
            if child_start > position:
                parts.extend(self._text_gap(self._bytes(position, child_start), position, quoted, heredoc))
            if child.type in {"heredoc_content", "string_content"}:
                parts.extend(self._text_gap(self._text(child), child_start, quoted, heredoc))
            else:
                parts.extend(self._parts(child, quoted))
            position = child.end_byte
        if position < end:
            parts.extend(self._text_gap(self._bytes(position, end), position, quoted, heredoc))
        return parts

    def _text_gap(self, text: str, start_byte: int, quoted: bool, heredoc: bool) -> list[ast.Part]:
        """Text between nodes. In a heredoc body the grammar leaves
        `command` substitutions as text: they still run."""
        if not heredoc or "`" not in text:
            return self._gap(text, quoted, heredoc)
        parts: list[ast.Part] = []
        index = literal = 0
        while index < len(text):
            if text[index] == "\\":
                index += 2
                continue
            if text[index] != "`":
                index += 1
                continue
            close = index + 1
            while close < len(text) and text[close] != "`":
                close += 2 if text[close] == "\\" else 1
            if close >= len(text):
                break       # unclosed: Bash reports an error; leave it as text
            parts.extend(self._gap(text[literal:index], quoted, heredoc))
            inner = re.sub(r"\\([\\$`])", r"\1", text[index + 1:close])
            offset = self._chars[start_byte] + len(text[:index + 1])
            parts.append(self._backtick_body(inner, offset))
            index = literal = close + 1
        parts.extend(self._gap(text[literal:], quoted, heredoc))
        return parts

    def _backtick_body(self, inner: str, offset: int) -> ast.Part:
        # Parsed on its own, padded so its spans are those of the outer source.
        nested = BashParser(self.limits)
        result = nested.parse(" " * offset + inner)
        self._errors.extend(result.errors)
        return ast.CommandSub(result.root, True)

    @staticmethod
    def _gap(text: str, quoted: bool, heredoc: bool) -> list[ast.Part]:
        if not text:
            return []
        if quoted:
            return [ast.Lit(_unescape_double(text, heredoc), True)]
        # The grammar leaves a special parameter at the end of a word in the
        # text between nodes ("-$$", "a$!"): it is still expanded.
        parts: list[ast.Part] = []
        for index, piece in enumerate(_SPECIAL_IN_GAP.split(text)):
            if index % 2:
                parts.append(ast.Param(piece, False))
            elif piece:
                parts.extend(_unquoted_word(piece))
        return parts

    @_converts
    def _expansion(self, node: Any, quoted: bool) -> ast.Part:
        inner = self._text(node)[2:-1]
        if not inner.startswith("!") or inner == "!":           # ${!} is the last background process
            return self._direct_expansion(node, quoted, inner, 0)
        prefix = re.fullmatch(r"!([A-Za-z_][A-Za-z0-9_]*)([*@])", inner)
        if prefix is not None:
            return ast.Param(prefix.group(1), quoted, ast.ParamOp.NAMES, elements=prefix.group(2))
        part = self._direct_expansion(node, quoted, inner[1:], 1)
        if not isinstance(part, ast.Param):
            return part
        if part.op is None and part.elements is not None:
            return dataclasses.replace(part, op=ast.ParamOp.KEYS)              # ${!a[@]}
        return dataclasses.replace(part, indirect=True)

    def _direct_expansion(self, node: Any, quoted: bool, inner: str, shift: int) -> ast.Part:
        """``${...}`` after any ``!`` (``shift``: its length)."""
        subscript_node = next((c for c in node.named_children if c.type == "subscript"), None)
        length = inner.startswith("#") and inner != "#" and (
            subscript_node is not None or _SPECIAL_PARAM.fullmatch(inner[1:]) is not None)
        if length:
            inner = inner[1:]
        match = _SPECIAL_PARAM.match(inner)
        if match is None:
            self._unsupported(node, "unsupported parameter expansion")
            return ast.Unknown("parameter expansion")
        name, rest = match.group(), inner[match.end():]
        subscript: ast.Word | None = None
        elements: str | None = None
        operator_start = self._start(node) + 2 + shift + (1 if length else 0) + len(name.encode())
        if rest.startswith("["):
            index_node = subscript_node.child_by_field_name("index") if subscript_node is not None else None
            if index_node is None:
                self._unsupported(node, "unsupported array subscript")
                return ast.Unknown("array subscript")
            index_text = self._text(index_node)
            if index_text in {"@", "*"}:
                elements = index_text
            else:
                subscript = self._word(index_node)
            operator_start = subscript_node.end_byte
            rest = self._bytes(operator_start, node.end_byte - 1)
        if length:
            if rest:
                self._unsupported(node, "unsupported length expansion")
                return ast.Unknown("length expansion")
            return ast.Param(name, quoted, ast.ParamOp.LENGTH, subscript=subscript, elements=elements)
        if not rest:
            return ast.Param(name, quoted, subscript=subscript, elements=elements)
        op = next((candidate for candidate in _PARAM_OPS if rest.startswith(candidate.value)), None)
        if op is None:
            self._unsupported(node, "unsupported parameter operator")
            return ast.Param(name, quoted, ast.ParamOp.OTHER, subscript=subscript, elements=elements)
        # The argument is everything after the operator, as source bytes.
        argument_start = operator_start + len(op.value.encode())
        argument_end = node.end_byte - 1
        if op is ast.ParamOp.SUBSTRING:
            # ${x:offset:length}: two arithmetic expressions, kept as text; a ?: inside the offset nests.
            raw = self._bytes(argument_start, argument_end)
            split = _substring_colon(raw)
            span = self._span(node)
            offset = ast.Word((ast.Lit(raw if split is None else raw[:split], True),), span)
            length = None if split is None else ast.Word((ast.Lit(raw[split + 1:], True),), span)
            return ast.Param(name, quoted, op, offset, length, subscript, elements)
        # A pattern inside ${...} is a pattern even when the whole expansion
        # is double-quoted ("${p##*/}"); only its own quotes make it literal.
        pattern_quoted = quoted and op not in _PATTERN_OPS
        if op in {ast.ParamOp.REPLACE_FIRST, ast.ParamOp.REPLACE_ALL}:
            raw = self._bytes(argument_start, argument_end)
            separator = _unescaped_slash(raw)
            if separator is None:
                pattern = self._arg_word(node, argument_start, argument_end, False)
                return ast.Param(name, quoted, op, pattern, ast.Word((), pattern.span), subscript, elements)
            middle = argument_start + len(raw[:separator].encode())
            return ast.Param(name, quoted, op, self._arg_word(node, argument_start, middle, False),
                             self._arg_word(node, middle + 1, argument_end, quoted), subscript, elements)
        return ast.Param(name, quoted, op, self._arg_word(node, argument_start, argument_end, pattern_quoted),
                         subscript=subscript, elements=elements)

    @_converts
    def _arg_word(self, node: Any, start: int, end: int, quoted: bool) -> ast.Word:
        parts = self._parts_between(node, start, end, quoted=quoted)
        return ast.Word(tuple(parts), self._range_span(start, end))


# Pure text helpers ----------------------------------------------------------------

_HEREDOC_START = re.compile(r"(?<!<)<<(-?)[ \t]*(['\"]?)([A-Za-z0-9_.-]+)\2")


def _close_heredocs(source: str) -> str:
    """Append the delimiter of every heredoc that is never closed."""
    missing = []
    lines = source.split("\n")
    starts = list(itertools.accumulate((len(line) + 1 for line in lines[:-1]), initial=0))
    # The last line each text is on, as written and with leading tabs removed (<<-).
    last = {line: index for index, line in enumerate(lines)}
    last_stripped = {line.lstrip("\t"): index for index, line in enumerate(lines)}
    for match in _HEREDOC_START.finditer(source):
        if match.group(0).startswith("<<<"):
            continue
        delimiter = match.group(3)
        line = bisect.bisect_right(starts, match.end()) - 1          # the body starts on the next line
        if (last_stripped if match.group(1) else last).get(delimiter, -1) <= line:
            missing.append(delimiter)
    if not missing:
        return source
    return source + ("" if source.endswith("\n") else "\n") + "\n".join(missing) + "\n"


# Grammar nodes that are only text.
_PLAIN_TEXT = frozenset({"word", "regex", "extglob_pattern"})

# Reserved words that open a compound command.
_COMPOUND_OPENERS = frozenset({"{", "if", "while", "until", "for", "case", "select", "function", "coproc"})

# Reserved words that end or continue a construct: never a command name.
_CLOSERS = frozenset({"fi", "then", "else", "elif", "do", "done", "esac", "}", "in", "]]"})

# Characters that end a word: "{" followed by one of them is the reserved word.
_METACHARACTERS = frozenset(" \t\n|&;()<>")


@dataclass(frozen=True)
class _Heredoc:
    start: int          # the << operator
    word_end: int       # the end of the delimiter word
    body_start: int
    end: int            # after the delimiter line (or the end of the input)


def _scan_heredocs(data: bytes) -> list[_Heredoc]:
    """The heredocs of ``data``, read as bash's lexer does: ``<<`` or
    ``<<-`` outside quotes, comments and arithmetic; the delimiter is the
    next word (quotes removed); the body starts on the next line and ends
    at the first line equal to the delimiter (after leading tabs for
    ``<<-``), else at the end of the input."""
    found: list[_Heredoc] = []
    pending: list[tuple[int, int, bytes, bool]] = []
    n, i, word_start = len(data), 0, True
    while i < n:
        c = data[i]
        if c == 0x5C:                                           # backslash
            i, word_start = i + 2, False
            continue
        if c == 0x27:                                           # '...'
            close = data.find(b"'", i + 1)
            i, word_start = (n if close < 0 else close + 1), False
            continue
        if c == 0x22:                                           # "..."
            j = i + 1
            while j < n and data[j] != 0x22:
                j += 2 if data[j] == 0x5C else 1
            i, word_start = j + 1, False
            continue
        if c == 0x23 and word_start:                            # a comment
            close = data.find(b"\n", i)
            i = n if close < 0 else close
            continue
        if data.startswith(b"$((", i) or (word_start and data.startswith(b"((", i)):
            j, depth = i + (1 if c == 0x24 else 0), 0          # arithmetic: << is a shift
            while j < n:
                depth += {0x28: 1, 0x29: -1}.get(data[j], 0)
                j += 1
                if depth == 0:
                    break
            i, word_start = j, False
            continue
        if data.startswith(b"<<", i) and not data.startswith(b"<<<", i):
            operator_end = i + 2
            strip = data[operator_end:operator_end + 1] == b"-"
            operator_end += 1 if strip else 0
            end = _word_end(data, operator_end)
            raw = data[operator_end:end].strip(b" \t")
            if raw:
                delimiter = raw.replace(b"'", b"").replace(b'"', b"").replace(b"\\", b"")
                pending.append((i, end, delimiter, strip))
                i, word_start = end, False
                continue
        if c == 0x0A:
            position = i + 1
            for start, word_end, delimiter, strip in pending:
                body_start, end = position, n
                while position < n:
                    line_end = data.find(b"\n", position)
                    line = data[position:n if line_end < 0 else line_end]
                    position = n if line_end < 0 else line_end + 1
                    if (line.lstrip(b"\t") if strip else line) == delimiter:
                        end = position
                        break
                found.append(_Heredoc(start, word_end, body_start, end))
            pending = []
            i, word_start = position, True
            continue
        word_start = c in b" \t;&|()<>"
        i += 1
    return found


def _heredoc_nodes(tree: Any) -> list[Any]:
    found = []
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "heredoc_redirect":
            found.append(node)
        stack.extend(node.children)
    return found


def _word_end(data: bytes, index: int) -> int:
    """Where the shell word starting after blanks at ``index`` ends: at a
    blank or metacharacter outside quotes."""
    while index < len(data) and data[index] in b" \t":
        index += 1
    while index < len(data):
        c = data[index]
        if c in b"'\"":
            close = data.find(bytes([c]), index + 1)
            if close < 0:
                return len(data)
            index = close + 1
        elif c == 0x5C:                                  # backslash
            index += 2
        elif c in b" \t\n;&|<>()":
            break
        else:
            index += 1
    return min(index, len(data))


def _glued_braces(node: Any) -> Iterator[int]:
    """Offsets of ``{`` tokens under the ERROR ``node`` glued to the word
    after them: ``{r,}m``, never ``{ list; }``."""
    stack = [node]
    while stack:
        current = stack.pop()
        following = current.next_sibling
        if current.type == "{" and not current.is_named and following is not None \
                and following.start_byte == current.end_byte:
            yield current.start_byte
        stack.extend(current.children)


def _code_point(value: int) -> str:
    """``$'\\UXXXXXXXX'``: bash writes a character's UTF-8 bytes; past 31 bits
    it writes nothing; a surrogate or a value past U+10FFFF become bytes that
    are no character, here U+FFFD."""
    if value > 0x7FFFFFFF:
        return ""
    if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
        return "\ufffd"
    return chr(value)


# "time" at the start of a command, before a compound command or "!".
_TIMED_COMPOUND = re.compile(
    rb"(?:^|(?<=[;&|({\n])|(?<=\bthen)|(?<=\bdo)|(?<=\belse)|(?<=\belif))[ \t]*(time(?:[ \t]+-p)?(?:[ \t]+--)?)[ \t]+"
    rb"(?=[{(!]|\[\[|(?:if|while|until|for|case|select)[ \t\n;])", re.MULTILINE)


def _error_nodes(node: Any) -> list[Any]:
    found, stack = [], [node]
    while stack:
        current = stack.pop()
        if current.type == "ERROR":
            found.append(current)
        stack.extend(current.children)
    return found


_FD_VARIABLE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


#: Every byte but a line break becomes a space.
_BLANK = bytes(0x0A if b == 0x0A else 0x20 for b in range(256))

def _fd_variables(words: tuple[ast.Word, ...], redirects: list[ast.Redirect]
                  ) -> tuple[tuple[ast.Word, ...], list[ast.Redirect]]:
    """``{fd}>file``: an unquoted word ``{NAME}`` that ends where a
    redirection starts names the variable that gets the new descriptor's
    number; the word is not an argument. ``echo {x} >f`` (a space) keeps it.
    Digits so placed are the descriptor (``rm 0< f``: the grammar reads a
    0 there as a word)."""
    starts = {r.span.start: i for i, r in enumerate(redirects) if r.op not in (ast.RedirectOp.HEREDOC,)}
    kept: list[ast.Word] = []
    redirects = list(redirects)
    for word in words:
        index = starts.get(word.span.end)
        literal = word.literal if all(isinstance(p, ast.Lit) and not p.quoted for p in word.parts) else None
        if index is not None and literal is not None and literal.isdigit() and literal.isascii() and \
                redirects[index].fd is None and redirects[index].fd_var is None:
            redirects[index] = dataclasses.replace(redirects[index], fd=parse_int(literal))
            continue
        match = _FD_VARIABLE.fullmatch(literal) if literal is not None else None
        if index is None or match is None or redirects[index].fd is not None:
            kept.append(word)
            continue
        redirects[index] = dataclasses.replace(redirects[index], fd_var=match.group(1))
    return tuple(kept), redirects


#: Grammar nodes that carry nothing to convert.
_NOT_CONVERTED = frozenset({"comment", "heredoc_body", "heredoc_end"})


def _error_count(node: Any) -> int:
    count = 1 if (node.is_error or node.is_missing) else 0
    return count + sum(_error_count(child) for child in node.children) if node.has_error or count else 0

def _char_offsets(source: str) -> dict[int, int]:
    """Byte offset -> character offset for every character boundary."""
    offsets = {}
    position = 0
    for index, character in enumerate(source):
        offsets[position] = index
        position += len(character.encode("utf-8"))
    offsets[position] = len(source)
    return offsets


_PATTERN_OPS = frozenset({ast.ParamOp.REMOVE_SHORT_PREFIX, ast.ParamOp.REMOVE_LONG_PREFIX,
                          ast.ParamOp.REMOVE_SHORT_SUFFIX, ast.ParamOp.REMOVE_LONG_SUFFIX,
                          ast.ParamOp.REPLACE_FIRST, ast.ParamOp.REPLACE_ALL})
_DOLLAR_NODES = frozenset({"expansion", "simple_expansion", "command_substitution", "arithmetic_expansion",
                           "process_substitution"})
_NAME_START = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]")


def _with_words(node: ast.Node, words: tuple[ast.Word, ...]) -> ast.Node | None:
    """``node`` with ``words`` added to its last simple command; None when
    that command is compound (bash rejects words after its redirection)."""
    if isinstance(node, ast.SimpleCommand):
        return dataclasses.replace(node, words=(*node.words, *words))
    if isinstance(node, ast.AndOr):
        right = _with_words(node.right, words)
        return None if right is None else dataclasses.replace(node, right=right)
    if isinstance(node, ast.Pipeline) and node.commands:
        last = _with_words(node.commands[-1], words)
        return None if last is None else dataclasses.replace(node, commands=(*node.commands[:-1], last))
    return None


def _attach(node: ast.Node, redirects: tuple[ast.Redirect, ...], span: Span) -> ast.Node:
    if isinstance(node, ast.SimpleCommand):
        return dataclasses.replace(node, redirects=(*node.redirects, *redirects))
    return ast.Redirected(node, redirects, span)


def _redirect_last(node: ast.Node, redirects: tuple[ast.Redirect, ...], span: Span) -> ast.Node:
    """Attach ``redirects`` to the last command of an and-or list or pipeline."""
    if isinstance(node, ast.AndOr):
        return dataclasses.replace(node, right=_redirect_last(node.right, redirects, span))
    if isinstance(node, ast.Pipeline) and node.commands:
        last = _redirect_last(node.commands[-1], redirects, span)
        return dataclasses.replace(node, commands=(*node.commands[:-1], last))
    return _attach(node, redirects, span)


_ASSIGNMENT_PREFIX = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\+?)=")


def _timed_assignments(words: list[ast.Word]) -> tuple[list[ast.Assignment], list[ast.Word]]:
    """``time`` is a reserved word that times a whole command, assignments
    included: in ``time -p A=1 cmd`` A=1 is cmd's assignment, not its name.
    The grammar reads ``time`` as a command name, so the assignments become
    the command's, for the time builtin to run cmd with. Only what follows
    an unquoted ``time`` that starts the command, as bash sees it."""
    if not words or _unquoted(words[0]) != "time":
        return [], words
    start = 1
    while start < len(words) and _unquoted(words[start]) in {"-p", "--"}:
        start += 1
    assignments: list[ast.Assignment] = []
    end = start
    while end < len(words) and (assignment := _as_assignment(words[end])) is not None:
        assignments.append(assignment)
        end += 1
    if not assignments:
        return [], words
    if end == len(words):
        return assignments, []      # "time A=1": a timed assignment, which stays set
    return assignments, words[:start] + words[end:]


def _untimed(words: list[ast.Word]) -> list[ast.Word]:
    """``time [-p] [--] cmd ...``: the reserved word times cmd, which runs as
    if written alone: ``time exec > f`` points this shell's output at f for
    good, as ``exec > f`` does (the grammar would give ``> f`` to ``time``).
    The timing report on stderr is left out. ``time`` alone stays (the time
    builtin: it reports a zero time)."""
    if not words or _unquoted(words[0]) != "time":
        return words
    start = 1
    while start < len(words) and _unquoted(words[start]) in {"-p", "--"}:
        start += 1
    return words[start:] if start < len(words) else words


def _unquoted(word: ast.Word) -> str | None:
    if len(word.parts) == 1 and isinstance(word.parts[0], ast.Lit) and not word.parts[0].quoted:
        return word.parts[0].text
    return None


def _as_assignment(word: ast.Word) -> ast.Assignment | None:
    """A word in the assignment prefix that the grammar failed to see as one."""
    first = word.parts[0] if word.parts else None
    if not isinstance(first, ast.Lit) or first.quoted:
        return None
    match = _ASSIGNMENT_PREFIX.match(first.text)
    if match is None:
        return None
    rest = first.text[match.end():]
    parts = ((ast.Lit(rest, False),) if rest else ()) + word.parts[1:]
    return ast.Assignment(match.group(1), ast.Word(parts, word.span), bool(match.group(2)), word.span)


def _merge_words(first: ast.Word, second: ast.Word) -> ast.Word:
    """Join two touching pieces of one word. A trailing unquoted ``$``
    followed by unquoted text starting with a name is the expansion the
    grammar failed to see."""
    parts = list(first.parts)
    rest = list(second.parts)
    if (parts and rest and isinstance(parts[-1], ast.Lit) and not parts[-1].quoted and parts[-1].text.endswith("$")
            and isinstance(rest[0], ast.Lit) and not rest[0].quoted):
        match = _NAME_START.match(rest[0].text)
        if match:
            head = parts.pop().text[:-1]
            if head:
                parts.append(ast.Lit(head, False))
            parts.append(ast.Param(match.group(), False))
            tail = rest.pop(0).text[match.end():]
            if tail:
                rest.insert(0, ast.Lit(tail, False))
    span = Span(first.span.start, second.span.end)
    return ast.Word((*parts, *rest), span)


def _unquoted_word(text: str) -> list[ast.Part]:
    """Unquoted text: a backslash quotes the next character, '...' quotes
    what it holds, and a leading ``~`` starts a tilde prefix."""
    parts: list[ast.Part] = []
    index = 0
    if text.startswith("~"):
        end = text.find("/")
        end = len(text) if end < 0 else end
        user = text[1:end]
        if all(c.isalnum() or c in "._-" for c in user):
            parts.append(ast.Tilde(user or None))
            index = end
    buffer = []
    while index < len(text):
        character = text[index]
        if character == "\\" and index + 1 < len(text):
            if buffer:
                parts.append(ast.Lit("".join(buffer), False))
                buffer = []
            following = text[index + 1]
            if following != "\n":   # backslash-newline is a line continuation
                parts.append(ast.Lit(following, True))
            index += 2
            continue
        if character == "'" and text.find("'", index + 1) > index:
            # Single quotes the grammar left in the text (a ${x/'p'/r} pattern, an =~ regex): removed,
            # what they hold is literal.
            if buffer:
                parts.append(ast.Lit("".join(buffer), False))
                buffer = []
            close = text.find("'", index + 1)
            parts.append(ast.Lit(text[index + 1:close], True))
            index = close + 1
            continue
        buffer.append(character)
        index += 1
    if buffer:
        parts.append(ast.Lit("".join(buffer), False))
    return parts


def _unescape_double(text: str, heredoc: bool = False) -> str:
    """Backslash escapes inside double quotes (or a heredoc body, where ``"``
    is not special)."""
    escapes = _DOUBLE_QUOTE_ESCAPES - ({'"'} if heredoc else set())
    out = []
    index = 0
    while index < len(text):
        character = text[index]
        if character == "\\" and index + 1 < len(text):
            following = text[index + 1]
            if following == "\n":
                index += 2
                continue
            if following in escapes:
                out.append(following)
                index += 2
                continue
        out.append(character)
        index += 1
    return "".join(out)


def _ansi_c(text: str) -> str:
    out = []
    index = 0
    while index < len(text):
        character = text[index]
        if character != "\\" or index + 1 >= len(text):
            out.append(character)
            index += 1
            continue
        following = text[index + 1]
        if following in _ANSI_ESCAPES:
            out.append(_ANSI_ESCAPES[following])
            index += 2
        elif following == "x":
            match = re.match(r"[0-9A-Fa-f]{1,2}", text[index + 2:])
            if match:
                out.append(chr(int(match.group(), 16)))
                index += 2 + match.end()
            else:
                out.append("\\x")
                index += 2
        elif following in "uU":
            match = re.match(r"[0-9A-Fa-f]{1,%d}" % (4 if following == "u" else 8), text[index + 2:])
            if match:
                out.append(_code_point(int(match.group(), 16)))
                index += 2 + match.end()
            else:
                out.append("\\" + following)
                index += 2
        elif following in "01234567":
            match = re.match(r"[0-7]{1,3}", text[index + 1:])
            assert match is not None
            out.append(chr(int(match.group(), 8)))
            index += 1 + match.end()
        elif following == "c" and index + 2 < len(text):
            out.append(chr(ord(text[index + 2]) & 0x1F))
            index += 3
        else:
            out.append("\\" + following)
            index += 2
    return "".join(out)


def _unescaped_slash(text: str) -> int | None:
    index = 0
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text[index] == "/":
            return index
        index += 1
    return None


def _strip_heredoc_tabs(parts: tuple[ast.Part, ...]) -> tuple[ast.Part, ...]:
    """``<<-`` removes leading tabs from every line of the body."""
    result: list[ast.Part] = []
    at_line_start = True
    for part in parts:
        if isinstance(part, ast.Lit):
            lines = part.text.split("\n")
            stripped = [line.lstrip("\t") if (i > 0 or at_line_start) else line for i, line in enumerate(lines)]
            text = "\n".join(stripped)
            result.append(ast.Lit(text, part.quoted))
            at_line_start = part.text.endswith("\n")
        else:
            result.append(part)
            at_line_start = False
    return tuple(result)


def _substring_colon(raw: str) -> int | None:
    """Where the offset of ``${x:offset:length}`` ends: the first ``:`` outside
    parentheses that no ``?`` before it takes (``${v:i?2:0:1}``)."""
    questions = depth = 0
    for index, character in enumerate(raw):
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
        elif depth == 0 and character == "?":
            questions += 1
        elif depth == 0 and character == ":":
            if not questions:
                return index
            questions -= 1
    return None


def _closing_paren(data: bytes, opening: int) -> int | None:
    """The ``)`` that closes the ``(`` at ``opening`` (nested ones counted)."""
    depth = 0
    for index in range(opening, len(data)):
        character = data[index]
        if character == 0x28:
            depth += 1
        elif character == 0x29:
            depth -= 1
            if depth == 0:
                return index
        elif character == 0x0A:
            return None
    return None
