"""PowerShell source to :mod:`.ast`: a hand-written recursive-descent parser.

It follows the PowerShell language specification (with the PowerShell 7
additions: ``&&``/``||`` chains, ``?:``, ``??``, ``?.``) instead of a
tree-sitter grammar, because argument-mode tokenization is where the
analysis must be exact: what a quoting mistake turns into code is decided
here. Notable rules it implements:

* Two modes. A pipeline element starting with a bare word is a command and
  its arguments are tokenized in argument mode; anything else is an
  expression.
* The escape character is the backtick. ``\\"`` does not escape a quote.
* Unicode quotes (‘’‚‛ “”„) and dashes (– — ―) count as quotes and dashes.
* ``--%`` passes the rest of the line verbatim; ``--`` ends parameters.
* A syntax error turns the statement into :class:`ast.Unsupported` with
  ``error`` set and parsing resumes at the next statement. (PowerShell itself
  runs nothing from a script that does not parse; the interpreter decides.)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..core.numbers import parse_int
from ..core.effects import Span
from ..core.limits import Limits, SourceTooLarge
from . import ast

DASHES = "-–—―"
SINGLE_QUOTES = "'‘’‚‛"
DOUBLE_QUOTES = '"“”„'
NEWLINES = "\r\n"
_SCOPES = {scope.value: scope for scope in ast.Scope if scope.value}
_ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
class _TokenEnd:
    """Characters that end an argument-mode token. From the PowerShell
    tokenizer (CharTraits.ForceStartNewToken): whitespace, NUL and
    ``& ( ) , ; { | }``. ``<``, ``>``, ``#``, ``@`` and ``=`` do not end a
    word: ``hi>out.txt`` is one argument, not a redirection."""

    def __contains__(self, c: str) -> bool:
        return bool(c) and (c in "&(),;{|}\0" or c.isspace())


_ARGUMENT_END = _TokenEnd()
_NUMBER = re.compile(
    r"""(?ix)
    (?P<sign>[-–—―+])?
    (?: 0x(?P<hex>[0-9a-f]+) | (?P<dec>(?:\d+(?:\.(?!\.)\d*)?|\.\d+)(?:e[+-]?\d+)?) )
    (?P<type>ul|us|uy|l|d|u|y|s|n)?
    (?P<mult>kb|mb|gb|tb|pb)?
    """)
_MULTIPLIERS = {"kb": 1 << 10, "mb": 1 << 20, "gb": 1 << 30, "tb": 1 << 40, "pb": 1 << 50}

_COMPARISON = {"eq", "ne", "gt", "ge", "lt", "le", "like", "notlike", "match", "notmatch", "contains",
               "notcontains", "in", "notin", "replace", "split"}
_COMPARISON_ALL = (_COMPARISON | {"c" + op for op in _COMPARISON} | {"i" + op for op in _COMPARISON}
                   | {"is", "isnot", "as", "join"})
# about_Operator_Precedence, lowest first: -and/-or/-xor < bitwise <
# comparison (including binary -split/-join, -is, -as) < + - < * / % < -f < ..
_BINARY_PRECEDENCE: dict[str, int] = {"and": 1, "or": 1, "xor": 1, "band": 2, "bor": 2, "bxor": 2, "shl": 2,
                                      "shr": 2, "f": 6}
_BINARY_PRECEDENCE.update({op: 3 for op in _COMPARISON_ALL})
_SYMBOL_PRECEDENCE = {"+": 4, "-": 4, "*": 5, "/": 5, "%": 5, "..": 7}
_UNARY_WORDS = {"not", "bnot", "split", "join", "csplit", "isplit"}
_ASSIGNMENT_OPERATORS = ("??=", "+=", "-=", "*=", "/=", "%=", "=")
_KEYWORDS = {"if", "elseif", "else", "while", "do", "until", "for", "foreach", "switch", "try", "catch", "finally",
             "trap", "function", "filter", "workflow", "return", "exit", "throw", "break", "continue", "class",
             "enum", "using", "configuration", "data", "param", "begin", "process", "end", "clean",
             "dynamicparam", "parallel", "sequence", "inlinescript", "in", "hidden", "static", "define", "from",
             "var"}
_UNSUPPORTED_KEYWORDS = {"class", "enum", "using", "configuration", "data", "workflow", "parallel", "sequence",
                         "inlinescript", "dynamicparam"}
_NAMED_BLOCKS = ("begin", "process", "end", "clean", "dynamicparam")


class _SyntaxError(Exception):
    def __init__(self, message: str, position: int):
        super().__init__(message)
        self.message, self.position = message, position


_COMPOUND = (ast.If, ast.While, ast.DoLoop, ast.For, ast.Foreach, ast.Switch, ast.Try, ast.Trap,
             ast.FunctionDefinition)


@dataclass
class ParseResult:
    root: ast.Block
    errors: list[ast.Unsupported] = field(default_factory=list)


class PwshParser:
    def __init__(self, limits: Limits):
        self.limits = limits

    def parse(self, source: str) -> ParseResult:
        if len(source.encode("utf-8", errors="surrogatepass")) > self.limits.source_bytes:
            raise SourceTooLarge(f"source exceeds {self.limits.source_bytes} bytes")
        parser = _Parser(source, self.limits)
        try:
            root = parser.script()
        except RecursionError:
            raise SourceTooLarge("source nests too deeply") from None
        return ParseResult(root, parser.errors)


class _Parser:
    def __init__(self, source: str, limits: Limits):
        self.src = source
        self.pos = 0
        self.limits = limits
        self.errors: list[ast.Unsupported] = []
        self.nodes = 0
        self.depth = 0

    # Low level -----------------------------------------------------------------------
    def peek(self, offset: int = 0) -> str:
        index = self.pos + offset
        return self.src[index] if index < len(self.src) else ""

    def at_end(self) -> bool:
        return self.pos >= len(self.src)

    def error(self, message: str, position: int | None = None) -> _SyntaxError:
        return _SyntaxError(message, self.pos if position is None else position)

    def count(self) -> None:
        self.nodes += 1
        if self.nodes > self.limits.source_nodes:
            raise SourceTooLarge(f"syntax tree exceeds {self.limits.source_nodes} nodes")

    def enter(self) -> None:
        self.depth += 1
        if self.depth > self.limits.syntax_nesting:
            raise SourceTooLarge(f"source nests deeper than {self.limits.syntax_nesting}")

    def leave(self) -> None:
        self.depth -= 1

    def span(self, start: int) -> Span:
        return Span(start, self.pos)

    def skip(self, newlines: bool = False) -> None:
        """Skip whitespace, comments and line continuations (and newlines)."""
        src = self.src
        while self.pos < len(src):
            c = src[self.pos]
            if c in NEWLINES:
                if not newlines:
                    return
                self.pos += 1
            elif c.isspace() and c not in "  " or c == "﻿":
                self.pos += 1
            elif c == "`" and self.peek(1) in NEWLINES and self.peek(1):
                self.pos += 2
                if src[self.pos - 1] == "\r" and self.peek() == "\n":
                    self.pos += 1
            elif c == "#":
                while self.pos < len(src) and src[self.pos] not in NEWLINES:
                    self.pos += 1
            elif c == "<" and self.peek(1) == "#":
                end = src.find("#>", self.pos + 2)
                if end < 0:
                    # The comment runs to the end of the script: a syntax error, wherever it starts.
                    self.record(ast.Unsupported("missing end of block comment", True, Span(self.pos, len(src))))
                    self.pos = len(src)
                    return
                self.pos = end + 2
            else:
                return

    def expect(self, character: str, what: str | None = None) -> None:
        if self.peek() != character:
            raise self.error(f"missing '{what or character}'")
        self.pos += 1

    def word_at(self, position: int | None = None) -> str:
        """The bare word at ``position`` (letters, digits, ``-``, ``_``)."""
        index = self.pos if position is None else position
        end = index
        while end < len(self.src) and (self.src[end].isalnum() or self.src[end] in "_-"):
            end += 1
        return self.src[index:end]

    def keyword(self) -> str | None:
        """A keyword at the current position, ending at a delimiter."""
        word = self.word_at()
        if not word or word.lower() not in _KEYWORDS:
            return None
        following = self.peek(len(word))
        if following and following not in _ARGUMENT_END and following not in "\"'$":
            return None
        return word.lower()

    # Statements -----------------------------------------------------------------------
    def script(self) -> ast.Block:
        start = self.pos
        statements = self.statement_list(top=True)
        if not self.at_end():
            # An unmatched ')' or '}' at the top level.
            position = self.pos
            self.pos = len(self.src)
            self.record(ast.Unsupported(f"unexpected '{self.src[position]}'", True, Span(position, self.pos)))
            statements.append(self.errors[-1])
        return ast.Block(tuple(statements), self.span(start))

    def record(self, node: ast.Unsupported) -> ast.Unsupported:
        self.errors.append(node)
        return node

    def statement_list(self, top: bool = False) -> list[ast.Statement]:
        statements: list[ast.Statement] = []
        while True:
            self.skip(newlines=True)
            while self.peek() == ";":
                self.pos += 1
                self.skip(newlines=True)
            if self.at_end() or self.peek() in ")}":
                return statements
            start = self.pos
            try:
                statement = self.statement()
                self.skip()
                # A compound statement ends at its own closing brace or
                # parenthesis: the next statement may follow on the same line
                # (if (x) { a } if (y) { b }). A pipeline needs ; or a newline.
                if not (self.at_end() or self.peek() in ";" + NEWLINES + ")}" or
                        isinstance(statement, _COMPOUND)):
                    raise self.error(f"unexpected token '{self.token_text()}'")
            except _SyntaxError as error:
                self.pos = max(self.pos, error.position)
                self.recover(start)
                statement = self.record(ast.Unsupported(error.message, True, self.span(start)))
            statements.append(statement)

    def token_text(self) -> str:
        end = self.pos
        while end < len(self.src) and self.src[end] not in _ARGUMENT_END:
            end += 1
        return self.src[self.pos:max(end, self.pos + 1)][:40]

    def recover(self, start: int) -> None:
        """Skip to the end of the broken statement: the next newline or ``;``
        outside brackets and strings, or an unmatched closing bracket."""
        self.pos = start
        stack: list[str] = []
        pairs = {")": "(", "]": "[", "}": "{"}
        src = self.src
        while self.pos < len(src):
            c = src[self.pos]
            if c in "([{":
                stack.append(c)
            elif c in ")]}":
                if pairs[c] not in stack:
                    return          # closes a bracket opened before this statement
                while stack.pop() != pairs[c]:
                    pass            # brackets left open inside the statement
            elif c in NEWLINES + ";" and not stack:
                return
            elif c == "`":
                self.pos += 1
            elif c == "#" and (self.pos == 0 or src[self.pos - 1].isspace()):
                while self.pos < len(src) and src[self.pos] not in NEWLINES:
                    self.pos += 1
                continue
            elif c in SINGLE_QUOTES or c in DOUBLE_QUOTES:
                self.pos = self.skip_quoted(self.pos)
                continue
            self.pos += 1

    def skip_quoted(self, position: int) -> int:
        quotes = SINGLE_QUOTES if self.src[position] in SINGLE_QUOTES else DOUBLE_QUOTES
        index = position + 1
        while index < len(self.src):
            c = self.src[index]
            if c == "`" and quotes is DOUBLE_QUOTES:
                index += 2
                continue
            if c in quotes:
                if index + 1 < len(self.src) and self.src[index + 1] in quotes:
                    index += 2
                    continue
                return index + 1
            index += 1
        return index

    def statement(self) -> ast.Statement:
        self.count()
        self.enter()
        try:
            return self._statement()
        finally:
            self.leave()

    def _statement(self) -> ast.Statement:
        start = self.pos
        label = None
        if self.peek() == ":" and (self.peek(1).isalpha() or self.peek(1) == "_"):
            self.pos += 1
            label = self.word_at()
            self.pos += len(label)
            self.skip()
            if self.keyword() not in {"while", "do", "for", "foreach", "switch"}:
                raise self.error("a label must precede a loop or switch")
        keyword = self.keyword()
        if keyword is not None:
            handler = getattr(self, "statement_" + keyword, None)
            if handler is not None:
                return handler(start, label)
            if keyword in _UNSUPPORTED_KEYWORDS:
                self.recover(start)
                return self.record(ast.Unsupported(f"'{keyword}' is not supported", False, self.span(start)))
            if keyword in {"elseif", "else", "catch", "finally", "until", "in"}:
                raise self.error(f"unexpected '{keyword}'")
        return self.chain()

    def block(self) -> ast.Block:
        self.skip(newlines=True)
        start = self.pos
        self.expect("{")
        statements = self.statement_list()
        self.expect("}")
        return ast.Block(tuple(statements), self.span(start))

    def condition(self) -> ast.Statement:
        """``( pipeline )`` after if/while/switch."""
        self.skip(newlines=True)
        self.expect("(")
        self.skip(newlines=True)
        statement = self.statement()
        self.skip(newlines=True)
        self.expect(")")
        return statement

    def consume_keyword(self, word: str) -> None:
        self.pos += len(word)

    def statement_if(self, start: int, label: str | None) -> ast.Statement:
        self.consume_keyword("if")
        clauses = [(self.condition(), self.block())]
        otherwise = None
        while True:
            saved = self.pos
            self.skip(newlines=True)
            keyword = self.keyword()
            if keyword == "elseif":
                self.consume_keyword("elseif")
                clauses.append((self.condition(), self.block()))
            elif keyword == "else":
                self.consume_keyword("else")
                otherwise = self.block()
                break
            else:
                self.pos = saved
                break
        return ast.If(tuple(clauses), otherwise, self.span(start))

    def statement_while(self, start: int, label: str | None) -> ast.Statement:
        self.consume_keyword("while")
        condition = self.condition()
        return ast.While(condition, self.block(), label, self.span(start))

    def statement_do(self, start: int, label: str | None) -> ast.Statement:
        self.consume_keyword("do")
        body = self.block()
        self.skip(newlines=True)
        keyword = self.keyword()
        if keyword not in {"while", "until"}:
            raise self.error("missing 'while' or 'until' after do")
        self.consume_keyword(keyword)
        return ast.DoLoop(body, self.condition(), keyword == "until", label, self.span(start))

    def statement_for(self, start: int, label: str | None) -> ast.Statement:
        self.consume_keyword("for")
        self.skip(newlines=True)
        self.expect("(")
        parts: list[ast.Statement | None] = []
        for index in range(3):
            self.skip()
            while self.peek() in NEWLINES and self.peek():
                self.skip(newlines=True)
            if self.peek() in (";", ")") or (index == 2 and self.peek() == ")"):
                parts.append(None)
            else:
                parts.append(self.statement())
                self.skip()
            if index < 2:
                if self.peek() == ";" or self.peek() in NEWLINES and self.peek():
                    self.pos += 1
                elif self.peek() == ")":
                    parts.extend([None] * (2 - index))
                    break
        self.skip(newlines=True)
        self.expect(")")
        initializer, condition, iterator = parts[:3]
        return ast.For(initializer, condition, iterator, self.block(), label, self.span(start))

    def statement_foreach(self, start: int, label: str | None) -> ast.Statement:
        self.consume_keyword("foreach")
        self.skip()
        parallel = False
        if self.peek() and self.peek() in DASHES and self.word_at(self.pos + 1).lower() == "parallel":
            self.pos += 1 + len("parallel")
            parallel = True
        self.skip(newlines=True)
        self.expect("(")
        self.skip(newlines=True)
        if self.peek() != "$":
            raise self.error("missing variable in foreach")
        variable = self.braced_variable() if self.peek(1) == "{" else self.variable()
        self.skip(newlines=True)
        if self.keyword() != "in":
            raise self.error("missing 'in' in foreach")
        self.consume_keyword("in")
        self.skip(newlines=True)
        items = self.statement()
        self.skip(newlines=True)
        self.expect(")")
        return ast.Foreach(variable, items, self.block(), label, self.span(start), parallel)

    def statement_switch(self, start: int, label: str | None) -> ast.Statement:
        self.consume_keyword("switch")
        options: set[str] = set()
        file: ast.Expression | None = None
        while True:
            self.skip(newlines=True)
            if self.peek() in DASHES and self.peek() and self.word_at(self.pos + 1):
                option = self.word_at(self.pos + 1).lower()
                self.pos += 1 + len(option)
                if "file".startswith(option) and len(option) >= 1 and option[0] == "f":
                    self.skip()
                    file = self.argument()
                else:
                    options.add(_switch_option(option))
                continue
            break
        subject = None
        if file is None:
            subject = self.condition()
        self.skip(newlines=True)
        self.expect("{")
        clauses: list[ast.SwitchClause] = []
        while True:
            self.skip(newlines=True)
            while self.peek() == ";":
                self.pos += 1
                self.skip(newlines=True)
            if self.peek() == "}":
                self.pos += 1
                break
            if self.at_end():
                raise self.error("missing '}' in switch")
            pattern: ast.Expression | None
            if self.word_at().lower() == "default" and (self.peek(7) in _ARGUMENT_END or not self.peek(7)):
                self.pos += len("default")
                pattern = None
            else:
                pattern = self.argument_atom()
            clauses.append(ast.SwitchClause(pattern, self.block()))
        return ast.Switch(frozenset(options), subject, file, tuple(clauses), label, self.span(start))

    def statement_try(self, start: int, label: str | None) -> ast.Statement:
        self.consume_keyword("try")
        body = self.block()
        catches: list[ast.Catch] = []
        finally_block = None
        while True:
            saved = self.pos
            self.skip(newlines=True)
            keyword = self.keyword()
            if keyword == "catch":
                self.consume_keyword("catch")
                types: list[ast.TypeName] = []
                self.skip()
                while self.peek() == "[":
                    types.append(self.type_name())
                    self.skip(newlines=True)
                    if self.peek() == ",":
                        self.pos += 1
                        self.skip(newlines=True)
                catches.append(ast.Catch(tuple(types), self.block()))
            elif keyword == "finally":
                self.consume_keyword("finally")
                finally_block = self.block()
                break
            else:
                self.pos = saved
                break
        if not catches and finally_block is None:
            raise self.error("try needs a catch or finally block")
        return ast.Try(body, tuple(catches), finally_block, self.span(start))

    def statement_trap(self, start: int, label: str | None) -> ast.Statement:
        self.consume_keyword("trap")
        self.skip()
        trap_type = self.type_name() if self.peek() == "[" else None
        return ast.Trap(trap_type, self.block(), self.span(start))

    def statement_function(self, start: int, label: str | None, keyword: str = "function") -> ast.Statement:
        self.consume_keyword(keyword)
        self.skip()
        name_start = self.pos
        while self.pos < len(self.src) and self.src[self.pos] not in _ARGUMENT_END and self.src[self.pos] not in "\"'":
            self.pos += 1
        name = self.src[name_start:self.pos]
        if not name:
            raise self.error("missing function name")
        self.skip(newlines=True)
        parameters = None
        if self.peek() == "(":
            self.pos += 1
            parameters = self.parameter_list(")")
        self.skip(newlines=True)
        body = self.script_block()
        if parameters is not None:
            body = ast.ScriptBlock(parameters, body.blocks, body.span)
        return ast.FunctionDefinition(name, body, keyword == "filter", self.span(start))

    def statement_filter(self, start: int, label: str | None) -> ast.Statement:
        return self.statement_function(start, label, "filter")

    def flow(self, start: int, kind: ast.FlowKind) -> ast.Statement:
        self.consume_keyword(kind.value)
        self.skip()
        value: ast.Statement | None = None
        label = None
        if not (self.at_end() or self.peek() in ";" + NEWLINES + ")}" or self.peek() == "|"
                or self.src.startswith(("&&", "||"), self.pos)):
            if kind in {ast.FlowKind.BREAK, ast.FlowKind.CONTINUE}:
                label_start = self.pos
                atom = self.argument_atom()
                label = atom.value if isinstance(atom, ast.StringLiteral) else self.src[label_start:self.pos]
            else:
                value = self.chain()
        return ast.Flow(kind, value, label, self.span(start))

    def statement_return(self, start: int, label: str | None) -> ast.Statement:
        return self.flow(start, ast.FlowKind.RETURN)

    def statement_exit(self, start: int, label: str | None) -> ast.Statement:
        return self.flow(start, ast.FlowKind.EXIT)

    def statement_throw(self, start: int, label: str | None) -> ast.Statement:
        return self.flow(start, ast.FlowKind.THROW)

    def statement_break(self, start: int, label: str | None) -> ast.Statement:
        return self.flow(start, ast.FlowKind.BREAK)

    def statement_continue(self, start: int, label: str | None) -> ast.Statement:
        return self.flow(start, ast.FlowKind.CONTINUE)

    def statement_param(self, start: int, label: str | None) -> ast.Statement:
        # A script's own param(...): the parameters a .ps1 file declares.
        self.consume_keyword("param")
        self.skip(newlines=True)
        self.expect("(")
        parameters = self.parameter_list(")")
        return ast.ParamBlock(tuple(parameters), self.span(start))

    # Chains, pipelines and assignments ----------------------------------------------
    def chain(self) -> ast.Statement:
        start = self.pos
        left = self.assignment_or_pipeline()
        while True:
            self.skip()
            operator = self.src[self.pos:self.pos + 2]
            if operator not in ("&&", "||"):
                return left
            self.pos += 2
            self.skip(newlines=True)
            right = self.assignment_or_pipeline()
            left = ast.Chain(left, operator, right, self.span(start))

    def assignment_or_pipeline(self) -> ast.Statement:
        """An assignment, or a pipeline. The leading expression is parsed once
        and reused: re-parsing it would double the work at every nesting level."""
        start = self.pos
        if not self.starts_expression():
            return self.pipeline()
        target = self.expression()
        saved = self.pos
        self.skip()
        operator = next((op for op in _ASSIGNMENT_OPERATORS if self.src.startswith(op, self.pos)), None)
        if operator is not None and not (operator == "=" and self.peek(1) == "="):
            self.pos += len(operator)
            self.skip(newlines=True)
            value = self.statement()
            return ast.Assignment(target, operator, value, self.span(start))
        self.pos = saved
        first = ast.CommandExpression(target, tuple(self.redirects_only()), self.span(start))
        return self.pipeline(first)

    def starts_expression(self) -> bool:
        """Whether the pipeline element here is an expression, not a command."""
        c = self.peek()
        if not c:
            return False
        if c in "$@([{" or c in SINGLE_QUOTES or c in DOUBLE_QUOTES or c in "!+,":
            return True
        if c == "." and self.peek(1).isdigit():
            return True
        if c in DASHES:
            return True
        if c.isdigit():
            end = self.pos
            while end < len(self.src) and self.src[end] not in _ARGUMENT_END:
                end += 1
            token = self.src[self.pos:end]
            match = _NUMBER.fullmatch(token)
            return match is not None or bool(re.match(r"\d+(?:\.\d+)?\.\.", token))
        return False

    def pipeline(self, first: ast.CommandExpression | None = None) -> ast.Statement:
        start = self.pos if first is None else first.span.start
        elements = [first if first is not None else self.pipeline_element()]
        while True:
            self.skip()
            if self.peek() == "|" and self.peek(1) != "|":
                self.pos += 1
                self.skip(newlines=True)
                elements.append(self.pipeline_element())
                continue
            # PowerShell 7.4: a line may start with "|" to continue the pipeline.
            saved = self.pos
            self.skip(newlines=True)
            if saved != self.pos and self.peek() == "|" and self.peek(1) != "|" and \
                    any(c in NEWLINES for c in self.src[saved:self.pos]):
                continue
            self.pos = saved
            break
        background = False
        if self.peek() == "&" and self.peek(1) != "&":
            self.pos += 1
            background = True
        return ast.Pipeline(tuple(elements), background, self.span(start))

    def pipeline_element(self) -> ast.Command | ast.CommandExpression:
        self.count()
        start = self.pos
        c = self.peek()
        if c == "&" and self.peek(1) != "&":
            self.pos += 1
            self.skip()
            return self.command(start, ast.Invocation.CALL, self.command_name_expression())
        following = self.peek(1)
        if c == "." and following and (following.isspace() or following in "$({&" or following in SINGLE_QUOTES
                                       or following in DOUBLE_QUOTES):
            self.pos += 1
            self.skip()
            return self.command(start, ast.Invocation.DOT, self.command_name_expression())
        if not c or c in ";|)}" or c in NEWLINES:
            raise self.error("missing command or expression")
        if self.starts_expression():
            expression = self.expression()
            redirects = self.redirects_only()
            return ast.CommandExpression(expression, tuple(redirects), self.span(start))
        name = self.generic_token(command_name=True)
        return self.command(start, ast.Invocation.NORMAL, name)

    def command_name_expression(self) -> ast.Expression:
        """The operand of ``&`` or ``.``: any argument-mode value."""
        if self.peek() == "{":
            return self.script_block()
        return self.argument_atom()

    def redirects_only(self) -> list[ast.Redirect]:
        redirects = []
        while True:
            saved = self.pos
            self.skip()
            redirect = self.redirect()
            if redirect is None:
                self.pos = saved
                return redirects
            redirects.append(redirect)

    def command(self, start: int, invocation: ast.Invocation, name: ast.Expression) -> ast.Command:
        elements: list[ast.CommandElement] = []
        redirects: list[ast.Redirect] = []
        parameters_ended = False
        end = self.pos
        while True:
            self.pos = max(self.pos, end)
            end = self.pos
            self.skip()
            c = self.peek()
            if not c or c in ";|)}" or c in NEWLINES or c == "&":
                break
            redirect = self.redirect()
            if redirect is not None:
                redirects.append(redirect)
                continue
            element_start = self.pos
            if c in DASHES and not parameters_ended:
                if self.src.startswith("%", self.pos + 2) and self.peek(1) and self.peek(1) in DASHES:
                    # --% : the rest of the line is passed verbatim.
                    self.pos += 3
                    text_start = self.pos
                    while self.pos < len(self.src) and self.src[self.pos] not in NEWLINES + "|":
                        self.pos += 1
                    elements.append(ast.StopParsing(self.src[text_start:self.pos].strip(), self.span(element_start)))
                    continue
                if self.peek(1) and self.peek(1) in DASHES and self.argument_ends(self.pos + 2):
                    self.pos += 2
                    elements.append(ast.EndOfParameters(self.span(element_start)))
                    parameters_ended = True
                    continue
                parameter = self.parameter()
                if parameter is not None:
                    elements.append(parameter)
                    continue
            elements.append(self.argument())
        self.pos = end
        return ast.Command(name, tuple(elements), invocation, tuple(redirects), Span(start, end))

    def argument_ends(self, position: int) -> bool:
        return position >= len(self.src) or self.src[position] in _ARGUMENT_END

    def parameter(self) -> ast.CommandParameter | None:
        """``-Name``, ``-Name:value``. Returns None (and moves nothing) when the
        token is an ordinary argument such as ``-5`` or ``--name="a b"``.
        Two dashes never start a parameter (PowerShell's tokenizer scans
        ``--format=csv,noheader`` as a generic token), so a comma after one
        continues an array argument; after ``-x=a`` it is a syntax error."""
        start = self.pos
        index = self.pos + 1
        if index < len(self.src) and self.src[index] in DASHES:
            return None
        if index >= len(self.src) or not (self.src[index].isalpha() or self.src[index] in "_?"):
            return None
        while index < len(self.src) and self.src[index] not in _ARGUMENT_END and self.src[index] != ":":
            if self.src[index] in "\"'$`" or self.src[index] in SINGLE_QUOTES or self.src[index] in DOUBLE_QUOTES:
                return None
            index += 1
        text = self.src[start:index]
        name = re.sub(f"^[{DASHES}]", "-", text)
        self.pos = index
        value = None
        written = text
        if self.peek() == ":":
            self.pos += 1
            written = self.src[start:self.pos]          # -Name: ; the value is evaluated (-x:$v)
            self.skip()
            if self.at_end() or self.peek() in NEWLINES + ";|)}":
                raise self.error(f"missing value for parameter '{text}'")
            value = self.argument()
        return ast.CommandParameter(name[1:] if name.startswith("-") else name, written, value,
                                    self.span(start))

    def redirect(self) -> ast.Redirect | None:
        start = self.pos
        match = re.match(r"([1-6*])?(>>?)(?:&([12]))?", self.src[self.pos:self.pos + 5])
        if self.peek() == "<":
            raise self.error("the '<' operator is reserved for future use")
        if match is None or (match.group(1) is None and self.peek() != ">"):
            return None
        stream = ast.RedirectStream(match.group(1) or "1")
        append = match.group(2) == ">>"
        self.pos += match.end()
        if match.group(3):
            return ast.Redirect(stream, append, None, self.span(start), ast.RedirectStream(match.group(3)))
        self.skip()
        if self.at_end() or self.peek() in NEWLINES + ";|)}":
            raise self.error("missing file name after redirection")
        target = self.argument_atom()
        return ast.Redirect(stream, append, target, self.span(start))

    # Arguments (argument mode) ------------------------------------------------------
    def argument(self) -> ast.Expression:
        """One command argument; ``a,b`` forms an array."""
        start = self.pos
        first = self.argument_atom()
        items = [first]
        while True:
            saved = self.pos
            self.skip()
            if self.peek() != ",":
                self.pos = saved
                break
            self.pos += 1
            self.skip(newlines=True)
            items.append(self.argument_atom())
        if len(items) == 1:
            return first
        return ast.ArrayLiteral(tuple(items), self.span(start))

    def argument_atom(self) -> ast.Expression:
        self.count()
        start = self.pos
        c = self.peek()
        if c == "@" and self.peek(1) and (self.peek(1).isalnum() or self.peek(1) in "_?"):
            self.pos += 1
            name_start = self.pos
            while self.pos < len(self.src) and (self.src[self.pos].isalnum() or self.src[self.pos] in "_?:"):
                self.pos += 1
            return ast.Variable(self.src[name_start:self.pos], self.span(start), splat=True)
        if c and ((c == "$" and self.peek(1) and (self.peek(1) in "({" or not self.argument_ends(self.pos + 1)))
                  or c in "({"
                  or (c == "@" and self.peek(1) and self.peek(1) in "({")):
            atom = self.postfix(self.primary(), argument_mode=True)
            return self.concatenate(start, atom)
        if c == "@" and self.peek(1) and (self.peek(1) in SINGLE_QUOTES or self.peek(1) in DOUBLE_QUOTES) and \
                self.here_string_start(self.pos):
            return self.concatenate(start, self.primary())
        if c in ")}" or not c:
            raise self.error("missing argument")
        if c in SINGLE_QUOTES or c in DOUBLE_QUOTES:
            # A token that starts with a quoted string ends with it: 'hi'there
            # is two arguments, hi and there (PowerShell issue #6467).
            return self.primary()
        return self.generic_token()

    def concatenate(self, start: int, atom: ast.Expression) -> ast.Expression:
        """Text right after a simple variable reference belongs to the same
        argument (``$dir\\file``). After ``(...)``, ``$(...)``, ``@(...)`` or
        member access, the next character starts a new argument (about_Parsing)."""
        if self.argument_ends(self.pos) or not isinstance(atom, ast.Variable):
            return atom
        rest = self.generic_token()
        parts = [atom, *(rest.parts if isinstance(rest, ast.Concatenation) else (rest,))]
        return ast.Concatenation(tuple(parts), self.span(start))

    def generic_token(self, command_name: bool = False) -> ast.Expression:
        """An argument-mode word: literal text, quoted sections, ``$``
        expansions and backtick escapes, up to a delimiter."""
        start = self.pos
        parts: list[str | ast.Expression] = []
        literal: list[str] = []
        quoted = False
        expandable = False
        quote_only = True
        src = self.src

        def flush() -> None:
            if literal:
                parts.append("".join(literal))
                literal.clear()

        while self.pos < len(src):
            c = src[self.pos]
            if c in _ARGUMENT_END:
                break
            if c == "`":
                if self.peek(1) in NEWLINES and self.peek(1):
                    break
                if self.pos + 1 >= len(src):
                    literal.append("`")      # a final backtick stays as it is
                    self.pos += 1
                    continue
                # The tokenizer maps escapes in bare words too: a`nb has a newline.
                literal.append(self.escape())
                quote_only = False
                continue
            if c in SINGLE_QUOTES:
                literal.append(self.single_quoted())
                quoted = True
                continue
            if c in DOUBLE_QUOTES:
                string = self.double_quoted()
                quoted = True
                if isinstance(string, ast.StringLiteral):
                    literal.append(string.value)
                else:
                    for part in string.parts:
                        if isinstance(part, str):
                            literal.append(part)
                        else:
                            flush()
                            parts.append(part)
                            expandable = True
                continue
            quote_only = False
            if c == "$" and self.peek(1) and (self.peek(1) in "({" or not self.argument_ends(self.pos + 1)):
                expansion = self.dollar_in_string(argument_mode=True)
                if expansion is not None:
                    flush()
                    parts.append(expansion)
                    expandable = True
                    continue
            literal.append(c)
            self.pos += 1
        flush()
        span = self.span(start)
        if self.pos == start:
            raise self.error(f"unexpected '{self.peek()}'")
        if not expandable:
            value = "".join(p for p in parts if isinstance(p, str))
            if not quoted and not command_name:
                number = _number(value, span)
                if number is not None:
                    return number
            return ast.StringLiteral(value, span, bare=not (quoted and quote_only))
        return ast.ExpandableString(tuple(parts), span, bare=not (quoted and quote_only))

    # Strings --------------------------------------------------------------------------
    def single_quoted(self) -> str:
        self.pos += 1
        out: list[str] = []
        while True:
            if self.at_end():
                raise self.error("missing closing quote")
            c = self.src[self.pos]
            if c in SINGLE_QUOTES:
                if self.peek(1) in SINGLE_QUOTES and self.peek(1):
                    out.append(c)
                    self.pos += 2
                    continue
                self.pos += 1
                return "".join(out)
            out.append(c)
            self.pos += 1

    def double_quoted(self) -> ast.StringLiteral | ast.ExpandableString:
        start = self.pos
        self.pos += 1
        parts: list[str | ast.Expression] = []
        literal: list[str] = []
        while True:
            if self.at_end():
                raise self.error("missing closing quote", start)
            c = self.src[self.pos]
            if c in DOUBLE_QUOTES:
                if self.peek(1) in DOUBLE_QUOTES and self.peek(1):
                    literal.append(c)
                    self.pos += 2
                    continue
                self.pos += 1
                break
            if c == "`":
                literal.append(self.escape())
                continue
            if c == "$":
                expansion = self.dollar_in_string(argument_mode=False)
                if expansion is not None:
                    if literal:
                        parts.append("".join(literal))
                        literal.clear()
                    parts.append(expansion)
                    continue
            literal.append(c)
            self.pos += 1
        if literal:
            parts.append("".join(literal))
        return _string(parts, self.span(start))

    def escape(self) -> str:
        """A backtick escape in an expandable string."""
        if self.pos + 1 >= len(self.src):
            raise self.error("missing character after escape")
        following = self.src[self.pos + 1]
        self.pos += 2
        if following == "u" and self.peek() == "{":
            end = self.src.find("}", self.pos)
            digits = self.src[self.pos + 1:end] if end > 0 else ""
            if re.fullmatch(r"[0-9A-Fa-f]{1,6}", digits) and int(digits, 16) <= 0x10FFFF:
                self.pos = end + 1
                value = int(digits, 16)
                # A lone UTF-16 surrogate: .NET keeps it, but it is no character once written out.
                return "\ufffd" if 0xD800 <= value <= 0xDFFF else chr(value)
            raise self.error("invalid unicode escape")
        return _ESCAPES.get(following, following)

    def here_string_start(self, position: int) -> bool:
        index = position + 2
        while index < len(self.src) and self.src[index] in " \t":
            index += 1
        return index >= len(self.src) or self.src[index] in NEWLINES

    def here_string(self) -> ast.StringLiteral | ast.ExpandableString:
        start = self.pos
        quote = self.src[self.pos + 1]
        expandable = quote in DOUBLE_QUOTES
        quotes = DOUBLE_QUOTES if expandable else SINGLE_QUOTES
        self.pos += 2
        while self.peek() in " \t" and self.peek():
            self.pos += 1
        if self.peek() == "\r":
            self.pos += 1
        if self.peek() == "\n":
            self.pos += 1
        # The terminator is a quote and "@" at the start of a line.
        match = re.compile(r"\r?\n[" + re.escape(quotes) + "]@").search(self.src, self.pos)
        if self.pos < len(self.src) and self.src[self.pos] in quotes and self.peek(1) == "@":
            # An empty body: the closing line directly follows the opening one.
            body_end, end = self.pos, self.pos + 2
        elif match is None:
            raise self.error("missing here-string terminator", start)
        else:
            body_end, end = match.start(), match.end()
        if not expandable:
            value = self.src[self.pos:body_end]
            self.pos = end
            return ast.StringLiteral(value, self.span(start))
        parts: list[str | ast.Expression] = []
        literal: list[str] = []
        while self.pos < body_end:
            c = self.src[self.pos]
            if c == "`":
                literal.append(self.escape())
                continue
            if c == "$":
                expansion = self.dollar_in_string(argument_mode=False)
                if expansion is not None:
                    if literal:
                        parts.append("".join(literal))
                        literal.clear()
                    parts.append(expansion)
                    continue
            literal.append(c)
            self.pos += 1
        if self.pos > body_end:
            raise self.error("expression runs past the here-string end", start)
        if literal:
            parts.append("".join(literal))
        self.pos = end
        return _string(parts, self.span(start))

    def dollar_in_string(self, argument_mode: bool) -> ast.Expression | None:
        """``$name``, ``${name}`` or ``$(...)`` inside a string or word;
        None for a literal ``$``."""
        following = self.peek(1)
        if following == "(":
            return self.subexpression()
        if following == "{":
            return self.braced_variable()
        if following and (following.isalnum() or following in "_?^$"):
            return self.variable()
        return None

    # Expressions ----------------------------------------------------------------------
    def expression(self) -> ast.Expression:
        self.enter()
        try:
            return self.ternary()
        finally:
            self.leave()

    def ternary(self) -> ast.Expression:
        start = self.pos
        condition = self.coalesce()
        saved = self.pos
        self.skip()
        if self.peek() == "?" and self.peek(1) != "?" and self.pos > saved:
            self.pos += 1
            self.skip(newlines=True)
            then = self.expression()
            self.skip(newlines=True)
            self.expect(":", "':' in ternary expression")
            self.skip(newlines=True)
            otherwise = self.expression()
            return ast.Ternary(condition, then, otherwise, self.span(start))
        self.pos = saved
        return condition

    def coalesce(self) -> ast.Expression:
        start = self.pos
        left = self.binary(1)
        saved = self.pos
        self.skip()
        if self.src.startswith("??", self.pos) and not self.src.startswith("??=", self.pos):
            self.pos += 2
            self.skip(newlines=True)
            right = self.coalesce()
            return ast.Binary("??", left, right, self.span(start))
        self.pos = saved
        return left

    def binary_operator(self) -> tuple[str, int, int] | None:
        """(operator, precedence, length) of a binary operator here."""
        c = self.peek()
        if c in DASHES:
            # A word operator ends where letters end: "-eq$x" is "-eq" then "$x".
            match = re.match(r"[A-Za-z]+", self.src[self.pos + 1:])
            if match:
                name = match.group().lower()
                if name in _BINARY_PRECEDENCE:
                    return "-" + name, _BINARY_PRECEDENCE[name], 1 + match.end()
            if self.peek(1) in DASHES or self.peek(1) == "=":
                return None   # "--" (decrement) or "-=" (assignment)
            return "-", _SYMBOL_PRECEDENCE["-"], 1
        if c == "." and self.peek(1) == ".":
            return "..", _SYMBOL_PRECEDENCE[".."], 2
        if c in "+*/%" and c:
            if self.peek(1) == "=" or (c == "+" and self.peek(1) == "+"):
                return None
            return c, _SYMBOL_PRECEDENCE[c], 1
        return None

    def binary(self, minimum: int) -> ast.Expression:
        start = self.pos
        left = self.array_literal()
        while True:
            saved = self.pos
            self.skip()
            found = self.binary_operator()
            if found is None or found[1] < minimum:
                self.pos = saved
                return left
            operator, precedence, length = found
            self.pos += length
            self.skip(newlines=True)
            right = self.binary(precedence + 1)
            left = ast.Binary(operator, left, right, self.span(start))

    def array_literal(self) -> ast.Expression:
        start = self.pos
        first = self.unary()
        items = [first]
        while True:
            saved = self.pos
            self.skip()
            if self.peek() != ",":
                self.pos = saved
                break
            self.pos += 1
            self.skip(newlines=True)
            items.append(self.unary())
        if len(items) == 1:
            return first
        return ast.ArrayLiteral(tuple(items), self.span(start))

    def unary(self) -> ast.Expression:
        self.count()
        start = self.pos
        c = self.peek()
        if c == ",":
            self.pos += 1
            self.skip(newlines=True)
            operand = self.unary()
            return ast.ArrayLiteral((operand,), self.span(start))
        if c == "!":
            self.pos += 1
            self.skip(newlines=True)
            return ast.Unary("!", self.unary(), self.span(start))
        if c and c in DASHES:
            if self.peek(1) and self.peek(1) in DASHES:
                self.pos += 2
                self.skip()
                return ast.Unary("--", self.unary(), self.span(start))
            match = re.match(r"[A-Za-z]+", self.src[self.pos + 1:])
            if match and match.group().lower() in _UNARY_WORDS:
                self.pos += 1 + match.end()
                self.skip(newlines=True)
                return ast.Unary("-" + match.group().lower(), self.unary(), self.span(start))
            self.pos += 1
            self.skip()
            operand = self.unary()
            if isinstance(operand, ast.Number) and operand.value is not None and operand.span.start == start + 1:
                return ast.Number("-" + operand.text, -operand.value, self.span(start))
            return ast.Unary("-", operand, self.span(start))
        if c == "+":
            if self.peek(1) == "+":
                self.pos += 2
                self.skip()
                return ast.Unary("++", self.unary(), self.span(start))
            self.pos += 1
            self.skip()
            return ast.Unary("+", self.unary(), self.span(start))
        if c == "[":
            type_name = self.type_name()
            if self.peek() and self.peek() in ":.[":
                return self.postfix_with_increment(start, self.postfix(type_name, argument_mode=False))
            saved = self.pos
            self.skip()
            if self.starts_unary():
                return ast.Cast(type_name, self.unary(), self.span(start))
            self.pos = saved
            return type_name
        return self.postfix_with_increment(start, self.postfix(self.primary(), argument_mode=False))

    def starts_unary(self) -> bool:
        c = self.peek()
        if not c:
            return False
        if c in "$@([{!," or c in SINGLE_QUOTES or c in DOUBLE_QUOTES or c.isdigit():
            return True
        if c == "." and self.peek(1).isdigit():
            return True
        if c in DASHES:
            match = re.match(r"[A-Za-z]+", self.src[self.pos + 1:])
            return bool(match and match.group().lower() in _UNARY_WORDS) or self.peek(1).isdigit() \
                or bool(self.peek(1)) and self.peek(1) in "$("
        return c == "+" and bool(self.peek(1)) and self.peek(1) in "+0123456789$("

    def postfix_with_increment(self, start: int, expression: ast.Expression) -> ast.Expression:
        if self.src.startswith("++", self.pos) or (self.peek() in DASHES and self.peek(1) in DASHES
                                                   and self.peek(1)):
            operator = "++" if self.peek() == "+" else "--"
            self.pos += 2
            return ast.Unary(operator, expression, self.span(start), postfix=True)
        return expression

    def postfix(self, target: ast.Expression, argument_mode: bool) -> ast.Expression:
        start = target.span.start
        while True:
            c = self.peek()
            null_conditional = False
            if c == "?" and self.peek(1) in ".[" and self.peek(1):
                null_conditional = True
                self.pos += 1
                c = self.peek()
            if c == "." and self.peek(1) != "." or c == ":" and self.peek(1) == ":":
                static = c == ":"
                member_position = self.pos + (2 if static else 1)
                following = self.src[member_position:member_position + 1]
                if argument_mode and not static and not (following and (
                        following.isalnum() or following in "_$({" or following in SINGLE_QUOTES
                        or following in DOUBLE_QUOTES)):
                    return target   # "$x." then a delimiter: literal dot
                self.pos = member_position
                name = self.member_name()
                if self.peek() == "(":
                    arguments = self.call_arguments()
                    target = ast.Invoke(target, name, arguments, static, self.span(start), null_conditional)
                elif self.peek() == "{" and not argument_mode:
                    block = self.script_block()
                    target = ast.Invoke(target, name, (block,), static, self.span(start), null_conditional)
                else:
                    target = ast.Member(target, name, static, self.span(start), null_conditional)
                continue
            if c == "[":
                self.pos += 1
                self.skip(newlines=True)
                index = self.expression()
                self.skip(newlines=True)
                self.expect("]")
                target = ast.Index(target, index, self.span(start), null_conditional)
                continue
            if null_conditional:
                self.pos -= 1
            return target

    def member_name(self) -> ast.Expression:
        start = self.pos
        c = self.peek()
        if c == "$":
            return self.variable()
        if c in SINGLE_QUOTES:
            return ast.StringLiteral(self.single_quoted(), self.span(start))
        if c in DOUBLE_QUOTES:
            return self.double_quoted()
        if c == "(":
            return self.primary()
        while self.pos < len(self.src) and (self.src[self.pos].isalnum() or self.src[self.pos] == "_"):
            self.pos += 1
        if self.pos == start:
            raise self.error("missing member name")
        return ast.StringLiteral(self.src[start:self.pos], self.span(start), bare=True)

    def call_arguments(self) -> tuple[ast.Expression, ...]:
        self.expect("(")
        arguments: list[ast.Expression] = []
        self.skip(newlines=True)
        if self.peek() == ")":
            self.pos += 1
            return ()
        while True:
            self.skip(newlines=True)
            arguments.append(self.binary_call_argument())
            self.skip(newlines=True)
            if self.peek() == ",":
                self.pos += 1
                continue
            self.expect(")")
            return tuple(arguments)

    def binary_call_argument(self) -> ast.Expression:
        """A method argument: an expression without the comma operator."""
        self.enter()
        try:
            start = self.pos
            condition = self.call_coalesce()
            saved = self.pos
            self.skip()
            if self.peek() == "?" and self.peek(1) != "?" and self.pos > saved:
                self.pos += 1
                self.skip(newlines=True)
                then = self.binary_call_argument()
                self.skip(newlines=True)
                self.expect(":")
                self.skip(newlines=True)
                return ast.Ternary(condition, then, self.binary_call_argument(), self.span(start))
            self.pos = saved
            return condition
        finally:
            self.leave()

    def call_coalesce(self) -> ast.Expression:
        # Commas separate method arguments, so operands are unary expressions.
        start = self.pos
        left = self.call_binary(1)
        saved = self.pos
        self.skip()
        if self.src.startswith("??", self.pos):
            self.pos += 2
            self.skip(newlines=True)
            return ast.Binary("??", left, self.call_coalesce(), self.span(start))
        self.pos = saved
        return left

    def call_binary(self, minimum: int) -> ast.Expression:
        start = self.pos
        left = self.unary()
        while True:
            saved = self.pos
            self.skip()
            found = self.binary_operator()
            if found is None or found[1] < minimum:
                self.pos = saved
                return left
            operator, precedence, length = found
            self.pos += length
            self.skip(newlines=True)
            right = self.call_binary(precedence + 1)
            left = ast.Binary(operator, left, right, self.span(start))

    def primary(self) -> ast.Expression:
        start = self.pos
        c = self.peek()
        if c == "$":
            if self.peek(1) == "(":
                return self.subexpression()
            if self.peek(1) == "{":
                return self.braced_variable()
            return self.variable()
        if c == "@":
            following = self.peek(1)
            if following == "(":
                return self.subexpression(array=True)
            if following == "{":
                return self.hashtable()
            if (following in SINGLE_QUOTES or following in DOUBLE_QUOTES) and following and \
                    self.here_string_start(self.pos):
                return self.here_string()
            raise self.error("unexpected '@'")
        if c == "(":
            self.pos += 1
            self.skip(newlines=True)
            if self.peek() == ")":
                raise self.error("missing expression inside '()'")
            body = self.statement()
            self.skip(newlines=True)
            self.expect(")")
            return ast.Paren(body, self.span(start))
        if c == "{":
            return self.script_block()
        if c in SINGLE_QUOTES:
            return ast.StringLiteral(self.single_quoted(), self.span(start))
        if c in DOUBLE_QUOTES:
            return self.double_quoted()
        if c.isdigit() or c == "." and self.peek(1).isdigit():
            match = _NUMBER.match(self.src, self.pos)
            if match is None or match.group("sign"):
                raise self.error("invalid number")
            end = match.end()
            if end < len(self.src) and (self.src[end].isalnum() or self.src[end] == "_"):
                raise self.error(f"unexpected token '{self.token_text()}'")
            self.pos = end
            number = _number(match.group(), self.span(start))
            assert number is not None
            return number
        if c == "[":
            return self.type_name()
        if not c:
            raise self.error("missing expression")
        raise self.error(f"unexpected token '{self.token_text()}'")

    def subexpression(self, array: bool = False) -> ast.SubExpression:
        """``$( ... )`` or, with ``array``, ``@( ... )``."""
        start = self.pos
        self.pos += 2
        self.enter()
        try:
            statements = self.statement_list()
        finally:
            self.leave()
        self.expect(")")
        return ast.SubExpression(ast.Block(tuple(statements), self.span(start)), array, self.span(start))

    def variable(self) -> ast.Variable:
        start = self.pos
        self.pos += 1
        c = self.peek()
        if c in "$^?" and c and not (c == "?" and self.name_char(self.pos + 1)):
            self.pos += 1
            return ast.Variable(c, self.span(start))
        name_start = self.pos
        while self.name_char(self.pos):
            self.pos += 1
        name = self.src[name_start:self.pos]
        if not name:
            raise self.error("missing variable name")
        if self.peek() == ":" and self.peek(1) != ":" and self.name_char(self.pos + 1):
            qualifier = name
            self.pos += 1
            name_start = self.pos
            while self.name_char(self.pos):
                self.pos += 1
            name = self.src[name_start:self.pos]
            scope = _SCOPES.get(qualifier.lower())
            if scope is not None:
                return ast.Variable(name, self.span(start), scope=scope)
            return ast.Variable(name, self.span(start), drive=qualifier.lower())
        return ast.Variable(name, self.span(start))

    def name_char(self, position: int) -> bool:
        if position >= len(self.src):
            return False
        c = self.src[position]
        return c.isalnum() or c in "_?"

    def braced_variable(self) -> ast.Variable:
        start = self.pos
        self.pos += 2
        out: list[str] = []
        while True:
            if self.at_end():
                raise self.error("missing '}' in variable name", start)
            c = self.src[self.pos]
            if c == "}":
                self.pos += 1
                break
            if c == "`" and self.pos + 1 < len(self.src):
                out.append(self.src[self.pos + 1])
                self.pos += 2
                continue
            out.append(c)
            self.pos += 1
        text = "".join(out)
        match = re.fullmatch(r"(\w+):(.*)", text, re.S)
        if match and match.group(2):
            qualifier, name = match.group(1), match.group(2)
            scope = _SCOPES.get(qualifier.lower())
            if scope is not None:
                return ast.Variable(name, self.span(start), scope=scope)
            return ast.Variable(name, self.span(start), drive=qualifier.lower())
        return ast.Variable(text, self.span(start))

    def type_name(self) -> ast.TypeName:
        """``[...]`` with nested brackets; attributes keep their arguments."""
        start = self.pos
        depth = 0
        while self.pos < len(self.src):
            c = self.src[self.pos]
            if c == "[":
                depth += 1
            elif c == "]":
                depth -= 1
                if depth == 0:
                    self.pos += 1
                    return ast.TypeName(self.src[start + 1:self.pos - 1].strip(), self.span(start))
            elif c in SINGLE_QUOTES or c in DOUBLE_QUOTES:
                self.pos = self.skip_quoted(self.pos)
                continue
            elif c in NEWLINES and depth == 1 and "(" not in self.src[start:self.pos]:
                break
            self.pos += 1
        raise self.error("missing ']'", start)

    def hashtable(self) -> ast.Hashtable:
        start = self.pos
        self.pos += 2
        entries: list[ast.HashEntry] = []
        self.enter()
        try:
            while True:
                self.skip(newlines=True)
                while self.peek() == ";":
                    self.pos += 1
                    self.skip(newlines=True)
                if self.peek() == "}":
                    self.pos += 1
                    return ast.Hashtable(tuple(entries), self.span(start))
                if self.at_end():
                    raise self.error("missing '}' in hashtable", start)
                key = self.hash_key()
                self.skip()
                self.expect("=", "'=' in hashtable")
                self.skip(newlines=True)
                value = self.statement()
                entries.append(ast.HashEntry(key, value))
                self.skip()
                if not (self.peek() in ";}" or self.peek() in NEWLINES) or self.at_end():
                    raise self.error("missing ';' or newline between hashtable entries")
        finally:
            self.leave()

    def hash_key(self) -> ast.Expression:
        start = self.pos
        c = self.peek()
        if c.isalpha() or c == "_" or c.isdigit():
            while self.pos < len(self.src) and self.src[self.pos] not in _ARGUMENT_END and self.src[self.pos] not in "=":
                self.pos += 1
            text = self.src[start:self.pos]
            number = _number(text, self.span(start))
            return number if number is not None else ast.StringLiteral(text, self.span(start), bare=True)
        return self.unary()

    def script_block(self) -> ast.ScriptBlock:
        start = self.pos
        self.expect("{")
        self.enter()
        try:
            self.skip(newlines=True)
            parameters = None
            # Attributes such as [CmdletBinding()] may precede param(...).
            saved = self.pos
            while self.peek() == "[":
                self.type_name()
                self.skip(newlines=True)
            if self.keyword() == "param":
                self.consume_keyword("param")
                self.skip(newlines=True)
                self.expect("(")
                parameters = self.parameter_list(")")
            else:
                self.pos = saved
            self.skip(newlines=True)
            keyword = self.keyword()
            blocks: list[tuple[str, ast.Block]] = []
            if keyword in _NAMED_BLOCKS:
                while True:
                    self.skip(newlines=True)
                    while self.peek() == ";":
                        self.pos += 1
                        self.skip(newlines=True)
                    if self.peek() == "}":
                        break
                    keyword = self.keyword()
                    if keyword not in _NAMED_BLOCKS:
                        raise self.error("expected begin, process, end or clean block")
                    self.consume_keyword(keyword)
                    blocks.append((keyword, self.block()))
            else:
                body_start = self.pos
                statements = self.statement_list()
                blocks.append(("end", ast.Block(tuple(statements), self.span(body_start))))
            self.skip(newlines=True)
            self.expect("}")
        finally:
            self.leave()
        return ast.ScriptBlock(parameters, tuple(blocks), self.span(start))

    def parameter_list(self, closing: str) -> tuple[ast.Parameter, ...]:
        parameters: list[ast.Parameter] = []
        while True:
            self.skip(newlines=True)
            if self.peek() == closing:
                self.pos += 1
                return tuple(parameters)
            start = self.pos
            types: list[ast.TypeName] = []
            while self.peek() == "[":
                types.append(self.type_name())
                self.skip(newlines=True)
            if self.peek() != "$":
                raise self.error("missing parameter variable")
            variable = self.variable()
            self.skip(newlines=True)
            default = None
            if self.peek() == "=":
                self.pos += 1
                self.skip(newlines=True)
                default = self.binary_call_argument()
            parameters.append(ast.Parameter(variable.name, tuple(types), default, self.span(start)))
            self.skip(newlines=True)
            if self.peek() == ",":
                self.pos += 1
            elif self.peek() != closing:
                raise self.error(f"missing ',' or '{closing}' in parameter list")


def _switch_option(option: str) -> str:
    for name in ("regex", "wildcard", "exact", "casesensitive", "parallel"):
        if name.startswith(option):
            return name
    return option


def _string(parts: list[str | ast.Expression], span: Span) -> ast.StringLiteral | ast.ExpandableString:
    if all(isinstance(p, str) for p in parts):
        return ast.StringLiteral("".join(parts), span)  # type: ignore[arg-type]
    return ast.ExpandableString(tuple(parts), span)


def _number(text: str, span: Span) -> ast.Number | None:
    """A numeric literal, or None when ``text`` is not one."""
    match = _NUMBER.fullmatch(text)
    if match is None:
        return None
    value: int | float | None
    try:
        if match.group("hex"):
            value = parse_int(match.group("hex"), 16)
        else:
            digits = match.group("dec")
            value = float(digits) if any(c in digits for c in ".eE") else parse_int(digits)
            if match.group("type") and match.group("type").lower() == "d":
                value = float(value)
        if match.group("mult"):
            value = value * _MULTIPLIERS[match.group("mult").lower()]
        if match.group("sign") and match.group("sign") != "+":
            value = -value
    except (ValueError, OverflowError):
        value = None
    return ast.Number(text, value, span)
