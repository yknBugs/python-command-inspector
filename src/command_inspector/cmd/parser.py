"""CMD line parser: phase 2 of the batch line parser, with lines read lazily.

CMD expands ``%VAR%`` in each physical line *before* it finds commands, so a
variable whose value contains ``&`` runs a second command. The parser
therefore never sees the whole script at once: :meth:`CmdParser.lines`
yields one logical line at a time and calls ``expand`` on every physical
line when it is read, so the caller can supply the variable values in effect
at that moment. A block, a ``for`` item list and a caret continuation pull
more physical lines into the same logical line, each expanded before the
block runs.

Rules follow the reverse-engineered model of CMD's parser by jeb and
dbenham (https://stackoverflow.com/q/4094699):

* Token delimiters are space, tab, ``; , =``, VT, FF and 0xFF.
* ``^`` escapes the next character outside quotes. A caret at the end of a
  line joins the next line and escapes its first character.
* ``"`` toggles quoting; quoted characters are never special. A line end
  ends a quote. A closing quote cannot be escaped.
* ``& && || |`` join commands (``|`` binds tightest, then ``&& ||``, then
  ``&``). Redirections may appear anywhere in a command; a single unescaped
  digit right before the operator names the handle.
* ``(`` starts a block only where a command is expected. Inside a block, an
  unquoted ``)`` ends it and line breaks separate commands.
* ``rem``, labels (``:name``, ``::``) and a ``)`` where a command is
  expected at the top level make the rest of the physical line inert,
  ``&`` and ``)`` included.
* ``if`` and ``for`` take the rest of the line as their body unless the
  body is a block. ``else`` is recognized only after a block.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator

from ..core.numbers import parse_int
from ..core.effects import Span
from ..core.limits import Limits, SourceTooLarge
from . import ast

DELIMITERS = frozenset(" \t;,=\x0b\x0c\xff")
_COMPARE_WORDS = frozenset({"EQU", "NEQ", "LSS", "LEQ", "GTR", "GEQ"})
_IF_KINDS = {"exist": ast.IfKind.EXIST, "defined": ast.IfKind.DEFINED,
             "errorlevel": ast.IfKind.ERRORLEVEL, "cmdextversion": ast.IfKind.CMDEXTVERSION}
_FOR_VARIANTS = {v.value: v for v in ast.ForVariant if v.value}


class _Source:
    """Physical lines of the source, each expanded when it is read."""

    def __init__(self, text: str, expand: Callable[[str], str] | None, start: int):
        self.text = text.replace("\x1a", "\n")    # Ctrl-Z reads as a line feed
        self.offset = start
        self.end = start
        self.expand = expand

    def physical(self) -> str | None:
        if self.offset >= len(self.text):
            return None
        end = self.text.find("\n", self.offset)
        end = len(self.text) if end < 0 else end
        raw = self.text[self.offset:end]
        self.end, self.offset = end, end + 1
        expanded = self.expand(raw) if self.expand is not None else raw
        return expanded.replace("\r", "")         # phase 1.5


class _Budget:
    def __init__(self, limits: Limits):
        self.limits = limits
        self.nodes = 0

    def node(self) -> None:
        self.nodes += 1
        if self.nodes > self.limits.source_nodes:
            raise SourceTooLarge("too many syntax nodes")


class _Line:
    def __init__(self, first: str, source: _Source, budget: _Budget):
        self.s = first
        self.i = 0
        self.source = source
        self.budget = budget
        self.depth = 0            # open blocks
        self.nesting = 0          # blocks, if and for bodies
        self.errors: list[ast.Unsupported] = []

    # Characters ---------------------------------------------------------------------

    def more(self) -> bool:
        line = self.source.physical()
        if line is None:
            return False
        self.s += "\n" + line
        return True

    def peek(self) -> str:
        """The next character; inside a block, reading on into the next line."""
        if self.i < len(self.s):
            return self.s[self.i]
        if self.depth > 0 and self.more():
            return self.s[self.i]
        return ""

    def at(self, offset: int = 0) -> str:
        index = self.i + offset
        return self.s[index] if index < len(self.s) else ""

    def escaped(self) -> str | None:
        """The character after a caret (already skipped), taken literally."""
        if self.i >= len(self.s):
            line = self.source.physical()
            if line is None:
                return None
            self.s += line                      # the caret joins the next line
            if self.i >= len(self.s):
                return None                     # an empty last line
        if self.s[self.i] == "\n":              # an escaped line break is dropped
            self.i += 1
            if self.i >= len(self.s):
                line = self.source.physical()
                if line is None:
                    return None
                self.s += line
            if self.i >= len(self.s):
                return None
        c = self.s[self.i]
        self.i += 1
        return c

    def skip_delimiters(self) -> None:
        while self.peek() in DELIMITERS and self.peek():
            self.i += 1

    def ends_command(self, c: str) -> bool:
        return c in ("", "\n", "&", "|") or (c == ")" and self.depth > 0)

    def error(self, description: str, start: int, error: bool = True) -> None:
        self.errors.append(ast.Unsupported(description, Span(start, max(start, self.i)), error))

    def rest_of_physical_line(self) -> str:
        end = self.s.find("\n", self.i)
        end = len(self.s) if end < 0 else end
        text, self.i = self.s[self.i:end], end
        return text

    # Tokens ---------------------------------------------------------------------------

    def word(self, *, command: bool = False) -> ast.Word | None:
        start, out, quoted = self.i, [], False
        while self.i < len(self.s):
            c = self.s[self.i]
            if quoted:
                if c == "\n":
                    break
                out.append(c)
                self.i += 1
                quoted = c != '"'
                continue
            if c == '"':
                quoted = True
            elif c == "^":
                self.i += 1
                literal = self.escaped()
                if literal is not None:
                    out.append(literal)
                continue
            elif c in DELIMITERS or c in "&|<>\n" or (c == ")" and self.depth > 0) or (command and c == "("):
                break
            out.append(c)
            self.i += 1
        if self.i == start:
            return None
        return ast.Word("".join(out), Span(start, self.i))

    def lookahead(self) -> str:
        start = self.i
        word = self.word()
        self.i = start
        return word.text.lower() if word is not None else ""

    def redirect_ahead(self) -> bool:
        c = self.at()
        return c in "<>" and c != "" or (c.isdigit() and self.at(1) in "<>" and self.at(1) != "")

    def redirect(self, handle: int | None, start: int) -> ast.Redirect:
        if self.at().isdigit():
            handle = parse_int(self.at())
            self.i += 1
        c = self.at()
        self.i += 1
        op = ast.RedirectOp.IN
        if c == ">":
            op = ast.RedirectOp.OUT
            if self.at() == ">":
                op = ast.RedirectOp.APPEND
                self.i += 1
        if self.at() == "&":
            self.i += 1
            self.skip_delimiters()
            merge = None
            if self.at().isdigit():
                merge = parse_int(self.at())
                self.i += 1
            else:
                self.error("redirection needs a handle after '&'", start)
            return ast.Redirect(op, handle, None, merge, Span(start, self.i))
        self.skip_delimiters()
        target = self.word()
        if target is None or not target.text:
            self.error("redirection without a target", start)
            target = None
        self.budget.node()
        return ast.Redirect(op, handle, target, None, Span(start, self.i))

    def tail(self) -> tuple[str, Span, list[ast.Redirect]]:
        """The raw argument text of a command, redirections taken out."""
        start, out, redirects = self.i, [], []
        quoted, escaped_last = False, False
        while self.i < len(self.s):
            c = self.s[self.i]
            if quoted:
                if c == "\n":
                    break
                out.append(c)
                self.i += 1
                quoted = c != '"'
                escaped_last = False
                continue
            if c == "^":
                self.i += 1
                literal = self.escaped()
                if literal is not None:
                    out.append(literal)
                escaped_last = True
                continue
            if self.ends_command(c):
                break
            if c in "<>":
                handle = None
                if out and out[-1].isdigit() and not escaped_last and (len(out) == 1 or out[-2] in DELIMITERS):
                    handle = parse_int(out.pop())
                redirects.append(self.redirect(handle, self.i - (1 if handle is not None else 0)))
                escaped_last = False
                continue
            quoted = c == '"'
            escaped_last = False
            out.append(c)
            self.i += 1
        return "".join(out), Span(start, self.i), redirects

    # Grammar --------------------------------------------------------------------------

    def enter(self) -> None:
        self.nesting += 1
        if self.nesting > self.budget.limits.syntax_nesting:
            raise SourceTooLarge("blocks nested too deeply")

    def sequence(self, *, lines: bool) -> ast.Node | None:
        """Commands joined by ``&`` (and by line breaks inside a block when
        ``lines``); stops at the end of the line or at the block's ``)``."""
        start, items = self.i, []
        while True:
            self.skip_delimiters()
            c = self.peek()
            if c == "\n" and lines and self.depth > 0:
                self.i += 1
                continue
            if c in ("", "\n") or (c == ")" and self.depth > 0):
                break
            if c in "&|":
                self.i += 2 if self.at(1) == c else 1
                self.error(f"'{c}' was unexpected at this time", self.i - 1)
                continue
            node = self.and_or()
            if node is not None:
                items.append(node)
            self.skip_delimiters()
            c = self.peek()
            if c == "&" and self.at(1) != "&":
                self.i += 1
                continue
            if c == "\n" and lines and self.depth > 0:
                continue
            if self.ends_command(c):
                if c in "&|" and c:
                    continue
                break
            begin = self.i
            self.rest_of_physical_line()
            self.error("unexpected text after a command", begin)
            break
        if not items:
            return None
        if len(items) == 1:
            return items[0]
        self.budget.node()
        return ast.Sequence(tuple(items), Span(start, self.i))

    def and_or(self) -> ast.Node | None:
        start = self.i
        first = self.pipeline()
        rest: list[tuple[ast.Connector, ast.Node]] = []
        while True:
            self.skip_delimiters()
            if self.at() == self.at(1) and self.at() in ("&", "|") and self.at():
                connector = ast.Connector.AND if self.at() == "&" else ast.Connector.OR
                self.i += 2
                begin = self.i
                item = self.pipeline()
                if item is None:
                    self.error(f"a command must follow '{connector.value}'", begin)
                    break
                rest.append((connector, item))
                continue
            break
        if first is None:
            if rest:
                self.error("a command must precede '&&' or '||'", start)
                return rest[0][1] if len(rest) == 1 else None
            return None
        if not rest:
            return first
        self.budget.node()
        return ast.AndOr(first, tuple(rest), Span(start, self.i))

    def pipeline(self) -> ast.Node | None:
        start = self.i
        commands = [self.command()]
        while True:
            self.skip_delimiters()
            if self.at() == "|" and self.at(1) != "|":
                self.i += 1
                begin = self.i
                item = self.command()
                if item is None:
                    self.error("a command must follow '|'", begin)
                    break
                commands.append(item)
                continue
            break
        present = [c for c in commands if c is not None]
        if len(present) < len(commands) and len(commands) > 1:
            self.error("a command must precede '|'", start)
        if not present:
            return None
        if len(present) == 1:
            return present[0]
        self.budget.node()
        return ast.Pipeline(tuple(present), Span(start, self.i))

    def command(self) -> ast.Node | None:
        start = self.i
        quiet, redirects = False, []
        while True:
            self.skip_delimiters()
            if self.peek() == "@" and not redirects:
                quiet = True
                self.i += 1
                continue
            if self.redirect_ahead():
                redirects.append(self.redirect(None, self.i))
                continue
            break
        c = self.peek()
        if c == "(":
            return self.block(start, quiet, redirects)
        if self.ends_command(c):
            if redirects:
                self.error("redirection without a command", start)
            return None
        if c == ")":                            # top level: the rest of the line is inert
            self.budget.node()
            return ast.Rem(self.rest_of_physical_line(), Span(start, self.i))
        name = self.word(command=True)
        assert name is not None
        lowered = name.text.lower()
        self.budget.node()
        if name.text.startswith(":"):
            self.rest_of_physical_line()
            return ast.Label(name.text[1:], Span(start, self.i))
        if lowered == "rem":
            return ast.Rem(self.rest_of_physical_line(), Span(start, self.i))
        help_ = self.s[self.i:].lstrip(" \t,;=").startswith("/?")         # "if /?" prints help
        if lowered == "if" and (self.at() in DELIMITERS and self.at()) and not help_:
            return self.if_(start, quiet)
        if lowered == "for" and (self.at() in DELIMITERS and self.at()) and not help_:
            return self.for_(start, quiet)
        tail, tail_span, more = self.tail()
        return ast.Command(name, tail, tail_span, tuple(redirects + more), Span(start, self.i), quiet)

    def block(self, start: int, quiet: bool, redirects: list[ast.Redirect]) -> ast.Block:
        self.i += 1
        self.depth += 1
        self.enter()
        body = self.sequence(lines=True)
        self.nesting -= 1
        if self.peek() == ")":
            self.i += 1
        else:
            self.error("block is missing ')'", start)
        self.depth -= 1
        while True:
            self.skip_delimiters()
            if self.redirect_ahead():
                redirects.append(self.redirect(None, self.i))
                continue
            break
        self.budget.node()
        return ast.Block(body, tuple(redirects), Span(start, self.i), quiet)

    def body(self, owner: str) -> ast.Node | None:
        self.skip_delimiters()
        begin = self.i
        self.enter()
        node = self.command() if self.peek() == "(" else self.sequence(lines=False)
        self.nesting -= 1
        if node is None:
            self.error(f"{owner} needs a command", begin)
        return node

    def if_(self, start: int, quiet: bool) -> ast.Node:
        ignore_case = negate = False
        while True:
            self.skip_delimiters()
            word = self.lookahead()
            if word == "/i" and not ignore_case:
                ignore_case = True
            elif word == "not" and not negate:
                negate = True
            else:
                break
            self.word()
        kind, operator = ast.IfKind.COMPARE, None
        operands: list[ast.Word] = []
        word = self.lookahead()
        if word in _IF_KINDS:
            kind = _IF_KINDS[word]
            self.word()
            self.skip_delimiters()
            operand = self.word()
            if operand is None:
                self.error(f"if {word} needs an operand", start)
                self.rest_of_physical_line()
                return ast.Unsupported(f"if {word} without an operand", Span(start, self.i))
            operands.append(operand)
        else:
            left = self.word()
            while self.at() in " \t,;" and self.at():
                self.i += 1
            if self.s.startswith("==", self.i):
                operator = "=="
                self.i += 2
            elif self.lookahead().upper() in _COMPARE_WORDS:
                operator = self.lookahead().upper()
                self.word()
            self.skip_delimiters()
            right = self.word()
            if left is None or operator is None or right is None:
                self.error("invalid if comparison", start)
                self.rest_of_physical_line()
                return ast.Unsupported("invalid if comparison", Span(start, self.i))
            operands += [left, right]
        then = self.body("if")
        otherwise = None
        if isinstance(then, ast.Block):
            mark = self.i
            while self.at() in " \t" and self.at():
                self.i += 1
            if self.lookahead() == "else" or self.s[self.i:self.i + 5].lower() == "else(":
                self.i += 4
                otherwise = self.body("else")
            else:
                self.i = mark
        self.budget.node()
        return ast.If(kind, negate, ignore_case, tuple(operands), operator, then, otherwise, Span(start, self.i), quiet)

    def keyword(self, name: str) -> bool:
        self.skip_delimiters()
        size = len(name)
        if self.s[self.i:self.i + size].lower() == name and (self.at(size) in DELIMITERS or self.at(size) == "("):
            self.i += size
            return True
        return False

    def for_(self, start: int, quiet: bool) -> ast.Node:
        variant, root, options = ast.ForVariant.FILES, None, None
        self.skip_delimiters()
        if self.lookahead() in _FOR_VARIANTS:
            variant = _FOR_VARIANTS[self.lookahead()]
            self.word()
            self.skip_delimiters()
            if variant is ast.ForVariant.RECURSIVE and not self.at() == "%":
                root = self.word()
            elif variant is ast.ForVariant.PARSE and self.at() == '"':
                options = self.word()
            self.skip_delimiters()
        variable = self.word()
        if variable is None or len(variable.text) != 2 or variable.text[0] != "%":
            text = variable.text if variable is not None else ""
            self.error(f"{text or 'for'} was unexpected at this time", start)
            self.rest_of_physical_line()
            return ast.Unsupported("invalid for variable", Span(start, self.i))
        if not self.keyword("in"):
            self.error("for needs 'in'", start)
            self.rest_of_physical_line()
            return ast.Unsupported("for needs 'in'", Span(start, self.i))
        self.skip_delimiters()
        items = self.items(start)
        if items is None:
            return ast.Unsupported("for needs a parenthesized item list", Span(start, self.i))
        if not self.keyword("do"):
            self.error("for needs 'do'", start)
            self.rest_of_physical_line()
            return ast.Unsupported("for needs 'do'", Span(start, self.i))
        body = self.body("for")
        self.budget.node()
        return ast.For(variant, variable.text[1], items, body, Span(start, self.i), root, options, quiet)

    def items(self, start: int) -> str | None:
        if self.at() != "(":
            self.error("for needs '(' after 'in'", start)
            self.rest_of_physical_line()
            return None
        self.i += 1
        out, quoted = [], False
        while True:
            if self.i >= len(self.s):
                if not self.more():
                    self.error("for item list is missing ')'", start)
                    return "".join(out)
            c = self.s[self.i]
            if c == "\n":                       # line breaks are spaces here
                out.append(" ")
                self.i += 1
                quoted = False
                continue
            if quoted:
                out.append(c)
                self.i += 1
                quoted = c != '"'
                continue
            if c == "^":
                self.i += 1
                literal = self.escaped()
                if literal is not None:
                    out.append(literal)
                continue
            if c == ")":
                self.i += 1
                return "".join(out)
            quoted = c == '"'
            out.append(c)
            self.i += 1

    def parse(self) -> ast.Node | None:
        node = self.sequence(lines=False)
        return node


class CmdParser:
    def __init__(self, limits: Limits):
        self.limits = limits

    def lines(self, source: str, *, expand: Callable[[str], str] | None = None,
              start: int = 0) -> Iterator[ast.ParsedLine]:
        """Logical lines from ``start``, parsed one at a time. ``expand`` is
        phase 1 (percent expansion), applied to each physical line when it is
        read; the caller may change what it expands to between lines."""
        if len(source.encode("utf-8", "surrogatepass")) > self.limits.source_bytes:
            raise SourceTooLarge("source too large")
        reader = _Source(source, expand, start)
        budget = _Budget(self.limits)
        while True:
            begin = reader.offset
            first = reader.physical()
            if first is None:
                return
            line = _Line(first, reader, budget)
            node = line.parse()
            yield ast.ParsedLine(node, line.s, Span(begin, reader.end), tuple(line.errors))

    def parse(self, source: str, *, expand: Callable[[str], str] | None = None) -> list[ast.ParsedLine]:
        return list(self.lines(source, expand=expand))
