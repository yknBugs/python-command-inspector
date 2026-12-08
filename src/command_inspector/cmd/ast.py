"""CMD syntax tree (phase 2 of the batch line parser).

CMD does not split arguments for a command: phase 2 only finds the command
token, redirections and the operators between commands. Everything after
the command token is kept as one raw *tail*: carets removed, quotes kept,
delimiters preserved. Each internal command parses its own tail, and an
external program receives it in its command line (see ``arguments.py``).

Spans are character offsets in :attr:`ParsedLine.text`, the logical line
after percent expansion, not in the original source.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from ..core.effects import Span


@dataclass(frozen=True, slots=True)
class Word:
    """A phase-2 token: escaping carets removed, quotes kept."""
    text: str
    span: Span


class RedirectOp(Enum):
    OUT = ">"
    APPEND = ">>"
    IN = "<"


@dataclass(frozen=True, slots=True)
class Redirect:
    """``[handle]op target`` or ``[handle]op&handle``. ``handle`` is None when
    no digit precedes the operator (1 for output, 0 for input)."""
    op: RedirectOp
    handle: int | None
    target: Word | None
    merge: int | None
    span: Span

    @property
    def stream(self) -> int:
        if self.handle is not None:
            return self.handle
        return 0 if self.op is RedirectOp.IN else 1


@dataclass(frozen=True, slots=True)
class Command:
    """A command token and its raw tail. ``quiet`` is a leading ``@``."""
    name: Word
    tail: str
    tail_span: Span
    redirects: tuple[Redirect, ...]
    span: Span
    quiet: bool = False


@dataclass(frozen=True, slots=True)
class Block:
    """A parenthesized command block."""
    body: Node | None
    redirects: tuple[Redirect, ...]
    span: Span
    quiet: bool = False


@dataclass(frozen=True, slots=True)
class Pipeline:
    commands: tuple[Node, ...]
    span: Span


class Connector(Enum):
    AND = "&&"
    OR = "||"


@dataclass(frozen=True, slots=True)
class AndOr:
    first: Node
    rest: tuple[tuple[Connector, Node], ...]
    span: Span


@dataclass(frozen=True, slots=True)
class Sequence:
    """Commands joined by ``&`` or by line breaks inside a block."""
    items: tuple[Node, ...]
    span: Span


class IfKind(Enum):
    COMPARE = "compare"              # a==b, a EQU b, ...
    EXIST = "exist"
    DEFINED = "defined"
    ERRORLEVEL = "errorlevel"
    CMDEXTVERSION = "cmdextversion"


@dataclass(frozen=True, slots=True)
class If:
    """``operator`` is ``==`` or one of EQU NEQ LSS LEQ GTR GEQ (upper case)
    for comparisons, else None. The then-part takes the rest of the line
    unless it is a block; ``else`` is only recognized after a block."""
    kind: IfKind
    negate: bool
    ignore_case: bool
    operands: tuple[Word, ...]
    operator: str | None
    then: Node | None
    otherwise: Node | None
    span: Span
    quiet: bool = False


class ForVariant(Enum):
    FILES = ""
    DIRECTORIES = "/d"
    RECURSIVE = "/r"
    NUMBERS = "/l"
    PARSE = "/f"


@dataclass(frozen=True, slots=True)
class For:
    """``items`` is the raw text inside ``in (...)``, line breaks as spaces.
    ``root`` is the path of ``for /r``; ``options`` the option string of
    ``for /f``. ``variable`` is the single character after ``%``."""
    variant: ForVariant
    variable: str
    items: str
    body: Node | None
    span: Span
    root: Word | None = None
    options: Word | None = None
    quiet: bool = False


@dataclass(frozen=True, slots=True)
class Rem:
    """``rem``: the rest of the physical line is ignored, ``&`` and ``)``
    included."""
    text: str
    span: Span


@dataclass(frozen=True, slots=True)
class Label:
    """A ``:label`` line (and ``::`` comments). Not executed."""
    name: str
    span: Span


@dataclass(frozen=True, slots=True)
class Unsupported:
    """Text the parser could not turn into a command. ``error`` is False for
    valid syntax that is not modeled."""
    description: str
    span: Span
    error: bool = True


Node = Command | Block | Pipeline | AndOr | Sequence | If | For | Rem | Label | Unsupported


@dataclass(frozen=True, slots=True)
class ParsedLine:
    """One logical line: a physical line plus the lines a block, a ``for``
    item list or a caret continuation pulled in. ``source`` is its span in
    the original source; ``text`` the expanded text node spans refer to."""
    node: Node | None
    text: str
    source: Span
    errors: tuple[Unsupported, ...] = ()


def dump(node: Node | None) -> str:
    """Compact S-expression form, for tests and debugging."""
    if node is None:
        return "_"
    if isinstance(node, Command):
        parts = [node.name.text]
        if node.tail.strip(" \t"):
            parts.append("'" + node.tail.strip(" \t") + "'")
        parts += [_redirect(r) for r in node.redirects]
        return ("@" if node.quiet else "") + "(cmd " + " ".join(parts) + ")"
    if isinstance(node, Block):
        redirects = "".join(" " + _redirect(r) for r in node.redirects)
        return ("@" if node.quiet else "") + "(block " + dump(node.body) + redirects + ")"
    if isinstance(node, Pipeline):
        return "(| " + " ".join(dump(c) for c in node.commands) + ")"
    if isinstance(node, AndOr):
        text = dump(node.first)
        for connector, item in node.rest:
            text = f"({connector.value} {text} {dump(item)})"
        return text
    if isinstance(node, Sequence):
        return "(& " + " ".join(dump(i) for i in node.items) + ")"
    if isinstance(node, If):
        flags = ("/i " if node.ignore_case else "") + ("not " if node.negate else "")
        operands = [o.text for o in node.operands]
        if node.operator is not None:
            operands.insert(1, node.operator)
        else:
            operands.insert(0, node.kind.value)
        otherwise = f" else {dump(node.otherwise)}" if node.otherwise is not None else ""
        return f"(if {flags}{' '.join(operands)} {dump(node.then)}{otherwise})"
    if isinstance(node, For):
        extra = "".join(f" {w.text}" for w in (node.root, node.options) if w is not None)
        variant = f" {node.variant.value}" if node.variant.value else ""
        return f"(for{variant}{extra} %{node.variable} ({node.items}) {dump(node.body)})"
    if isinstance(node, Rem):
        return "(rem)"
    if isinstance(node, Label):
        return f"(:{node.name})"
    return f"(unsupported {node.description!r})"


def _redirect(redirect: Redirect) -> str:
    handle = str(redirect.handle) if redirect.handle is not None else ""
    target = f"&{redirect.merge}" if redirect.merge is not None else f" {redirect.target.text if redirect.target else '_'}"
    return f"({handle}{redirect.op.value}{target})"
