"""A small, typed syntax tree for command shells.

Parsers convert their concrete syntax (tree-sitter for Bash) into these
records, so the interpreter never inspects parser node names. Every node keeps
its :class:`Span` for explanations. Constructs a parser cannot convert become
:class:`Unsupported`, which the interpreter treats as "anything may happen".
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from ..core.effects import Span


# Words ------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Lit:
    """Literal characters. ``quoted`` text is never split or globbed."""
    text: str
    quoted: bool


class ParamOp(Enum):
    DEFAULT = "-"                # ${x-w}
    DEFAULT_IF_EMPTY = ":-"      # ${x:-w}
    ASSIGN = "="                 # ${x=w}
    ASSIGN_IF_EMPTY = ":="       # ${x:=w}
    ERROR = "?"                  # ${x?w}
    ERROR_IF_EMPTY = ":?"        # ${x:?w}
    ALTERNATE = "+"              # ${x+w}
    ALTERNATE_IF_SET = ":+"      # ${x:+w}
    REMOVE_SHORT_PREFIX = "#"    # ${x#p}
    REMOVE_LONG_PREFIX = "##"    # ${x##p}
    REMOVE_SHORT_SUFFIX = "%"    # ${x%p}
    REMOVE_LONG_SUFFIX = "%%"    # ${x%%p}
    REPLACE_FIRST = "/"          # ${x/p/r}
    REPLACE_ALL = "//"           # ${x//p/r}
    UPPER_ALL = "^^"
    UPPER_FIRST = "^"
    LOWER_ALL = ",,"
    LOWER_FIRST = ","
    SUBSTRING = ":"              # ${x:offset} and ${x:offset:length}: arithmetic in arg and replacement
    LENGTH = "#len"              # ${#x}
    KEYS = "!keys"               # ${!a[@]}, ${!a[*]}: the indices of an array
    NAMES = "!names"             # ${!prefix*}, ${!prefix@}: names of the variables that start so
    OTHER = "other"              # recognized as an expansion, not modeled


@dataclass(frozen=True, slots=True)
class Param:
    """``$name`` or ``${name op arg}``. ``name`` may be special: ``?``, ``@``, ``1``."""
    name: str
    quoted: bool
    op: ParamOp | None = None
    arg: Word | None = None
    replacement: Word | None = None
    subscript: Word | None = None    # ${name[index]}
    elements: str | None = None      # ${name[@]} or ${name[*]}: "@" or "*"
    bare: bool = False               # $name, without braces: brace expansion may lengthen the name
    indirect: bool = False           # ${!name...}: of the variable whose name $name holds


@dataclass(frozen=True, slots=True)
class CommandSub:
    body: Node
    quoted: bool


@dataclass(frozen=True, slots=True)
class Arith:
    expression: str
    quoted: bool


class ProcessDirection(Enum):
    INPUT = "<("
    OUTPUT = ">("


@dataclass(frozen=True, slots=True)
class ProcessSub:
    body: Node
    direction: ProcessDirection


@dataclass(frozen=True, slots=True)
class Tilde:
    """``~`` or ``~user`` at the start of a word."""
    user: str | None


@dataclass(frozen=True, slots=True)
class Unknown:
    """A word piece the parser could not convert; it expands to unknown text."""
    description: str


Part = Lit | Param | CommandSub | Arith | ProcessSub | Tilde | Unknown


@dataclass(frozen=True, slots=True)
class Word:
    parts: tuple[Part, ...]
    span: Span

    @property
    def literal(self) -> str | None:
        """The word's text when it consists only of literal parts."""
        if all(isinstance(p, Lit) for p in self.parts):
            return "".join(p.text for p in self.parts)  # type: ignore[union-attr]
        return None


# Redirections and assignments ---------------------------------------------------

class RedirectOp(Enum):
    READ = "<"
    WRITE = ">"
    CLOBBER = ">|"
    APPEND = ">>"
    READ_WRITE = "<>"
    DUPLICATE_OUTPUT = ">&"
    DUPLICATE_INPUT = "<&"
    WRITE_BOTH = "&>"
    APPEND_BOTH = "&>>"
    HEREDOC = "<<"
    HERESTRING = "<<<"


@dataclass(frozen=True, slots=True)
class Redirect:
    op: RedirectOp
    fd: int | None              # explicit descriptor, else the operator's default
    target: Word | None         # file, descriptor number or "-"; None for heredocs
    body: Word | None           # heredoc body or herestring word
    span: Span
    fd_var: str | None = None   # {name}>file: bash opens a new descriptor and puts its number in $name


@dataclass(frozen=True, slots=True)
class Assignment:
    name: str
    value: Word | None          # None for ``name=`` with nothing after it
    append: bool                # ``+=``
    span: Span
    array: tuple[Word, ...] | None = None   # name=(a b c)
    index: Word | None = None               # name[index]=value


# Commands ------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class SimpleCommand:
    assignments: tuple[Assignment, ...]
    words: tuple[Word, ...]
    redirects: tuple[Redirect, ...]
    span: Span


@dataclass(frozen=True, slots=True)
class Declaration:
    """``export``, ``local``, ``declare``, ``readonly`` and ``typeset``: their
    assignment operands are not split or globbed."""
    keyword: str
    options: tuple[Word, ...]
    operands: tuple[Assignment | Word, ...]
    span: Span


@dataclass(frozen=True, slots=True)
class Pipeline:
    commands: tuple[Node, ...]
    negated: bool
    stderr_piped: tuple[bool, ...]   # per connection: ``|&`` also pipes stderr
    span: Span


class Connector(Enum):
    AND = "&&"
    OR = "||"


@dataclass(frozen=True, slots=True)
class AndOr:
    left: Node
    connector: Connector
    right: Node
    span: Span


@dataclass(frozen=True, slots=True)
class Sequence:
    """Commands run one after another. ``background`` items run asynchronously.
    ``lines``: which items start a new line (Bash reads, and expands the
    aliases of, a line at a time); empty when not known."""
    items: tuple[Node, ...]
    background: tuple[bool, ...]
    span: Span
    lines: tuple[bool, ...] = ()


@dataclass(frozen=True, slots=True)
class Subshell:
    body: Node
    span: Span


@dataclass(frozen=True, slots=True)
class Group:
    body: Node
    span: Span


@dataclass(frozen=True, slots=True)
class Redirected:
    """A compound command with redirections: ``{ ...; } > f``, ``while ...; done < f``."""
    body: Node
    redirects: tuple[Redirect, ...]
    span: Span


@dataclass(frozen=True, slots=True)
class If:
    clauses: tuple[tuple[Node, Node], ...]   # (condition, body) for if and each elif
    otherwise: Node | None
    span: Span


@dataclass(frozen=True, slots=True)
class ForIn:
    variable: str
    items: tuple[Word, ...] | None   # None: ``for x; do`` iterates "$@"
    body: Node
    span: Span
    select: bool = False             # ``select x in ...``: a menu; each line read picks an item


@dataclass(frozen=True, slots=True)
class While:
    condition: Node
    body: Node
    until: bool
    span: Span
    update: Node | None = None      # for ((;;update)): runs after the body and after continue


class CaseTerminator(Enum):
    BREAK = ";;"
    FALLTHROUGH = ";&"           # run the next body without testing
    CONTINUE_MATCHING = ";;&"    # keep testing later patterns


@dataclass(frozen=True, slots=True)
class CaseArm:
    patterns: tuple[Word, ...]
    body: Node | None
    terminator: CaseTerminator


@dataclass(frozen=True, slots=True)
class Case:
    subject: Word
    arms: tuple[CaseArm, ...]
    span: Span


@dataclass(frozen=True, slots=True)
class FunctionDef:
    name: str
    body: Node
    span: Span


class TestOp(Enum):
    NOT = "!"
    AND = "&&"
    OR = "||"


@dataclass(frozen=True, slots=True)
class TestExpr:
    """A ``[[ ... ]]`` expression: either a combination (``op``) of
    ``operands``, or a primary given as words (``-f x``, ``a == b``, ``s``)."""
    op: TestOp | None
    operands: tuple[TestExpr, ...]
    words: tuple[Word, ...]
    span: Span


@dataclass(frozen=True, slots=True)
class TestCommand:
    expression: TestExpr
    span: Span


@dataclass(frozen=True, slots=True)
class ArithCommand:
    expression: str
    span: Span


@dataclass(frozen=True, slots=True)
class Unsupported:
    """Syntax outside the modeled subset, or a parse error (``error``)."""
    description: str
    error: bool
    span: Span


Node = (SimpleCommand | Declaration | Pipeline | AndOr | Sequence | Subshell | Group | Redirected | If
        | ForIn | While | Case | FunctionDef | TestCommand | ArithCommand | Unsupported)
