"""PowerShell syntax tree.

PowerShell has two parsing modes. In *argument mode* (command arguments) a
bare word is a string; in *expression mode* it is an error and values are
typed objects combined with operators. Both produce the expression nodes
below; :class:`Command` holds argument-mode elements.

Every node carries a character :class:`Span` of the source.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from ..core.effects import Span

# Expressions -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Number:
    text: str                  # as written, e.g. "0x10", "1kb", "2.5"
    value: int | float | None  # None when the literal does not fit or is malformed
    span: Span


@dataclass(frozen=True, slots=True)
class StringLiteral:
    """Verbatim text: single-quoted strings and plain bare words."""
    value: str
    span: Span
    bare: bool = False         # an argument-mode word, not a quoted string


@dataclass(frozen=True, slots=True)
class ExpandableString:
    """Double-quoted strings, here-strings and bare words with ``$``.
    Parts are literal text or embedded expressions (``$x``, ``$(...)``)."""
    parts: tuple[str | Expression, ...]
    span: Span
    bare: bool = False


class Scope(Enum):
    NONE = ""
    GLOBAL = "global"
    SCRIPT = "script"
    LOCAL = "local"
    PRIVATE = "private"
    USING = "using"
    WORKFLOW = "workflow"


@dataclass(frozen=True, slots=True)
class Variable:
    """``$name``, ``$env:NAME``, ``${any text}``. ``drive`` is a provider drive
    such as ``env`` or ``function``; ``scope`` a scope modifier."""
    name: str
    span: Span
    scope: Scope = Scope.NONE
    drive: str | None = None
    splat: bool = False        # @name in argument mode


@dataclass(frozen=True, slots=True)
class TypeName:
    """``[System.IO.File]``, ``[int[]]``, ``[Dictionary[string,int]]``: kept as text."""
    name: str
    span: Span


@dataclass(frozen=True, slots=True)
class SubExpression:
    """``$( statements )``; ``array`` for ``@( statements )``."""
    body: Block
    array: bool
    span: Span


@dataclass(frozen=True, slots=True)
class Paren:
    """``( pipeline )``: one statement, whose value is the expression's."""
    body: Statement
    span: Span


@dataclass(frozen=True, slots=True)
class HashEntry:
    key: Expression
    value: Statement


@dataclass(frozen=True, slots=True)
class Hashtable:
    entries: tuple[HashEntry, ...]
    span: Span


@dataclass(frozen=True, slots=True)
class Parameter:
    """A declared parameter: ``[type] $name = default`` with attributes."""
    name: str
    types: tuple[TypeName, ...]
    default: Expression | None
    span: Span


@dataclass(frozen=True, slots=True)
class ScriptBlock:
    """``{ param(...) ... }``. Named blocks (begin/process/end/clean) keep
    their order; a block without them has a single ``end`` block."""
    parameters: tuple[Parameter, ...] | None
    blocks: tuple[tuple[str, Block], ...]
    span: Span

    @property
    def body(self) -> Block | None:
        """The block that runs once per invocation for simple script blocks."""
        return dict(self.blocks).get("end")


@dataclass(frozen=True, slots=True)
class ArrayLiteral:
    """``a, b, c`` (also argument-mode ``a,b``); one item for unary ``,a``."""
    items: tuple[Expression, ...]
    span: Span


@dataclass(frozen=True, slots=True)
class Unary:
    """Prefix operators: ``-not``, ``!``, ``-bnot``, ``-``, ``+``, ``++``,
    ``--``, ``-split``, ``-join``; postfix ``++``/``--`` have ``postfix``."""
    operator: str
    operand: Expression
    span: Span
    postfix: bool = False


@dataclass(frozen=True, slots=True)
class Binary:
    """Operators are lower-cased and keep an explicit case prefix:
    ``-eq``, ``-ceq``, ``-ireplace``, ``+``, ``..``, ``-f``, ``??``."""
    operator: str
    left: Expression
    right: Expression
    span: Span


@dataclass(frozen=True, slots=True)
class Ternary:
    condition: Expression
    then: Expression
    otherwise: Expression
    span: Span


@dataclass(frozen=True, slots=True)
class Cast:
    """``[type] operand``; a type literal alone is :class:`TypeName`."""
    type: TypeName
    operand: Expression
    span: Span


@dataclass(frozen=True, slots=True)
class Member:
    """``obj.name``, ``obj::name`` (static), ``obj?.name``. ``name`` is a
    string literal or an expression (``$x.$prop``)."""
    target: Expression
    name: Expression
    static: bool
    span: Span
    null_conditional: bool = False


@dataclass(frozen=True, slots=True)
class Invoke:
    """``obj.Method(args)`` or ``[Type]::Method(args)``."""
    target: Expression
    name: Expression
    arguments: tuple[Expression, ...]
    static: bool
    span: Span
    null_conditional: bool = False


@dataclass(frozen=True, slots=True)
class Index:
    target: Expression
    index: Expression
    span: Span
    null_conditional: bool = False


@dataclass(frozen=True, slots=True)
class Concatenation:
    """Argument-mode pieces written without a space between them that form
    one argument, e.g. ``(Get-Date).Year"-x"`` or ``$(1)b``."""
    parts: tuple[Expression, ...]
    span: Span


Expression = (Number | StringLiteral | ExpandableString | Variable | TypeName | SubExpression | Paren | Hashtable
              | ScriptBlock | ArrayLiteral | Unary | Binary | Ternary | Cast | Member | Invoke | Index | Concatenation)


# Commands ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CommandParameter:
    """``-Name``, ``-Name:value`` (``value`` is set) or a parameter-looking
    native argument such as ``--force``. ``text`` is the token as written up
    to the colon (``-Name:``); a native program receives it followed by the
    value (``--filter=blob:none``, ``-x:$v``)."""
    name: str
    text: str
    value: Expression | None
    span: Span


@dataclass(frozen=True, slots=True)
class StopParsing:
    """``--%``: the rest of the line goes verbatim to a native program."""
    text: str
    span: Span


@dataclass(frozen=True, slots=True)
class EndOfParameters:
    """A bare ``--``: what follows is never a parameter."""
    span: Span


CommandElement = CommandParameter | StopParsing | EndOfParameters | Expression


class RedirectStream(Enum):
    ALL = "*"
    OUTPUT = "1"
    ERROR = "2"
    WARNING = "3"
    VERBOSE = "4"
    DEBUG = "5"
    INFORMATION = "6"


@dataclass(frozen=True, slots=True)
class Redirect:
    """``2> file``, ``*>> file`` or ``2>&1`` (``merge`` set, no target)."""
    stream: RedirectStream
    append: bool
    target: Expression | None
    span: Span
    merge: RedirectStream | None = None


class Invocation(Enum):
    NORMAL = ""
    CALL = "&"        # & expr: run in a child scope
    DOT = "."         # . expr: run in the current scope


@dataclass(frozen=True, slots=True)
class Command:
    """``name args`` in argument mode. ``name`` is a bare-word string, a
    quoted string or (after ``&``/``.``) any expression."""
    name: Expression
    elements: tuple[CommandElement, ...]
    invocation: Invocation
    redirects: tuple[Redirect, ...]
    span: Span


@dataclass(frozen=True, slots=True)
class CommandExpression:
    """An expression used as a pipeline element (``$x | ...``, ``1..3``)."""
    expression: Expression
    redirects: tuple[Redirect, ...]
    span: Span


# Statements ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Pipeline:
    elements: tuple[Command | CommandExpression, ...]
    background: bool
    span: Span


@dataclass(frozen=True, slots=True)
class Chain:
    """Pipeline chains (PowerShell 7): ``a && b``, ``a || b``."""
    left: Statement
    operator: str           # "&&" or "||"
    right: Statement
    span: Span


@dataclass(frozen=True, slots=True)
class Assignment:
    """``target op value``; ``value`` is a statement (``$x = if (...) {...}``)."""
    target: Expression
    operator: str           # "=", "+=", "-=", "*=", "/=", "%=", "??="
    value: Statement
    span: Span


@dataclass(frozen=True, slots=True)
class Block:
    statements: tuple[Statement, ...]
    span: Span


@dataclass(frozen=True, slots=True)
class If:
    clauses: tuple[tuple[Statement, Block], ...]
    otherwise: Block | None
    span: Span


@dataclass(frozen=True, slots=True)
class While:
    condition: Statement
    body: Block
    label: str | None
    span: Span


@dataclass(frozen=True, slots=True)
class DoLoop:
    """``do {} while (c)`` or ``do {} until (c)``: the body runs first."""
    body: Block
    condition: Statement
    until: bool
    label: str | None
    span: Span


@dataclass(frozen=True, slots=True)
class For:
    initializer: Statement | None
    condition: Statement | None
    iterator: Statement | None
    body: Block
    label: str | None
    span: Span


@dataclass(frozen=True, slots=True)
class Foreach:
    variable: Variable
    items: Statement
    body: Block
    label: str | None
    span: Span
    parallel: bool = False


@dataclass(frozen=True, slots=True)
class SwitchClause:
    pattern: Expression | None   # None for "default"
    body: Block


@dataclass(frozen=True, slots=True)
class Switch:
    """``switch -Regex (subject) { pattern {...} default {...} }``.
    ``options`` are lower-cased flags (regex, wildcard, exact,
    casesensitive, parallel); ``file`` is set for ``-File path``."""
    options: frozenset[str]
    subject: Statement | None
    file: Expression | None
    clauses: tuple[SwitchClause, ...]
    label: str | None
    span: Span


@dataclass(frozen=True, slots=True)
class Catch:
    types: tuple[TypeName, ...]
    body: Block


@dataclass(frozen=True, slots=True)
class Try:
    body: Block
    catches: tuple[Catch, ...]
    finally_: Block | None
    span: Span


@dataclass(frozen=True, slots=True)
class Trap:
    type: TypeName | None
    body: Block
    span: Span


@dataclass(frozen=True, slots=True)
class FunctionDefinition:
    """``function name {...}``, ``function name($a) {...}``, ``filter``."""
    name: str
    body: ScriptBlock
    filter: bool
    span: Span


class FlowKind(Enum):
    BREAK = "break"
    CONTINUE = "continue"
    RETURN = "return"
    EXIT = "exit"
    THROW = "throw"


@dataclass(frozen=True, slots=True)
class Flow:
    """``break label``, ``continue``, ``return value``, ``exit code``, ``throw x``."""
    kind: FlowKind
    value: Statement | None   # a pipeline for return/exit/throw
    label: str | None
    span: Span


@dataclass(frozen=True, slots=True)
class Unsupported:
    """A construct the analyzer does not model (``class``, ``configuration``)
    or a syntax error (``error``)."""
    description: str
    error: bool
    span: Span


@dataclass(frozen=True, slots=True)
class ParamBlock:
    """A script's own ``param(...)`` at its start: the parameters a .ps1
    file declares. Running it does nothing; calling the script binds them."""
    parameters: tuple[Parameter, ...]
    span: Span


Statement = (Pipeline | Chain | Assignment | If | While | DoLoop | For | Foreach | Switch | Try | Trap
             | FunctionDefinition | Flow | Block | ParamBlock | Unsupported)


# Debugging and tests ---------------------------------------------------------------

def dump(node: object) -> str:
    """A compact, unambiguous one-line form of a node, for tests and debugging:
    ``(cmd Remove-Item -Recurse (concat $env:TEMP \\build))``."""
    return _dump(node)


def _block(block: Block | None) -> str:
    return "{}" if block is None else "{" + "; ".join(_dump(s) for s in block.statements) + "}"


def _dump(node: object) -> str:  # noqa: C901 - one case per node type
    match node:
        case None:
            return "_"
        case str():
            return repr(node)
        case Number(text=text):
            return text
        case StringLiteral(value=value, bare=True) if value and not any(c.isspace() or c in "()'\"" for c in value):
            return value
        case StringLiteral(value=value):
            return "'" + value.replace("'", "''") + "'"
        case ExpandableString(parts=parts):
            inner = "".join(p if isinstance(p, str) else "${" + _dump(p) + "}" for p in parts)
            return '"' + inner + '"'
        case Variable(name=name, scope=scope, drive=drive, splat=splat):
            prefix = "@" if splat else "$"
            qualifier = f"{scope.value}:" if scope is not Scope.NONE else f"{drive}:" if drive else ""
            return f"{prefix}{qualifier}{name}"
        case TypeName(name=name):
            return f"[{name}]"
        case SubExpression(body=body, array=array):
            return ("@" if array else "$") + "(" + "; ".join(_dump(s) for s in body.statements) + ")"
        case Paren(body=body):
            return f"(paren {_dump(body)})"
        case Hashtable(entries=entries):
            return "@{" + "; ".join(f"{_dump(e.key)}={_dump(e.value)}" for e in entries) + "}"
        case ScriptBlock(parameters=parameters, blocks=blocks):
            head = "" if parameters is None else "param(" + ", ".join(
                "$" + p.name + ("" if p.default is None else "=" + _dump(p.default)) for p in parameters) + ") "
            if len(blocks) == 1 and blocks[0][0] == "end":
                return "{" + head + _block(blocks[0][1])[1:]
            return "{" + head + " ".join(f"{name}{_block(b)}" for name, b in blocks) + "}"
        case ArrayLiteral(items=items):
            return "(, " + " ".join(_dump(i) for i in items) + ")"
        case Unary(operator=operator, operand=operand, postfix=True):
            return f"({_dump(operand)} {operator})"
        case Unary(operator=operator, operand=operand):
            return f"({operator} {_dump(operand)})"
        case Binary(operator=operator, left=left, right=right):
            return f"({operator} {_dump(left)} {_dump(right)})"
        case Ternary(condition=c, then=t, otherwise=o):
            return f"(? {_dump(c)} {_dump(t)} {_dump(o)})"
        case Cast(type=type_name, operand=operand):
            return f"({_dump(type_name)} {_dump(operand)})"
        case Member(target=target, name=name, static=static, null_conditional=nc):
            return f"({'?' if nc else ''}{'::' if static else '.'} {_dump(target)} {_dump(name)})"
        case Invoke(target=target, name=name, arguments=arguments, static=static, null_conditional=nc):
            args = "".join(" " + _dump(a) for a in arguments)
            return f"({'?' if nc else ''}{'::' if static else '.'}call {_dump(target)} {_dump(name)}{args})"
        case Index(target=target, index=index, null_conditional=nc):
            return f"({'?' if nc else ''}[] {_dump(target)} {_dump(index)})"
        case Concatenation(parts=parts):
            return "(concat " + " ".join(_dump(p) for p in parts) + ")"
        case CommandParameter(name=name, value=None):
            return f"-{name}"
        case CommandParameter(name=name, value=value):
            return f"-{name}:{_dump(value)}"
        case StopParsing(text=text):
            return f"(--% {text!r})"
        case EndOfParameters():
            return "--"
        case Redirect(stream=stream, append=append, target=target, merge=merge):
            operator = ("" if stream is RedirectStream.OUTPUT else stream.value) + (">>" if append else ">")
            return f"({operator}&{merge.value})" if merge else f"({operator} {_dump(target)})"
        case Command(name=name, elements=elements, invocation=invocation, redirects=redirects):
            head = {Invocation.NORMAL: "cmd", Invocation.CALL: "&", Invocation.DOT: "."}[invocation]
            parts = [_dump(name), *(_dump(e) for e in elements), *(_dump(r) for r in redirects)]
            return f"({head} " + " ".join(parts) + ")"
        case CommandExpression(expression=expression, redirects=()):
            return _dump(expression)
        case CommandExpression(expression=expression, redirects=redirects):
            return "(expr " + " ".join([_dump(expression), *(_dump(r) for r in redirects)]) + ")"
        case Pipeline(elements=elements, background=background):
            text = _dump(elements[0]) if len(elements) == 1 else "(| " + " ".join(_dump(e) for e in elements) + ")"
            return f"(bg {text})" if background else text
        case Chain(left=left, operator=operator, right=right):
            return f"({operator} {_dump(left)} {_dump(right)})"
        case Assignment(target=target, operator=operator, value=value):
            return f"({operator} {_dump(target)} {_dump(value)})"
        case Block():
            return _block(node)
        case If(clauses=clauses, otherwise=otherwise):
            text = " elseif ".join(f"{_dump(c)} {_block(b)}" for c, b in clauses)
            return f"(if {text}" + (f" else {_block(otherwise)}" if otherwise else "") + ")"
        case While(condition=condition, body=body, label=label):
            return f"(while{_label(label)} {_dump(condition)} {_block(body)})"
        case DoLoop(body=body, condition=condition, until=until, label=label):
            return f"(do{_label(label)} {_block(body)} {'until' if until else 'while'} {_dump(condition)})"
        case For(initializer=i, condition=c, iterator=it, body=body, label=label):
            return f"(for{_label(label)} {_dump(i)} {_dump(c)} {_dump(it)} {_block(body)})"
        case Foreach(variable=variable, items=items, body=body, label=label, parallel=parallel):
            flag = " -parallel" if parallel else ""
            return f"(foreach{_label(label)}{flag} {_dump(variable)} {_dump(items)} {_block(body)})"
        case Switch(options=options, subject=subject, file=file, clauses=clauses, label=label):
            head = "".join(f" -{o}" for o in sorted(options)) + (f" -file {_dump(file)}" if file else "")
            arms = " ".join(f"{'default' if c.pattern is None else _dump(c.pattern)} {_block(c.body)}"
                            for c in clauses)
            return f"(switch{_label(label)}{head} {_dump(subject) if file is None else ''} {arms})".replace("  ", " ")
        case Try(body=body, catches=catches, finally_=finally_block):
            text = f"(try {_block(body)}"
            for catch in catches:
                text += " catch" + "".join(" " + _dump(t) for t in catch.types) + " " + _block(catch.body)
            return text + (f" finally {_block(finally_block)}" if finally_block else "") + ")"
        case Trap(type=trap_type, body=body):
            return f"(trap{' ' + _dump(trap_type) if trap_type else ''} {_block(body)})"
        case ParamBlock(parameters=parameters):
            return "(param " + ", ".join("$" + p.name for p in parameters) + ")"
        case FunctionDefinition(name=name, body=body, filter=is_filter):
            return f"({'filter' if is_filter else 'function'} {name} {_dump(body)})"
        case Flow(kind=kind, value=value, label=label):
            argument = _dump(value) if value is not None else (label or "")
            return f"({kind.value}{' ' + argument if argument else ''})"
        case Unsupported(description=description, error=error):
            return f"({'error' if error else 'unsupported'} {description!r})"
    raise TypeError(f"not a PowerShell node: {node!r}")


def _label(label: str | None) -> str:
    return f" :{label}" if label else ""
