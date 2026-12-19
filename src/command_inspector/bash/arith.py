"""Bash arithmetic (``$(( ))``, ``(( ))``, ``for ((;;))``) over partly known values.

Evaluation is exact on known integers. An unknown operand makes the result
unknown (``None``), and an assignment of an unknown result makes the variable
unknown, so nothing is invented. The result is the expression's value plus the
assignments it performed, in order.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from ..core.numbers import parse_int, parse_wrapped

_TOKEN = re.compile(r"\s*(?:(0[xX][0-9a-fA-F]+|[0-9]+#[0-9a-zA-Z@_]+|[0-9]+)|([A-Za-z_][A-Za-z0-9_]*)|"
                    r"(\*\*=?|<<=|>>=|\+\+|--|&&|\|\||<=|>=|==|!=|<<|>>|[-+*/%&^|]=|[-+*/%<>&^|!~?:=(),]))")
_MASK = (1 << 64) - 1


class ArithError(ValueError):
    pass


def _wrap(value: int) -> int:
    value &= _MASK
    return value - (1 << 64) if value >> 63 else value


@dataclass
class ArithResult:
    value: int | None
    assignments: list[tuple[str, int | None]] = field(default_factory=list)


Lookup = Callable[[str], "int | None"]

_BINARY = {
    "||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, "<=": 7, ">": 7, ">=": 7,
    "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10, "**": 11,
}
_ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "^=", "|=", "**="}


def evaluate(expression: str, lookup: Lookup) -> ArithResult:
    """Evaluate a comma-separated expression; raises :class:`ArithError` on
    syntax the evaluator does not understand."""
    tokens = _tokenize(expression)
    parser = _Parser(tokens, lookup)
    value = parser.comma() if tokens else 0
    if parser.position != len(tokens):
        raise ArithError(f"unexpected token {tokens[parser.position]!r}")
    return ArithResult(value, parser.assignments)


def _tokenize(expression: str) -> list[str]:
    tokens = []
    position = 0
    expression = expression.strip()
    while position < len(expression):
        match = _TOKEN.match(expression, position)
        if match is None or match.end() == position:
            raise ArithError(f"cannot read {expression[position:]!r}")
        tokens.append(match.group(match.lastindex or 0).strip())
        position = match.end()
        while position < len(expression) and expression[position].isspace():
            position += 1
    return tokens


def _quotient(left: int, right: int) -> int:
    """Integer division rounding toward zero, as C (and bash) divides: exact
    for 64-bit values, which a float quotient is not."""
    quotient = abs(left) // abs(right)
    return quotient if (left < 0) == (right < 0) else -quotient


def _number(token: str) -> int:
    """A constant's value, wrapped to 64 bits as bash reads it (any length)."""
    if token.lower().startswith("0x"):
        return _wrap(parse_wrapped(token[2:], 16))
    if "#" in token:
        base, digits = token.split("#", 1)
        return _wrap(parse_wrapped(digits, parse_int(base)))
    if len(token) > 1 and token.startswith("0"):
        return _wrap(parse_wrapped(token, 8))
    return _wrap(parse_wrapped(token))


class _Parser:
    def __init__(self, tokens: list[str], lookup: Lookup):
        self.tokens, self.lookup = tokens, lookup
        self.position = 0
        self.assignments: list[tuple[str, int | None]] = []
        self.local: dict[str, int | None] = {}
        # Inside the side of && || ?: that is not taken nothing is assigned (and no error is raised);
        # inside one that may be taken, what is assigned is unknown.
        self.skipping = 0
        self.uncertain = 0

    def peek(self) -> str | None:
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def take(self, expected: str | None = None) -> str:
        token = self.peek()
        if token is None or (expected is not None and token != expected):
            raise ArithError(f"expected {expected or 'a token'}")
        self.position += 1
        return token

    def variable(self, name: str) -> int | None:
        if name in self.local:
            return self.local[name]
        return self.lookup(name)

    def assign(self, name: str, value: int | None) -> int | None:
        if self.skipping:
            return value
        if self.uncertain:
            value = None
        self.local[name] = value
        self.assignments.append((name, value))
        return value

    def comma(self) -> int | None:
        value = self.assignment()
        while self.peek() == ",":
            self.take()
            value = self.assignment()
        return value

    def assignment(self) -> int | None:
        token = self.peek()
        following = self.tokens[self.position + 1] if self.position + 1 < len(self.tokens) else None
        if token is not None and re.fullmatch(r"[A-Za-z_]\w*", token) and following in _ASSIGN:
            self.position += 2
            right = self.assignment()
            if following == "=":
                return self.assign(token, right)
            current = self.variable(token)
            return self.assign(token, self.apply(following[:-1], current, right))
        return self.ternary()

    def branch(self, parse, taken: bool | None):  # type: ignore[no-untyped-def]
        """Parse one side of && || ?:, run only when ``taken`` (None: maybe)."""
        if taken is False:
            self.skipping += 1
        elif taken is None:
            self.uncertain += 1
        try:
            return parse()
        finally:
            if taken is False:
                self.skipping -= 1
            elif taken is None:
                self.uncertain -= 1

    def ternary(self) -> int | None:
        condition = self.binary(1)
        if self.peek() != "?":
            return condition
        self.take("?")
        when_true = self.branch(self.assignment, None if condition is None else bool(condition))
        self.take(":")
        when_false = self.branch(self.assignment, None if condition is None else not condition)
        if condition is None:
            return when_true if when_true == when_false else None
        return when_true if condition else when_false

    def binary(self, minimum: int) -> int | None:
        left = self.unary()
        while True:
            operator = self.peek()
            if operator not in _BINARY or _BINARY[operator] < minimum:
                return left
            self.take()
            # ** is right associative; everything else is left associative.
            level = _BINARY[operator] + (0 if operator == "**" else 1)
            if operator in ("&&", "||"):
                # The right side runs only when the left does not decide: 0 && ..., 1 || ...
                taken = None if left is None else (left != 0) == (operator == "&&")
                right = self.branch(lambda level=level: self.binary(level), taken)
            else:
                right = self.binary(level)
            left = self.apply(operator, left, right)

    def apply(self, operator: str, left: int | None, right: int | None) -> int | None:
        if self.skipping:
            return None                     # not evaluated: no division by zero either
        if operator == "&&" and left == 0 or operator == "||" and left not in (0, None):
            return 0 if operator == "&&" else 1
        if left is None or right is None:
            return None
        if operator in {"/", "%"} and right == 0:
            raise ArithError("division by zero")
        result = {
            "||": lambda: int(bool(left) or bool(right)), "&&": lambda: int(bool(left) and bool(right)),
            "|": lambda: left | right, "^": lambda: left ^ right, "&": lambda: left & right,
            "==": lambda: int(left == right), "!=": lambda: int(left != right), "<": lambda: int(left < right),
            "<=": lambda: int(left <= right), ">": lambda: int(left > right), ">=": lambda: int(left >= right),
            "<<": lambda: left << (right & 63), ">>": lambda: left >> (right & 63), "+": lambda: left + right,
            "-": lambda: left - right, "*": lambda: left * right,
            "/": lambda: _quotient(left, right), "%": lambda: left - right * _quotient(left, right),
            "**": lambda: pow(left, right, 1 << 64) if right >= 0 else _raise("negative exponent"),  # 64 bits, as bash
        }[operator]()
        return _wrap(result)

    def unary(self) -> int | None:
        token = self.peek()
        if token in {"-", "+", "!", "~"}:
            self.take()
            value = self.unary()
            if value is None:
                return None
            return {"-": -value, "+": value, "!": int(not value), "~": ~value}[token]  # type: ignore[index]
        if token in {"++", "--"}:
            self.take()
            name = self.take()
            current = self.variable(name)
            return self.assign(name, None if current is None else current + (1 if token == "++" else -1))
        return self.postfix()

    def postfix(self) -> int | None:
        token = self.take()
        if token == "(":
            value = self.comma()
            self.take(")")
            return value
        if re.fullmatch(r"[0-9].*", token):
            try:
                return _number(token)
            except ValueError:
                raise ArithError(f"bad number {token!r}") from None
        if not re.fullmatch(r"[A-Za-z_]\w*", token):
            raise ArithError(f"unexpected {token!r}")
        value = self.variable(token)
        if self.peek() in {"++", "--"}:
            operator = self.take()
            self.assign(token, None if value is None else value + (1 if operator == "++" else -1))
        return value


def _raise(message: str) -> int:
    raise ArithError(message)
