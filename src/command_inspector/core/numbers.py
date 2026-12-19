"""Integers read from source text, of any length.

Python refuses to convert text of more than 4300 digits (``int()`` raises
ValueError), and a number that long means nothing to any shell: past a
command's range it is an overflow either way. :func:`parse_int` converts
exactly up to :data:`EXACT_DIGITS` significant digits and saturates past
them; :func:`parse_wrapped` gives the exact value modulo ``2**bits``, as
bash arithmetic computes it, in time linear in the text.
"""
from __future__ import annotations

#: Significant digits converted exactly (base 36: below 2**10340).
EXACT_DIGITS = 2000
#: What a longer number becomes: larger than every exact value, and still
#: printable (3613 decimal digits, under Python's 4300).
SATURATED = 1 << 12000

_PREFIXES = {"0x": 16, "0o": 8, "0b": 2}


def _digits_valid(body: str, base: int) -> bool:
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"[:base]
    return bool(body) and all(c in alphabet for c in body.lower())


def parse_int(text: str, base: int = 10) -> int:
    """``int(text, base)`` for text of any length: a number of more than
    EXACT_DIGITS significant digits is ±SATURATED. Invalid text raises
    ValueError, as ``int`` does."""
    if len(text) <= EXACT_DIGITS:
        return int(text, base)
    body = text.strip()
    sign = -1 if body[:1] == "-" else 1
    body = body[1:] if body[:1] in "+-" else body
    prefix = body[:2].lower()
    if base == 0:
        if prefix in _PREFIXES:
            base, body = _PREFIXES[prefix], body[2:]
        elif body[:1] == "0" and body.strip("0"):
            raise ValueError("leading zeros in a decimal number")
        else:
            base = 10
    elif _PREFIXES.get(prefix) == base:
        body = body[2:]
    if not _digits_valid(body, base):
        raise ValueError(f"invalid literal for base {base}")
    significant = body.lstrip("0")
    if len(significant) <= EXACT_DIGITS:
        return sign * int(significant or "0", base)
    return sign * SATURATED


def parse_wrapped(digits: str, base: int = 10, bits: int = 64) -> int:
    """The unsigned value of ``digits`` (no sign, no prefix) modulo
    ``2**bits``. Invalid digits raise ValueError."""
    if len(digits) <= EXACT_DIGITS:
        return int(digits, base) % (1 << bits)
    if not _digits_valid(digits, base):
        raise ValueError(f"invalid literal for base {base}")
    modulus, value, chunk = 1 << bits, 0, 64
    for start in range(0, len(digits), chunk):
        part = digits[start:start + chunk]
        value = (value * pow(base, len(part), modulus) + int(part, base)) % modulus
    return value
