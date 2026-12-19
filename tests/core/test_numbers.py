"""Numbers in source text of any length: Python refuses to convert more than
4300 digits, so longer numbers saturate (parse_int) or wrap to 64 bits as
bash arithmetic does (parse_wrapped)."""
import pytest

from command_inspector.core.numbers import EXACT_DIGITS, SATURATED, parse_int, parse_wrapped

LONG = "9" * 5000


@pytest.mark.parametrize("text, base, expected", [
    ("42", 10, 42), ("-7", 10, -7), ("ff", 16, 255), ("0x1f", 0, 31), ("0" * 4000 + "12", 10, 12),
    (LONG, 10, SATURATED), ("-" + LONG, 10, -SATURATED), ("0x" + "f" * 5000, 0, SATURATED),
], ids=["small", "negative", "hex", "prefix", "zeros", "long", "long-negative", "long-hex"])
def test_parse_int(text, base, expected):
    assert parse_int(text, base) == expected


def test_a_saturated_number_is_larger_than_every_exact_one_and_printable():
    assert SATURATED > parse_int("z" * EXACT_DIGITS, 36)
    assert str(SATURATED)


@pytest.mark.parametrize("text, base", [("9" * 4999 + "x", 10), ("0" + "1" * 5000, 0), ("", 10)],
                         ids=["letter", "leading-zero", "empty"])
def test_invalid_text_is_a_value_error(text, base):
    with pytest.raises(ValueError):
        parse_int(text, base)


def test_parse_wrapped_is_the_value_modulo_two_to_the_64():
    digits = "123456789" * 600
    expected = sum(int(d) * pow(10, i, 1 << 64) for i, d in enumerate(reversed(digits))) % (1 << 64)
    assert parse_wrapped(digits) == expected
    assert parse_wrapped("f" * 5000, 16) == (1 << 64) - 1
