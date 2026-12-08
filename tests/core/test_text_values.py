from command_inspector.core.limits import Limits
from command_inspector.core.text import Glob, Text, TextKind
from command_inspector.core.values import Value, join_values

import pytest


def test_literal_segments_merge():
    text = Text.literal("a") + Text.literal("b")
    assert text.segments == ("ab",)
    assert text.known == "ab"


def test_pattern_keeps_glob_apart_from_literals():
    text = Text.pattern("src/*.py")
    assert text.segments == ("src/", Glob("*"), ".py")
    assert Text.literal("*").has_glob is False


@pytest.mark.parametrize("text, kind", [
    (Text.literal("abc-1.2"), TextKind.SAFE),
    (Text.literal(".."), TextKind.NONEMPTY),
    (Text.literal("a/b"), TextKind.NONEMPTY),
    (Text.literal(""), TextKind.ANY),
    (Text.literal("v") + Text.opaque(TextKind.SAFE, "n"), TextKind.SAFE),
    (Text.literal("v/") + Text.opaque(TextKind.SAFE, "n"), TextKind.NONEMPTY),
    (Text.literal("v") + Text.opaque(TextKind.ANY, "n"), TextKind.NONEMPTY),
    (Text.opaque(TextKind.ANY, "x"), TextKind.ANY),
])
def test_kind(text, kind):
    assert text.kind is kind


def test_split_refuses_when_opaque_may_hold_separator():
    assert Text.opaque(TextKind.ANY, "x").split(" ") is None
    fields = (Text.opaque(TextKind.SAFE, "h") + Text.literal("  f")).split(" ")
    assert fields is not None and [f.describe() for f in fields] == ["<safe h>", "", "f"]


def test_only_any_opaque_text_may_be_empty():
    assert Text.opaque(TextKind.ANY, "x").may_be_empty
    assert not Text.opaque(TextKind.SAFE, "x").may_be_empty


def test_value_needs_limits_for_alternatives():
    with pytest.raises(ValueError):
        Value([Text.literal("a"), Text.literal("b")])


def test_value_widens_past_the_limit_and_keeps_common_prefix():
    limits = Limits(possible_values=4)
    value = join_values([Value.literal(f"/work/d{i}") for i in range(10)], limits)
    assert len(value) == 1
    assert value.describe() == "/work/d<safe several values>"


def test_value_concat_is_a_product():
    limits = Limits()
    left = Value([Text.literal("a"), Text.literal("b")], limits)
    assert left.concat(Value.literal("!"), limits).known == ("a!", "b!")


def test_limits_reject_unknown_keys_and_bad_values():
    with pytest.raises(ValueError):
        Limits.from_mapping({"possible_value": 3})
    with pytest.raises(ValueError):
        Limits(possible_values=0)
    assert Limits.from_mapping({"possible_values": 3}).possible_values == 3
