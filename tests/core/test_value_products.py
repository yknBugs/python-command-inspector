"""A text built from values with several possible values has one value per
combination (their Cartesian product). Past ``Limits.possible_values`` the
alternatives widen to one text that keeps their common known start."""
import pytest

from command_inspector import Analyzer
from command_inspector.core.effects import Action
from command_inspector.shell.patterns import matches
from command_inspector.core.limits import Limits
from command_inspector.core.text import Glob, Text, TextKind
from command_inspector.core.values import Value, split_empty

BASH = "if x; then a=1; else a=2; fi; if y; then b=3; else b=4; fi; "
PWSH = 'if ($x) { $a="1" } else { $a="2" }; if ($y) { $b="3" } else { $b="4" }; '
CMD = 'cmd /v:on /c "if exist x (set a=1) else (set a=2) & if exist y (set b=3) else (set b=4) & '


def deleted(line, shell="bash"):
    cwd = "/w" if shell != "cmd" else "C:\\w"
    effects = Analyzer().trace(line, cwd, shell=shell).effects
    return sorted({e.target.describe().removeprefix(cwd).lstrip("/\\") for e in effects if e.action is Action.DELETE})


PRODUCT = ["13", "14", "23", "24"]


@pytest.mark.parametrize("line, shell", [
    (BASH + "c=$a$b; rm $c", "bash"),
    (BASH + 'rm "$a$b"', "bash"),
    (BASH + "c=$a; c+=$b; rm $c", "bash"),
    (PWSH + "$c = $a + $b; Remove-Item $c", "pwsh"),
    (PWSH + '$c = "$a$b"; Remove-Item $c', "pwsh"),
    (PWSH + "$c = $a; $c += $b; Remove-Item $c", "pwsh"),
    (PWSH + "$c = -join ($a, $b); Remove-Item $c", "pwsh"),
    (PWSH + '$c = "{0}{1}" -f $a, $b; Remove-Item $c', "pwsh"),
    (PWSH + "$c = [string]::Concat($a, $b); Remove-Item $c", "pwsh"),
    (CMD + 'del !a!!b!"', "cmd"),
])
def test_concatenation_is_the_product_of_the_values(line, shell):
    assert deleted(line, shell) == PRODUCT


def test_joins_take_the_product_with_their_separator():
    assert deleted(PWSH + '$c = $a, $b -join "-"; Remove-Item $c', "pwsh") == ["1-3", "1-4", "2-3", "2-4"]
    assert deleted(PWSH + '$c = [string]::Join("-", $a, $b); Remove-Item $c', "pwsh") == ["1-3", "1-4", "2-3", "2-4"]


def test_one_variable_has_one_value_per_combination():
    assert deleted(BASH + 'rm "$a$b$a"') == ["131", "141", "232", "242"]
    assert deleted(PWSH + "$c = ($a + $b) + $a; Remove-Item $c", "pwsh") == ["131", "141", "232", "242"]


def _choices(name, count, shell="bash"):
    if shell == "bash":
        return f"case $X{name} in " + " ".join(f"{i}) {name}={i};;" for i in range(1, count)) + f" *) {name}=0;; esac; "
    return "; ".join(f'if ($x{name}{i}) {{ ${name}="{i}" }}' for i in range(count)) + "; "


def test_past_the_limit_the_product_widens_to_one_value():
    # 6 x 6 = 36 > 16: one text with the known start.
    assert deleted(_choices("a", 6) + _choices("b", 6) + 'rm "x$a$b"') == ["x<safe too many combinations>"]
    # 2 x 6 = 12: every combination.
    assert len(deleted("if x; then a=1; else a=2; fi; " + _choices("b", 6) + 'rm "x$a$b"')) == 12
    many = "; ".join(f'if ($x{i}) {{ $v{i}="a" }} else {{ $v{i}="b" }}' for i in range(5))
    assert deleted(many + '; $c = $v0 + $v1 + $v2 + $v3 + $v4; Remove-Item "x$c"', "pwsh") == \
        ["x<safe too many combinations>"]


@pytest.mark.parametrize("tail, expected", [
    # PowerShell's + follows the left operand: a string concatenates, a number adds.
    ('$c = "1" + 2', ["12"]),
    ("$c = $a + 2", ["12", "22"]),
    ("$c = 2 + $a", ["3", "4"]),
    ("$c = [int]$a + 1", ["2", "3"]),
    ("$n = 1; $n += 2; $c = $n", ["3"]),
    ('if ($z) { $n = 1 } else { $n = "1" }; $c = $n + 1', ["11", "2"]),     # either type: both readings
])
def test_pwsh_plus_follows_the_left_operand(tail, expected):
    assert deleted(PWSH + tail + "; Remove-Item $c", "pwsh") == expected


@pytest.mark.parametrize("pattern, result", [
    (("*",), True), (("*", "*"), True), (("?", "*"), True), (("a", "*"), True), (("ab",), None),
    (("x", "*"), False), (("abc",), None), (("a",), False), ((), False),
])
def test_patterns_against_a_text_with_unknown_parts(pattern, result):
    text = Text(("a",)) + Text.opaque(TextKind.NONEMPTY, "$X")          # "a" then something nonempty
    segments = tuple(Glob(p) if p in ("*", "?") else p for p in pattern)
    assert matches(text, Text(segments)) is result


def test_a_case_star_arm_catches_every_value():
    assert deleted("case $X in 1) a=1;; *) a=0;; esac; rm $a") == ["0", "1"]
    assert deleted("case /$X in /*) a=1;; *) a=0;; esac; rm $a") == ["1"]
    assert deleted("case /$X in x*) a=1;; *) a=0;; esac; rm $a") == ["0"]


# A piece that may be empty is split into empty and non-empty; the split is
# skipped when it would exceed possible_values, as each piece doubles it.

def _pieces(n):
    text = Text(())
    for i in range(n):
        text = text + Text.opaque(TextKind.ANY, f"piece {i}") + Text.literal("-")
    return text


def test_pieces_that_may_be_empty_are_split():
    assert len(split_empty(Value.of(_pieces(2)), Limits())) == 4


def test_a_split_past_possible_values_is_skipped():
    value = Value.of(_pieces(64))
    assert split_empty(value, Limits()) is value
