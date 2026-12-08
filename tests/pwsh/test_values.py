"""PowerShell values: what casts and operators make of them."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.evidence import DisabledEvidence
from command_inspector.core.paths import PathStyle


def trace(line):
    return Analyzer(evidence=DisabledEvidence()).trace(line, "/w", shell="pwsh")


def stdout(line):
    return [d for d in trace(line).describe() if d.startswith("output stdout")]


@pytest.mark.parametrize("line, output", [
    ("Write-Output ([char]34)", '"'),
    ("Write-Output ([char]0x41)", "A"),
    ("$n = 65; Write-Output ([char]$n)", "A"),
    ("$n = [int]'65'; Write-Output ([char]$n)", "A"),
    ("Write-Output ([char]'a')", "a"),
    # A char joins a string as a string does.
    ("$q = [char]39; Write-Output ($q + 'x' + $q)", "'x'"),
])
def test_a_char_cast_makes_a_character(line, output):
    assert stdout(line) == [f"output stdout <- {output!r}"]


def test_a_string_of_digits_is_not_a_character_code():
    # [char]"65" fails: a string must be exactly one character long.
    assert "A" not in stdout("$n = '65'; Write-Output ([char]$n)")[0]


def test_a_command_line_quoted_with_char_codes():
    line = r'$q = [char]34; $s = $q + "rmdir /s /q D:\Work" + $q; cmd /c $s'
    evidence = MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS)
    trace = Analyzer(evidence=evidence).trace(line, "C:\\w", shell="pwsh")
    assert "delete D:\\Work (recursive)" in trace.describe()
