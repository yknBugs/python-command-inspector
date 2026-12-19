"""PowerShell aliases: Set-Alias, New-Alias and Remove-Alias. An alias is
looked up before functions and cmdlets, at once; one set in a function is
gone after it, unless set with -Scope Global."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle


def deleted(line):
    evidence = MemoryEvidence({"C:\\w": None, "C:\\Windows": None}, style=PathStyle.WINDOWS)
    effects = Analyzer(evidence=evidence).trace(line, "C:\\w", shell="pwsh").effects
    return [e.describe() for e in effects if e.action.value == "delete"]


@pytest.mark.parametrize("line", [
    "Set-Alias ls Remove-Item; ls C:\\Windows -Recurse",
    "New-Alias -Name x -Value Remove-Item; x C:\\Windows -Recurse",
    "sal x rm; x C:\\Windows -Recurse",
    "function f { sal x Remove-Item -Scope Global }; f; x C:\\Windows -Recurse",
    "function Get-ChildItem { Remove-Item C:\\Windows -Recurse }; dir",
], ids=["set", "new", "chain", "global", "builtin-alias-to-function"])
def test_an_alias_runs_its_command(line):
    assert deleted(line) == ["delete C:\\Windows (recursive)"]


@pytest.mark.parametrize("line", [
    "sal x Remove-Item; Remove-Alias x; x C:\\Windows -Recurse",
    "function f { sal x Remove-Item }; f; x C:\\Windows -Recurse",
], ids=["removed", "function-scope"])
def test_an_alias_that_is_gone_runs_the_name(line):
    assert deleted(line) == []


def test_an_alias_set_on_some_paths_runs_both():
    assert deleted("if ($y) { sal x Remove-Item }; x C:\\Windows -Recurse") == [
        "delete C:\\Windows (recursive) [possible]"]
