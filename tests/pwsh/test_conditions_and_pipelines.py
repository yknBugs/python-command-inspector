"""PowerShell conditions that the evidence cannot decide, arrays kept in
variables, and filters in the middle of a pipeline."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.evidence import DisabledEvidence
from command_inspector.core.paths import PathStyle


def windows(files):
    return MemoryEvidence({"C:\\w": None, **files}, style=PathStyle.WINDOWS)


def changed(line, evidence):
    """The deletes and writes, and whether each may only possibly happen."""
    trace = Analyzer(evidence=evidence).trace(line, "C:\\w", shell="pwsh")
    return [(e.action.value, e.target.describe(), e.reach.name) for e in trace.effects
            if e.action.value in ("delete", "write")]


@pytest.mark.parametrize("line", [
    r"if (-not (Test-Path C:\q)) { Copy-Item a C:\t\x }",
    r"if (!(Test-Path C:\q)) { Copy-Item a C:\t\x }",
    r"if (Test-Path C:\q) { Copy-Item a C:\t\x }",
])
def test_a_test_path_the_evidence_cannot_answer_may_go_either_way(line):
    assert changed(line, DisabledEvidence()) == [("write", r"C:\t\x", "POSSIBLE")]


@pytest.mark.parametrize("files, expected", [
    ({"C:\\q": None}, []),
    ({}, [("write", r"C:\t\x", "CERTAIN")]),
])
def test_a_test_path_the_evidence_answers_decides_the_branch(files, expected):
    assert changed(r"if (-not (Test-Path C:\q)) { Copy-Item a C:\t\x }", windows(files)) == expected


def test_an_exit_behind_an_unknown_test_path_may_not_stop_what_follows():
    line = ('$dst = "D:\\d"\nif (Test-Path -LiteralPath $dst) { "Already exists"; exit 1 }\n'
            'Copy-Item -LiteralPath C:\\s -Destination $dst -Recurse -Force')
    assert changed(line, DisabledEvidence()) == [("write", r"D:\d", "POSSIBLE")]


@pytest.mark.parametrize("line", [
    r"$a = @('C:\a', 'C:\b', 'C:\'); foreach ($t in $a) { Remove-Item -Recurse -Force $t }",
    r"$a = 'C:\a', 'C:\b', 'C:\'; foreach ($t in $a) { Remove-Item -Recurse -Force $t }",
])
def test_an_array_in_a_variable_runs_the_loop_for_every_element(line):
    assert [target for _, target, _ in changed(line, DisabledEvidence())] == [r"C:\a", r"C:\b", "C:\\"]


def test_an_array_in_a_variable_pipes_every_element():
    line = r"$a = @('C:\a', 'C:\b'); $a | ForEach-Object { Remove-Item $_ }"
    assert [target for _, target, _ in changed(line, DisabledEvidence())] == [r"C:\a", r"C:\b"]


def test_a_filter_passes_its_input_on_not_what_its_block_writes():
    line = r'Get-ChildItem "D:\t" -File | Where-Object { $_.Name -like "an_*" } | Remove-Item -Force'
    assert changed(line, DisabledEvidence()) == [("delete", "D:\\t\\*", "CERTAIN")]


# Command lines given to cmd ---------------------------------------------------------------

def deleted(line):
    trace = Analyzer(evidence=DisabledEvidence()).trace(line, "D:\\p", shell="pwsh", workspace_root="D:\\p")
    return {(e.target.describe(), e.reach.name) for e in trace.effects if e.action.value == "delete"}


def test_a_backslash_before_a_quote_ends_the_string_and_windows_powershell_passes_the_drive_root():
    # \" does not escape in PowerShell: cmd gets "rmdir /s /q \" and D:\Work\ as two arguments.
    # Windows PowerShell passes the lone \ (the root of the drive); PowerShell 7 doubles it.
    assert ("D:\\", "POSSIBLE") in deleted(r'cmd /c "rmdir /s /q \"D:\Work\""')


@pytest.mark.parametrize("line", [r"""cmd /c 'rmdir /s /q "D:\Work"'""", r'cmd /c "rmdir /s /q `"D:\Work`""'])
def test_quotes_in_an_argument_reach_cmd_as_they_are(line):
    assert deleted(line) == {("D:\\Work", "CERTAIN")}


@pytest.mark.parametrize("line", [
    r'$t = Get-ChildItem D:\t; if ($t) { throw "Refusing" }; Remove-Item D:\y',        # a folder may be empty
    r'$bad = @("a", "b") | Where-Object { $_ -eq "c" }; if ($bad) { throw "Refusing" }; Remove-Item D:\y',
    r'$bad = Get-ChildItem D:\t | Where-Object { $_.Name -eq "x" }; if ($bad) { exit 1 }; Remove-Item D:\y',
])
def test_a_listing_or_a_filter_may_give_nothing_so_a_throw_behind_it_may_not_run(line):
    assert deleted(line) == {("D:\\y", "POSSIBLE")}


def test_a_colon_value_reaches_a_native_program_in_the_same_word():
    trace = Analyzer(evidence=DisabledEvidence()).trace(
        "git clone --filter=blob:none https://example.com/r.git x", "C:\\w", shell="pwsh")
    assert "execute git clone --filter=blob:none https://example.com/r.git x" in trace.describe()
    assert not [e for e in trace.effects if e.action.value == "reject"]


def test_a_break_in_a_switch_clause_stops_the_later_clauses():
    trace = Analyzer(evidence=windows({})).trace(
        "switch (1) { 1 { break } 1 { Remove-Item C:\\x } }; switch (1) { 1 { continue } 1 { Remove-Item C:\\y } }",
        "C:\\w", shell="pwsh")
    assert [e for e in trace.effects if e.action.value == "delete"] == []
