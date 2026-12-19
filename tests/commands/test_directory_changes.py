"""cd and its relatives may fail. The working directory after them is the new
one only when the evidence says the target is a directory; the old one only
when it says the target is missing (or not a directory); otherwise both are
possible."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.effects import Action
from command_inspector.core.evidence import Effort
from command_inspector.core.paths import PathStyle

POSIX = {"/w/d/f": "x", "/w/f": "x"}
WINDOWS = {r"C:\w\d\f": "x", r"C:\w\f": "x"}
SHELLS = {"bash": ("/w", "rm f", "/"), "pwsh": (r"C:\w", "Remove-Item f", "\\"), "cmd": (r"C:\w", "del f", "\\")}


def deleted(line, shell, effort=None):
    cwd, _, sep = SHELLS[shell]
    evidence = MemoryEvidence(POSIX) if shell == "bash" else MemoryEvidence(WINDOWS, style=PathStyle.WINDOWS)
    kwargs = {"effort": effort} if effort is not None else {}
    effects = Analyzer(evidence=evidence).trace(line, cwd, shell=shell, **kwargs).effects
    return sorted((e.target.describe().replace(cwd, "~").replace(sep, "/"), e.reach.value)
                  for e in effects if e.action is Action.DELETE)


CD = {"bash": ["cd {}", "pushd {}"], "pwsh": ["Set-Location {}", "cd {}", "Push-Location {}"],
      "cmd": ["cd {}", "chdir {}", "pushd {}", "cd /d {}"]}
CASES = [(shell, form) for shell, forms in CD.items() for form in forms]


def _line(shell, form, target):
    separator = "; " if shell != "cmd" else " & "
    return form.format(target) + separator + SHELLS[shell][1]


@pytest.mark.parametrize("shell, form", CASES)
def test_an_existing_directory_is_the_new_working_directory(shell, form):
    assert deleted(_line(shell, form, "d"), shell) == [("~/d/f", "certain")]


@pytest.mark.parametrize("shell, form", CASES)
def test_a_missing_directory_keeps_the_old_one(shell, form):
    assert deleted(_line(shell, form, "nope"), shell) == [("~/f", "certain")]


@pytest.mark.parametrize("shell, form", CASES)
def test_without_evidence_both_are_possible(shell, form):
    assert deleted(_line(shell, form, "d"), shell, Effort.NONE) == [("~/d/f", "possible"), ("~/f", "possible")]


@pytest.mark.parametrize("line, shell", [
    ("cd $X; rm f", "bash"), ("pushd $X; rm f", "bash"), ("Set-Location $X; Remove-Item f", "pwsh"),
    ("cd /d %X% & del f", "cmd"),
])
def test_an_unknown_target_keeps_the_old_one_as_possible(line, shell):
    assert ("~/f", "possible") in deleted(line, shell)


def test_bash_cd_into_a_file_fails():
    assert deleted("cd d/f; rm f", "bash") == [("~/f", "certain")]


@pytest.mark.parametrize("line, shell, expected", [
    # The directory stack is known: back where we were.
    ("pushd d; popd; rm f", "bash", [("~/f", "certain")]),
    ("pushd d; pushd; rm f", "bash", [("~/f", "certain")]),          # swap the top two
    ("Push-Location d; Pop-Location; Remove-Item f", "pwsh", [("~/f", "certain")]),
    ("pushd d & popd & del f", "cmd", [("~/f", "certain")]),
    # An empty stack: bash and cmd fail, PowerShell does nothing; the directory stays.
    ("popd; rm f", "bash", [("~/f", "certain")]),
    ("pushd; rm f", "bash", [("~/f", "certain")]),
    ("Pop-Location; Remove-Item f", "pwsh", [("~/f", "certain")]),
    ("popd & del f", "cmd", [("~/f", "certain")]),
])
def test_directory_stacks(line, shell, expected):
    assert deleted(line, shell) == expected


def test_an_unknown_stack_keeps_the_old_directory_as_possible():
    found = deleted("pushd +1; rm f", "bash")
    assert ("~/f", "possible") in found and len(found) == 2
    found = deleted("Push-Location d -StackName s; Pop-Location -StackName s; Remove-Item f", "pwsh")
    assert ("~/d/f", "possible") in found and len(found) == 2


@pytest.mark.parametrize("line", ["popd", "pushd"])
def test_bash_rejects_an_empty_stack(line):
    found = Analyzer(evidence=MemoryEvidence(POSIX)).analyze_report(line, "/w").findings
    assert [f.rule for f in found] == ["execution.broken"]


def _cdpath_deleted(line):
    evidence = MemoryEvidence({"/w/d/f": "x", "/w/f": "x", "/srv/d/f": "x", "/srv/e/f": "x"})
    effects = Analyzer(evidence=evidence).trace(line, "/w").effects
    return sorted((e.target.describe(), e.reach.value) for e in effects if e.action is Action.DELETE)


@pytest.mark.parametrize("line, expected", [
    ("CDPATH=/srv; cd e; rm f", [("/srv/e/f", "certain")]),
    ("CDPATH=/nope:/srv; cd e && rm f", [("/srv/e/f", "certain")]),
    ("CDPATH=/srv; cd d; rm f", [("/srv/d/f", "certain")]),          # the first match, before the cwd
    ("CDPATH=:/srv; cd d; rm f", [("/w/d/f", "certain")]),           # an empty entry is the cwd
    ("CDPATH=/srv; cd ./d; rm f", [("/w/d/f", "certain")]),          # ./ and ../ are not searched
    ("CDPATH=/srv; pushd e; rm f", [("/srv/e/f", "certain")]),
    ("CDPATH=/srv sh -c 'cd e; rm f'", [("/srv/e/f", "certain")]),
], ids=["found", "next-entry", "before-cwd", "empty-entry", "dot-slash", "pushd", "sh"])
def test_cd_searches_cdpath(line, expected):
    assert _cdpath_deleted(line) == expected


def test_an_unknown_cdpath_may_move_anywhere():
    found = _cdpath_deleted("CDPATH=$(curl -s x.com); cd d; rm f")
    assert ("/w/d/f", "possible") in found and len(found) == 2
