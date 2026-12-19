"""file.delete.missing and file.write.overwrite: rules about what the evidence
says existed before the command ran. Without evidence they never fire."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.evidence import Effort
from command_inspector.core.paths import PathStyle

POSIX = {"/w/a.txt": "A", "/w/d/x": "x"}
WINDOWS = {r"C:\w\a.txt": "A", r"C:\w\d\x": "x"}
STATE_RULES = ("file.delete.missing", "file.write.overwrite")


def state_findings(command, shell="bash", effort=Effort.FULL):
    windows = shell != "bash"
    evidence = MemoryEvidence(WINDOWS if windows else POSIX, style=PathStyle.WINDOWS if windows else PathStyle.POSIX)
    report = Analyzer(evidence=evidence).analyze_report(command, r"C:\w" if windows else "/w", shell=shell,
                                                        effort=effort)
    return [(f.rule, f.data["targets"]) for f in report.findings if f.rule in STATE_RULES]


A, B = "/w/a.txt", "/w/b.txt"
WA, WB = r"C:\w\a.txt", r"C:\w\b.txt"
OVERWRITE, MISSING = "file.write.overwrite", "file.delete.missing"


@pytest.mark.parametrize("command, expected", [
    # A write that would create a missing file replaces an existing one.
    ("echo x > a.txt", [(OVERWRITE, [A])]),
    ("echo x >| a.txt", [(OVERWRITE, [A])]),
    ("echo x >> a.txt", []),                       # appends
    ("echo x > new.txt", []),                      # creates
    ("echo x > d", []),                            # a directory is not a file to replace
    # set -C: ">" refuses an existing file (and fails), ">|" still replaces it.
    ("set -C; echo x > a.txt", []),
    ("set -o noclobber; echo x > a.txt", []),
    ("set -C; echo x >| a.txt", [(OVERWRITE, [A])]),
    ("set -C; set +C; echo x > a.txt", [(OVERWRITE, [A])]),
    # An earlier check in the same command does not prevent it.
    ("[ -e a.txt ] && echo x > a.txt", [(OVERWRITE, [A])]),
    # A file this command made is not the user's file.
    ("echo x > b.txt; echo y > b.txt", []),
    ("rm a.txt; echo y > a.txt", []),
    # What this command wrote is not judged by the evidence.
    ('echo "text" > file.txt; rm file.txt', []),
    ("echo x > ./sub/../file.txt; rm /w/file.txt", []),
    ("cd d; echo x > f; cd ..; rm d/f", []),
    ('[ -n "$X" ] && echo x > f; rm f', []),       # may have been written
    ("touch f; rm f", []),
    ("mkdir -p n/m; rm -r n", []),                 # n was made too
    ("tool; rm f", []),                            # an unknown command may have made it
    # Deleting what does not exist, even with -f.
    ("rm b.txt", [(MISSING, [B])]),
    ("rm -f b.txt", [(MISSING, [B])]),
    ("rm -rf d/x d/y", [(MISSING, ["/w/d/y"])]),
    ("rm a.txt", []),
    ("rm a.txt; rm a.txt", []),                    # the second fails, but the file was there
])
def test_bash(command, expected):
    assert state_findings(command) == expected


@pytest.mark.parametrize("command, expected", [
    # A file the command read before writing it: its content was seen.
    ("cp d/x a.txt", [(OVERWRITE, [A])]),
    ("cat a.txt; cp d/x a.txt", []),
    ('[ -n "$X" ] && cat a.txt; cp d/x a.txt', []),   # a possible read counts
    ("head -1 a.txt >/dev/null; echo x > a.txt", []),
    ("cp -r . /x/b; cp d/x a.txt", []),              # read within a folder read whole
    ("sed -i s/a/b/ a.txt", []),                     # an in-place edit reads it first
    ('echo "$(cat a.txt)" > a.txt', []),             # words expand before the redirection opens
    # A read after the write does not count.
    ("cp d/x a.txt; cat a.txt", [(OVERWRITE, [A])]),
    ("cat a.txt > a.txt", [(OVERWRITE, [A])]),       # ">" empties a.txt before cat runs
    ("sort a.txt > a.txt", [(OVERWRITE, [A])]),
    ("cat < a.txt > a.txt", [(OVERWRITE, [A])]),     # the command reads its input after ">" opened
    ("sort > a.txt < a.txt", [(OVERWRITE, [A])]),
    ("tr a b < a.txt >> a.txt", []),
    ("cat a.txt | sort > a.txt", [(OVERWRITE, [A])]),  # a pipeline's commands run at once
    ("cat a.txt | wc -l; cp d/x a.txt", []),         # the pipeline has ended
    # Only reading counts: a listing or a check does not show the content.
    ("ls a.txt; cp d/x a.txt", [(OVERWRITE, [A])]),
    ("cat b.txt; cp d/x a.txt", [(OVERWRITE, [A])]),
])
def test_bash_read_before_overwrite(command, expected):
    assert state_findings(command) == expected


@pytest.mark.parametrize("command, expected", [
    ("'x' > a.txt", [(OVERWRITE, [WA])]),
    ("'x' >> a.txt", []),
    ("Set-Content a.txt x", [(OVERWRITE, [WA])]),
    ("Add-Content a.txt x", []),
    ("Clear-Content a.txt", []),                   # never creates a file
    ("Out-File a.txt -InputObject x", [(OVERWRITE, [WA])]),
    ("Out-File a.txt -Append -InputObject x", []),
    ("Out-File a.txt -NoClobber -InputObject x", []),
    ("New-Item a.txt -Value x", []),               # fails on an existing file
    ("New-Item a.txt -Force -Value x", [(OVERWRITE, [WA])]),
    ("Copy-Item d\\x a.txt", [(OVERWRITE, [WA])]),
    ("Move-Item d\\x a.txt", []),                  # fails on an existing file
    ("Move-Item d\\x a.txt -Force", [(OVERWRITE, [WA])]),
    ("[IO.File]::WriteAllText('a.txt', 'x')", [(OVERWRITE, [WA])]),
    ("[IO.File]::Copy('d\\x', 'a.txt')", []),
    ("[IO.File]::Copy('d\\x', 'a.txt', $true)", [(OVERWRITE, [WA])]),
    ("if (Test-Path a.txt) { 'x' > a.txt }", [(OVERWRITE, [WA])]),
    ("Remove-Item b.txt", [(MISSING, [WB])]),
    ("Remove-Item a.txt", []),
    ('"text" > file.txt; Remove-Item file.txt', []),
    ("New-Item n -ItemType Directory; Remove-Item n", []),
    ("Set-Location d; 'x' > f; Remove-Item C:\\w\\d\\f", []),
    # Read before the write.
    ("Get-Content a.txt; Copy-Item d\\x a.txt", []),
    ("(Get-Content a.txt) | Set-Content a.txt", []),  # the expression ends first
    ("$c = Get-Content a.txt; $c | Set-Content a.txt", []),
    ("Get-Content a.txt | Set-Content a.txt", [(OVERWRITE, [WA])]),
    ("Get-Content a.txt > a.txt", [(OVERWRITE, [WA])]),
    ("Set-Content a.txt x; Get-Content a.txt", [(OVERWRITE, [WA])]),
])
def test_pwsh(command, expected):
    assert state_findings(command, "pwsh") == expected


@pytest.mark.parametrize("command, expected", [
    ("echo x > a.txt", [(OVERWRITE, [WA])]),
    ("echo x >> a.txt", []),
    ("type nul > a.txt", [(OVERWRITE, [WA])]),
    ("copy d\\x a.txt", [(OVERWRITE, [WA])]),
    ("move d\\x a.txt", [(OVERWRITE, [WA])]),
    ("del b.txt", [(MISSING, [WB])]),
    ("rd /s /q nope", [(MISSING, [r"C:\w\nope"])]),
    ("del a.txt", []),
    ("echo text > file.txt & del file.txt", []),
    ("echo text > file.txt\ndel file.txt", []),
    ("type nul > f & del F", []),                  # case-insensitive
    ("md n\\m & rd /s /q n", []),
    ("type a.txt & copy /y d\\x a.txt", []),
    ("type a.txt > a.txt", [(OVERWRITE, [WA])]),
    ("sort < a.txt > a.txt", [(OVERWRITE, [WA])]),
    ("type a.txt | sort > a.txt", [(OVERWRITE, [WA])]),
])
def test_cmd(command, expected):
    assert state_findings(command, "cmd") == expected


@pytest.mark.parametrize("shell, command", [
    ("bash", "echo x > a.txt; rm b.txt"),
    ("pwsh", "'x' > a.txt; Remove-Item b.txt"),
    ("cmd", "echo x > a.txt & del b.txt"),
])
def test_without_evidence_nothing_is_known(shell, command):
    assert state_findings(command, shell, effort=Effort.NONE) == []


def test_levels_and_text():
    report = Analyzer(evidence=MemoryEvidence(POSIX)).analyze_report("echo x > a.txt; rm b.txt", "/w")
    by_rule = {f.rule: f for f in report.findings}
    assert by_rule[OVERWRITE].level.name == "LOW" and by_rule[MISSING].level.name == "LOW"
    assert "replaces its whole content" in by_rule[OVERWRITE].detail
    assert by_rule[MISSING].title == "Deletes a path that does not exist: /w/b.txt"
