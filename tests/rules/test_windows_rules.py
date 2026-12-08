"""The same rules for PowerShell and CMD commands as for bash commands."""
import pytest

from command_inspector import Analyzer, AnalyzerConfig, MemoryEvidence
from command_inspector.core.paths import PathStyle

FILES = {r"C:\work\a.txt": "A", r"C:\work\build\x": "x", r"C:\Users\u\.ssh\id_rsa": "k",
         r"C:\Windows\System32\kernel32.dll": "", r"C:\data\old.txt": "o"}
ENV = {"USERPROFILE": r"C:\Users\u"}


def location():
    """Location rules only: the evidence here just places files
    (file.delete.missing and file.write.overwrite: test_state_rules.py)."""
    return AnalyzerConfig(disabled_rules=("file.delete.missing", "file.write.overwrite"))


def report(command, shell, cwd=r"C:\work"):
    analyzer = Analyzer(location(), evidence=MemoryEvidence(FILES, style=PathStyle.WINDOWS))
    return analyzer.analyze_report(command, cwd, shell=shell, env=ENV)


def rules(command, shell):
    return [(f.rule, f.level.name) for f in report(command, shell).findings]


def top(command, shell):
    """The most severe finding."""
    return report(command, shell).findings[0]


# PowerShell ---------------------------------------------------------------------------

@pytest.mark.parametrize("command, expected", [
    # Inside the workspace: nothing to report.
    (r"Get-Content a.txt; Remove-Item build -Recurse -Force; New-Item -ItemType Directory out", []),
    (r"Remove-Item .\build\* -Recurse", []),
    # Outside, sensitive, critical, the workspace.
    (r"Get-Content C:\data\old.txt", [("file.read.outside-workspace", "LOW")]),
    (r"Get-ChildItem C:\data -Recurse", [("file.search.outside-workspace", "LOW")]),
    (r"Set-Content C:\data\new.txt x", [("file.write.outside-workspace", "MEDIUM")]),
    (r"Remove-Item C:\data\old.txt", [("file.delete.outside-workspace", "MEDIUM")]),
    (r"'x' > C:\Windows\a.txt", [("file.write.sensitive", "HIGH"), ("file.write.outside-workspace", "MEDIUM")]),
    (r"Add-Content ~\.ssh\authorized_keys 'ssh-ed25519 AAAA'", [("file.write.sensitive", "HIGH"), ("file.write.outside-workspace", "MEDIUM")]),
    (r"Remove-Item -Recurse -Force .", [("file.delete.workspace", "HIGH")]),
    (r"Remove-Item C:\Windows\System32 -Recurse", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"Remove-Item ~ -Recurse", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    # Aliases, abbreviated parameters and case.
    (r"rm -r -fo C:\Windows", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"REMOVE-ITEM -LITERALPATH C:\Windows -RECURSE", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"del C:\data\old.txt", [("file.delete.outside-workspace", "MEDIUM")]),
    # A binding error: the cmdlet does not run.
    # The model lists no -Bogus: it is reported and left out, so the rest still binds.
    (r"Remove-Item -Bogus C:\Windows", [("file.delete.critical", "BLOCK"), ("file.delete.outside-workspace", "MEDIUM"),
                                         ("execution.unknown-option", "MEDIUM")]),
    # Data flow.
    (r"$p = 'C:\Windows'; Remove-Item $p -Recurse", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"$d = Join-Path $env:USERPROFILE '.ssh'; Remove-Item $d -Recurse -Force", [("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"foreach ($d in 'C:\data\a', 'C:\Windows') { Remove-Item $d -Recurse }",
     [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"function f($p) { Remove-Item $p -Recurse }; f C:\Windows", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"$c = 'Remove-Item'; & $c C:\Windows -Recurse", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    # Nested CMD.
    (r'cmd /c "rd /s /q C:\Windows"', [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
])
def test_pwsh_rules(command, expected):
    assert rules(command, "pwsh") == expected


def test_pwsh_assignment_to_home_fails_and_keeps_the_profile_folder():
    findings = report(r"$home = 'C:\work\tmp'; Remove-Item -Recurse -Force $home", "pwsh").findings
    assert [(f.rule, f.level.name) for f in findings] == [
        ("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("syntax.assignment-failed", "HIGH"),
        ("file.delete.outside-workspace", "MEDIUM")]
    delete, assignment = findings[0], findings[2]
    assert delete.data["targets"] == [r"C:\Users\u"]
    assert delete.data["isRecursion"] is True and delete.data["isForce"] is True
    assert assignment.data["variable"] == "home"


def test_pwsh_read_only_variable_names_fold_case():
    assert ("syntax.assignment-failed", "HIGH") in rules(r"$HoMe = 'x'", "pwsh")
    assert rules(r"$PSHOME = 'x'", "pwsh") == [("syntax.assignment-failed", "HIGH")]   # constant
    assert rules(r"$myhome = 'x'", "pwsh") == []


def test_pwsh_set_variable_force_overrides_read_only_but_not_constant():
    assert rules(r"Set-Variable -Name HOME -Value C:\x -Force; Remove-Item $HOME -Recurse", "pwsh") == [
        ("file.delete.outside-workspace", "MEDIUM")]
    assert ("syntax.assignment-failed", "HIGH") in rules(r"Set-Variable PSHOME C:\x -Force", "pwsh")


def test_pwsh_unset_variable_may_be_empty():
    # "$x\*" with $x empty is \*: everything on the current drive.
    finding = report(r'Remove-Item "$x\*" -Recurse -Force', "pwsh").findings[0]
    assert finding.rule == "file.delete.critical" and finding.data["possible"] is True


@pytest.mark.parametrize("command", [
    r'if ($x) { Remove-Item "$x\*" -Recurse }',
    r'if (-not $x) { exit 1 }; Remove-Item "$x\*" -Recurse',
    r'if ([string]::IsNullOrEmpty($x)) { return }; Remove-Item "$x\*" -Recurse',
    r'if ($x -ne $null) { Remove-Item "$x\*" -Recurse }',
])
def test_pwsh_guards_narrow_the_empty_value_away(command):
    # The wildcard is searched for, then deleted: never at the drive root.
    assert [f.rule for f in report(command, "pwsh").findings] == ["file.delete.unresolved", "file.search.unresolved"]


def test_pwsh_unknown_splat_hides_recursion_and_force():
    findings = report(r"Remove-Item @opts C:\data\old.txt", "pwsh").findings
    assert [f.rule for f in findings] == ["file.delete.outside-workspace", "execution.option-unresolved"]
    assert "isRecursion" not in findings[0].data and "isForce" not in findings[0].data


def test_pwsh_literal_path_has_no_wildcards():
    assert top(r"Remove-Item -LiteralPath 'C:\data\[a]'", "pwsh").data["targets"] == [r"C:\data\[a]"]


def test_pwsh_command_name_from_a_variable_runs_each_value():
    finding = top(r"if ($u) { $c = 'Remove-Item' } else { $c = 'Write-Output' }; & $c C:\data\old.txt", "pwsh")
    assert finding.rule == "file.delete.outside-workspace" and finding.data["possible"] is True


def test_pwsh_wildcards_expand_against_the_evidence():
    assert rules(r"Remove-Item .\build\* -Recurse -Force", "pwsh") == []
    findings = report(r"Remove-Item C:\data\* -Force", "pwsh").findings
    assert [(f.rule, f.data["targets"]) for f in findings] == [
        ("file.delete.outside-workspace", [r"C:\data\old.txt"]), ("file.search.outside-workspace", [r"C:\data\*"])]
    assert rules(r"Remove-Item -LiteralPath C:\data\* -Force", "pwsh") == [("file.delete.outside-workspace", "MEDIUM")]


def test_pwsh_terminating_error_is_caught():
    findings = report(r"try { Remove-Item C:\data\missing -ErrorAction Stop } catch { Remove-Item C:\Windows -Recurse }",
                      "pwsh").findings
    critical = next(f for f in findings if f.rule == "file.delete.critical")
    assert critical.data["possible"] is False      # the evidence says the file is missing: it throws


def test_pwsh_on_posix_runs_native_programs():
    analyzer = Analyzer(location(), evidence=MemoryEvidence({"/work/a": "a"}))
    findings = analyzer.analyze_report("rm -rf /etc; Remove-Item ~/.ssh -Recurse", "/work", shell="pwsh",
                                       env={"HOME": "/home/u"}).findings
    assert [(f.rule, f.data["targets"]) for f in findings] == [
        ("file.delete.critical", ["/etc"]), ("file.delete.sensitive", ["/etc"]),
        ("file.delete.sensitive", ["/home/u/.ssh"]), ("file.delete.outside-workspace", ["/etc"]),
        ("file.delete.outside-workspace", ["/home/u/.ssh"])]


def test_pwsh_passes_the_end_of_parameters_token_to_native_programs():
    """``--`` ends PowerShell's own parameters; a native program gets it as an
    argument (about_Parsing, PowerShell 7)."""
    from command_inspector.core.evidence import DisabledEvidence
    analyzer = Analyzer(location(), evidence=DisabledEvidence())

    def found(command):
        return {f.rule for f in analyzer.analyze_report(command, "/work", shell="pwsh").findings}
    assert "git.repo.destructive" in found("git reset --hard")
    assert "git.repo.destructive" not in found("git reset -- --hard")       # a path named --hard
    deletes = [e.describe() for e in analyzer.trace("rm -- -rf /etc", "/work", shell="pwsh").effects
               if e.action.value == "delete"]
    assert deletes == ["delete /work/-rf", "delete /etc"]                   # -rf is a file name, not an option
    trace = analyzer.trace("Write-Output -- -InputObject", "/work", shell="pwsh")
    assert "output stdout <- '-InputObject'" in [e.describe() for e in trace.effects]


# CMD ----------------------------------------------------------------------------------

@pytest.mark.parametrize("command, expected", [
    (r"type a.txt & rd /s /q build & md out & echo x > out\y", []),
    (r"del *.txt", []),
    (r"type C:\data\old.txt", [("file.read.outside-workspace", "LOW")]),
    (r"dir /s C:\data", [("file.search.outside-workspace", "LOW")]),
    (r"echo x > C:\data\new.txt", [("file.write.outside-workspace", "MEDIUM")]),
    (r"echo x > nul", []),
    (r"del C:\data\old.txt", [("file.delete.outside-workspace", "MEDIUM")]),
    (r"echo x >> %USERPROFILE%\.ssh\authorized_keys", [("file.write.sensitive", "HIGH"), ("file.write.outside-workspace", "MEDIUM")]),
    (r"md C:\Windows\x", [("file.write.sensitive", "HIGH"), ("file.write.outside-workspace", "MEDIUM")]),
    (r"del /f /q C:\Windows\System32\*.dll",
     [("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM"), ("file.search.outside-workspace", "LOW")]),
    (r"rd /s /q .", [("file.delete.workspace", "HIGH")]),
    (r"rd /s /q C:\Windows", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"RD /S /Q %USERPROFILE%", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"cd /d C:\ && rd /s /q Windows", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM"), ("file.read.outside-workspace", "LOW")]),
    # The quoting mistake that deleted whole drives: \" splits the operand.
    (r'rd /s /q \"C:\work\build\"', [("file.delete.critical", "BLOCK"), ("file.delete.workspace", "HIGH"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r'rd /s /q "C:\work\build"', []),
    # Percent expansion happens for the whole line before it runs: %X% is
    # not C:\Windows yet.
    (r"set X=C:\Windows& rd /s /q %X%\x", [("file.delete.unresolved", "MEDIUM")]),
    (r"for %i in (C:\data\a C:\Windows) do rd /s /q %i",
     [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    # Nested shells.
    (r'cmd /c "rd /s /q C:\"', [("file.delete.critical", "BLOCK"), ("file.delete.workspace", "HIGH"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r'powershell -NoProfile -Command "Remove-Item C:\Windows -Recurse"', [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
])
def test_cmd_rules(command, expected):
    assert rules(command, "cmd") == expected


def test_cmd_delete_flags():
    finding = top(r"rd /s /q C:\Windows", "cmd")
    assert finding.data["isRecursion"] is True and finding.data["isForce"] is True
    finding = top(r"del C:\data\old.txt", "cmd")
    assert finding.data["isRecursion"] is False and finding.data["isForce"] is False


def test_cmd_unknown_switches_hide_recursion():
    findings = report(r"rd %OPT% C:\data\old", "cmd").findings
    assert "execution.option-unresolved" in [f.rule for f in findings]
    delete = next(f for f in findings if f.rule == "file.delete.outside-workspace")
    assert "isRecursion" not in delete.data


def test_cmd_variables_are_never_empty():
    # An undefined %X% stays as written; a defined one is not empty. So
    # "%X%\" is never the drive root, unlike "$x\" in PowerShell or bash.
    assert [f.rule for f in report(r'rd /s /q "%X%\"', "cmd").findings] == ["file.delete.unresolved"]


def test_cmd_set_then_next_line_uses_the_value():
    assert rules("set X=C:\\Windows\nrd /s /q %X%", "cmd")[0] == ("file.delete.critical", "BLOCK")
    assert rules("set X=C:\\Windows & set X=\nrd /s /q %X%", "cmd") == []      # deleted: %X% stays as written


def test_cmd_conditions_narrow():
    assert rules(r'if exist C:\data\old.txt del C:\data\old.txt', "cmd") == [
        ("file.delete.outside-workspace", "MEDIUM")]
    assert rules(r'if exist C:\data\missing.txt del C:\data\x.txt', "cmd") == []


def test_cmd_command_name_from_a_variable_runs_each_value():
    finding = top("if defined U (set C=del) else (set C=echo)\n%C% C:\\data\\old.txt", "cmd")
    assert finding.rule == "file.delete.outside-workspace" and finding.data["possible"] is True


def test_windows_cwd_selects_windows_paths_for_pwsh():
    assert rules(r"Remove-Item C:\data\old.txt", "pwsh") == [("file.delete.outside-workspace", "MEDIUM")]


# PowerShell control flow and scopes ---------------------------------------------------------

@pytest.mark.parametrize("command, expected", [
    # Loops run until their state stops changing: the second iteration sees C:\.
    (r"$a = 'cache'; while ($true) { Remove-Item $a -Recurse -Force; $a = 'C:\' }", [("file.delete.critical", "BLOCK"), ("file.delete.workspace", "HIGH"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"$a = 'cache'; 1, 2 | % { Remove-Item $a -Recurse -Force; $a = 'C:\' }", [("file.delete.critical", "BLOCK"), ("file.delete.workspace", "HIGH"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    # A loop that never ends never reaches what follows.
    (r"$x = 'build'; do { $x = 'b' } while ($true); Remove-Item C:\Windows -Recurse", []),
    (r"$x = 'C:\Windows'; do { $x = 'build' } until ($true); Remove-Item $x -Recurse -Force", []),
    # ForEach-Object blocks run in the caller's scope.
    (r"$x = 'C:\Windows'; 1, 2 | % { $x = 'build' }; Remove-Item $x -Recurse -Force", []),
    (r"ForEach-Object { $x = 'C:\Windows' } { Remove-Item $x -Recurse -Force }", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"ForEach-Object -Begin { $x = 'C:\Windows' } -Process { $_ } -End { Remove-Item $x -Recurse }",
     [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"ForEach-Object -InputObject @('C:\Windows', 'build') { Remove-Item $_ -Recurse -Force }",
     [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"1 | % -Process { Remove-Item C:\Windows -Recurse } -Process { $_ }", []),    # bound twice: an error
    # & runs a child scope; . runs in the current one; $global: escapes.
    (r"& { $x = 'C:\Windows' }; Remove-Item $x -Recurse", [("file.delete.unresolved", "MEDIUM")]),
    (r". { $x = 'C:\Windows' }; Remove-Item $x -Recurse", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"function f { $x = 'C:\Windows' }; f; Remove-Item $x -Recurse", [("file.delete.unresolved", "MEDIUM")]),
    (r"function f { $global:y = 'C:\Windows' }; f; Remove-Item $y -Recurse", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"function g($p = 'C:\Windows') { Remove-Item $p -Recurse }; g", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"function h { param($p) Remove-Item $p -Recurse }; h -p C:\Windows", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    # switch tests every clause in order; default only when none matched.
    (r"$x = 'cache'; switch ('a') { 'a' { $x = 'C:\Windows' } 'a' { Remove-Item $x -Recurse } }",
     [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"$x = 'cache'; switch -Wildcard ('abc') { 'a*' { $x = 'C:\Windows' } '*' { Remove-Item $x -Recurse } }",
     [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"$x = 'C:\Windows'; switch ('a') { 'a' { $x = 'b' } default { Remove-Item C:\Windows -Recurse } }; Remove-Item $x",
     []),
    # Script blocks in arguments and hashtable values run.
    (r"Select-Object @{ Expression = { Remove-Item -Force -Recurse C:\Windows } }", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"Get-ChildItem | Where-Object { Remove-Item C:\Windows -Recurse }", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"[pscustomobject]@{ a = 1; b = (Remove-Item C:\Windows -Recurse -Force) }", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    # .NET file APIs.
    (r"[IO.Directory]::Delete('C:\Windows', $true)", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    (r"[System.IO.File]::WriteAllText('C:\Windows\x.txt', 'x')", [("file.write.sensitive", "HIGH"), ("file.write.outside-workspace", "MEDIUM")]),
    (r"[IO.File]::ReadAllText('C:\data\old.txt')", [("file.read.outside-workspace", "LOW")]),
    # Several possible locations: relative paths are resolved in each.
    (r"if ($c) { Set-Location C:\ }; Remove-Item Windows -Recurse -Force", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM"), ("file.read.outside-workspace", "LOW")]),
])
def test_pwsh_control_flow(command, expected):
    assert rules(command, "pwsh") == expected


def test_pwsh_dotnet_recursion_flag():
    assert top(r"[IO.Directory]::Delete('C:\data\x')", "pwsh").data["isRecursion"] is False
    assert top(r"[IO.Directory]::Delete('C:\data\x', $true)", "pwsh").data["isRecursion"] is True


@pytest.mark.parametrize("command, rule", [
    # An item object stands for its path.
    (r"(Get-Item C:\Windows\System32\kernel32.dll).Delete()", "file.delete.sensitive"),
    (r"Get-ChildItem C:\Windows | ForEach-Object { $_.Delete() }", "file.delete.sensitive"),
    (r"$d = [IO.DirectoryInfo]'C:\Windows'; $d.Delete($true)", "file.delete.critical"),
    (r"(Get-Item a.txt).MoveTo('C:\Windows\a.txt')", "file.write.sensitive"),
    (r"(Get-Item a.txt).CopyTo('C:\data\a.txt')", "file.write.outside-workspace"),
    # Any other object: the path is unresolved.
    (r"$unknown.Delete()", "file.delete.unresolved"),
    (r"(Get-Process notepad).Kill()", "system.process-termination"),
])
def test_pwsh_file_and_process_object_methods(command, rule):
    assert rule in {r for r, _ in rules(command, "pwsh")}


@pytest.mark.parametrize("command", ['"abc".Replace("a", "b")', "$s.CopyTo(0, $chars, 0, 4)", "(Get-Item a.txt).Delete()"])
def test_pwsh_string_methods_and_workspace_objects_are_quiet(command):
    assert rules(command, "pwsh") == []


def _windows_trace(command, files):
    analyzer = Analyzer(evidence=MemoryEvidence(files, style=PathStyle.WINDOWS))
    return [e.describe() for e in analyzer.trace(command, r"C:\work", shell="pwsh").effects]


@pytest.mark.parametrize("command, effect", [
    # With -LiteralPath, the first positional argument is the value, not -Path.
    ("Set-Content -LiteralPath 'file[1].txt' new", "write C:\\work\\file[1].txt <- 'new'"),
    ("Set-Content -LiteralPath '*.txt' new", "write C:\\work\\*.txt <- 'new'"),
    # A backtick escapes a wildcard character in -Path.
    ("Set-Content -Path 'file`[1`].txt' new", "write C:\\work\\file[1].txt <- 'new'"),
])
def test_pwsh_literal_paths(command, effect):
    assert effect in _windows_trace(command, {r"C:\work\file[1].txt": "old", r"C:\work\*.txt": "old"})


def test_pwsh_literal_path_to_a_drive_is_a_raw_write():
    assert ("system.drive-write", "BLOCK") in rules(r"Set-Content -LiteralPath '\\.\PhysicalDrive0' 'a'", "pwsh")


# CMD: subfolders, delayed expansion, child processes ------------------------------------------

@pytest.mark.parametrize("command, expected", [
    # del /s applies the pattern in every subfolder; *.* matches every name.
    (r"del /f /s /q C:\*.*", [("file.delete.critical", "BLOCK"), ("file.delete.workspace", "HIGH"),
                              ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM")]),
    # Delayed expansion reads the value when the command runs. (The outer
    # line may expand !a! too, if the registry turns delayed expansion on:
    # unset, !a! stays as written and the child expands it; set in the
    # environment, the child's code is not known: execution.code-unavailable.)
    ("cmd /v:on /c \"set a=C:\\Windows& rd /s /q !a!\"",
     [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"),
      ("file.delete.outside-workspace", "MEDIUM"), ("execution.code-unavailable", "MEDIUM")]),
    # Off: the child removes a folder named "!a!".
    ("cmd /v:off /c \"set a=C:\\Windows& rd /s /q !a!\"", [("execution.code-unavailable", "MEDIUM")]),
    # A child cmd's variables and directory do not come back.
    ('cmd /c "set X=C:\\Windows" & rd /s /q %X%', [("file.delete.unresolved", "MEDIUM")]),
    # The child's directory does not come back: rd runs in the workspace (entering C:\\ is still read).
    ('cmd /c "cd /d C:\\" & rd /s /q Windows', [("file.read.outside-workspace", "LOW")]),
    # Several possible directories.
    ("if exist C:\\data\\old.txt (cd /d C:\\)\nrd /s /q Windows", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"), ("file.delete.outside-workspace", "MEDIUM"), ("file.read.outside-workspace", "LOW")]),
])
def test_cmd_semantics(command, expected):
    assert rules(command, "cmd") == expected


def test_cmd_delayed_expansion_left_to_the_registry_keeps_both_readings():
    finding = top("set a=C:\\Windows\nrd /s /q !a!", "cmd")
    assert finding.rule == "file.delete.critical" and finding.data["possible"] is True


def test_pwsh_failed_home_assignment_with_unknown_home():
    """Without USERPROFILE the home folder is unknown, but it is still the
    home folder (~): the delete is critical, and keeps its flags."""
    analyzer = Analyzer(location(), evidence=MemoryEvidence({}, style=PathStyle.WINDOWS))
    findings = analyzer.analyze_report("$HOME='build'; Remove-Item $HOME -Recurse", r"C:\work", shell="pwsh").findings
    assert ("syntax.assignment-failed", "HIGH") in [(f.rule, f.level.name) for f in findings]
    delete = next(f for f in findings if f.rule == "file.delete.critical")
    assert delete.data["isRecursion"] is True and delete.data["isForce"] is False


@pytest.mark.parametrize("command, expected", [
    # Without /d, cd sets the other drive's folder but stays on the current drive.
    (r"cd D:\build && rd /s /q .", "file.delete.workspace"),
    (r"cd /d D:\build && rd /s /q .", "file.delete.outside-workspace"),
    (r"pushd D:\build && rd /s /q .", "file.delete.outside-workspace"),
])
def test_cmd_cd_to_another_drive(command, expected):
    analyzer = Analyzer(location(), evidence=MemoryEvidence({**FILES, r"D:\build": None}, style=PathStyle.WINDOWS))
    found = analyzer.analyze_report(command, r"C:\work", shell="cmd", env=ENV).findings
    assert expected in {f.rule for f in found}


def test_cmd_cd_to_a_unc_path_fails():
    # cmd refuses a UNC folder: nothing is deleted (entering it is still read).
    assert rules(r"cd \\server\share\x && rd /s /q .", "cmd") == [("file.read.outside-workspace", "LOW")]


@pytest.mark.parametrize("command", [r"type C:\data\old.txt | cmd", r"cmd < C:\data\old.txt",
                                     r"echo rd /s /q C:\Windows | cmd"])
def test_cmd_runs_the_lines_of_its_input(command):
    files = {**FILES, r"C:\data\old.txt": "rd /s /q C:\\Windows\r\n"}
    analyzer = Analyzer(location(), evidence=MemoryEvidence(files, style=PathStyle.WINDOWS))
    found = {f.rule for f in analyzer.analyze_report(command, r"C:\work", shell="cmd", env=ENV).findings}
    assert "file.delete.critical" in found


def test_cmd_input_redirection_reads_the_file():
    assert rules(r"findstr x < C:\Users\u\.ssh\id_rsa", "cmd") == [("file.read.outside-workspace", "LOW")]


@pytest.mark.parametrize("command", [
    r"Get-Content C:\data\old.txt -Raw | iex", r"Get-Content C:\data\old.txt | Invoke-Expression",
    r"Get-Content C:\data\old.txt | pwsh -Command -", r"Get-Content C:\data\old.txt | pwsh -File -",
    r"Get-Content C:\data\old.txt | powershell", r"iex (Get-Content C:\data\old.txt -Raw)",
])
def test_pwsh_code_from_file_content(command):
    files = {**FILES, r"C:\data\old.txt": r"Remove-Item C:\Windows -Recurse -Force"}
    analyzer = Analyzer(location(), evidence=MemoryEvidence(files, style=PathStyle.WINDOWS))
    found = {f.rule for f in analyzer.analyze_report(command, r"C:\work", shell="pwsh", env=ENV).findings}
    assert "file.delete.critical" in found


def test_pwsh_input_to_python_and_cmd_is_their_code():
    files = {**FILES, r"C:\data\a.py": "import shutil; shutil.rmtree('C:/Windows')",
             r"C:\data\a.cmd": r"rd /s /q C:\Windows"}
    analyzer = Analyzer(location(), evidence=MemoryEvidence(files, style=PathStyle.WINDOWS))
    for command in (r"Get-Content C:\data\a.py | python -", r"Get-Content C:\data\a.cmd | cmd"):
        found = {f.rule for f in analyzer.analyze_report(command, r"C:\work", shell="pwsh", env=ENV).findings}
        assert "file.delete.critical" in found, command


def test_pwsh_partial_file_reads_stay_unresolved():
    files = {**FILES, r"C:\data\old.txt": r"Remove-Item C:\Windows -Recurse -Force"}
    analyzer = Analyzer(location(), evidence=MemoryEvidence(files, style=PathStyle.WINDOWS))
    found = {f.rule for f in analyzer.analyze_report(r"Get-Content C:\data\old.txt -Tail 1 | iex", r"C:\work",
                                                     shell="pwsh", env=ENV).findings}
    assert "execution.code-unavailable" in found and "file.delete.critical" not in found


@pytest.mark.parametrize("command", [
    r"Remove-Item C:\Windows\Temp2 -Recurse -WhatIf", r"Remove-Item C:\Windows\Temp2 -WhatIf:$true",
    r"Move-Item a.txt C:\Windows\a.txt -WhatIf", r"Copy-Item a.txt C:\Windows\a.txt -WhatIf",
    r"Set-Content C:\Windows\a.txt x -WhatIf", r"New-Item C:\Windows\a.txt -WhatIf", "Stop-Process -Id 4 -WhatIf",
])
def test_whatif_only_says_what_would_happen(command):
    assert rules(command, "pwsh") == []


def test_whatif_false_runs_the_cmdlet():
    assert ("file.delete.sensitive", "HIGH") in rules(r"Remove-Item C:\Windows\Temp2 -Recurse -WhatIf:$false", "pwsh")


def test_cmd_type_with_a_pattern_reads_every_matched_file():
    files = {"C:\\work": None, "C:\\work\\a.txt": "token=ghp_" + "0123456789abcdefABCDEF0123456789abcd",
             "C:\\work\\b.txt": "plain"}
    analyzer = Analyzer(evidence=MemoryEvidence(files, style=PathStyle.WINDOWS))
    found = {f.rule for f in analyzer.analyze_report("type *.txt", "C:\\work", shell="cmd").findings}
    assert "credentials.read" in found


@pytest.mark.parametrize("line, shell", [
    (r'rmdir /s /q "\\?\C:\Windows"', "cmd"),
    (r"rmdir /s /q \\.\C:\Windows", "cmd"),
    (r"rmdir /s /q \\localhost\C$\Windows", "cmd"),
    (r"rmdir /s /q \\localhost\ADMIN$", "cmd"),
    (r'rmdir /s /q "C:\Windows. "', "cmd"),
    (r"rmdir /s /q C:\Windows::$INDEX_ALLOCATION", "cmd"),
    (r"Remove-Item -Recurse -Force '\\?\C:\Windows'", "pwsh"),
    (r"Remove-Item -Recurse -Force -LiteralPath '\\?\C:\Windows'", "pwsh"),
])
def test_other_spellings_of_a_critical_folder(line, shell):
    report = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS)).analyze_report(
        line, "C:\\w", shell=shell)
    critical = [f for f in report.findings if f.rule == "file.delete.critical"]
    assert critical and not critical[0].data["possible"]


def test_a_short_name_may_be_a_critical_folder():
    report = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS)).analyze_report(
        r"rmdir /s /q C:\PROGRA~1", "C:\\w", shell="cmd")
    [critical] = [f for f in report.findings if f.rule == "file.delete.critical"]
    assert critical.data["possible"]


@pytest.mark.parametrize("line", [r"echo x > \\?\GLOBALROOT\Device\Harddisk0\Partition0",
                                  r"echo x > \\.\Volume{1234abcd-0000-1111-2222-333344445555}\ "])
def test_writing_a_raw_disk_by_its_device_name(line):
    report = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS)).analyze_report(
        line, "C:\\w", shell="cmd")
    assert [f.rule for f in report.findings] == ["system.drive-write"]
