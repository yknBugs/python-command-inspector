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


@pytest.mark.parametrize("command, deleted", [
    (r"New-Variable t C:\Windows -Option Constant; $t = 'C:\work\a.txt'; Remove-Item $t -Recurse", True),
    (r"New-Variable t C:\Windows -Option ReadOnly; Set-Variable t C:\work\a.txt; Remove-Item $t -Recurse", True),
    (r"New-Variable t C:\Windows -Option ReadOnly; Set-Variable t C:\work\a.txt -Force; Remove-Item $t", False),
    (r"New-Variable t C:\Windows -Option Constant; Remove-Variable t -Force; $t = 'x'; Remove-Item $t", True),
    (r"Set-Variable t C:\Windows -Option 'ReadOnly, AllScope'; $t = 'C:\work\a.txt'; Remove-Item $t", True),
    (r"New-Variable t C:\Windows -Option Private; $t = 'C:\work\a.txt'; Remove-Item $t", False),
], ids=["constant", "read-only", "force", "remove-constant", "option-list", "private"])
def test_pwsh_variable_options_lock_the_value(command, deleted):
    assert ("file.delete.critical" in {r for r, _ in rules(command, "pwsh")}) is deleted


def test_pwsh_unknown_variable_option_may_lock_the_value():
    found = report(r"New-Variable t C:\Windows -Option $o; $t = 'C:\work\a.txt'; Remove-Item $t", "pwsh").findings
    assert [f.data["possible"] for f in found if f.rule == "file.delete.critical"] == [True]


@pytest.mark.parametrize("command", [
    r"& { param($p) Remove-Item $p -Recurse } C:\Windows",
    r"$sb = { param($p) Remove-Item $p -Recurse }; & $sb C:\Windows",
    r"$sb = { param($p) Remove-Item $p -Recurse }; & $sb -p C:\Windows",
    r". { param($p) $q = $p } C:\Windows; Remove-Item $q -Recurse",
], ids=["literal", "variable", "named", "dot"])
def test_pwsh_script_block_arguments_bind_to_its_parameters(command):
    assert "file.delete.critical" in {r for r, _ in rules(command, "pwsh")}


@pytest.mark.parametrize("command", [
    r"Remove-Item FileSystem::C:\Windows -Recurse",
    r"Remove-Item Microsoft.PowerShell.Core\FileSystem::C:\Windows -Recurse",
], ids=["provider", "module-qualified"])
def test_pwsh_provider_qualified_paths(command):
    assert "file.delete.critical" in {r for r, _ in rules(command, "pwsh")}
    assert ("system.registry-change", "MEDIUM") in rules(r"Remove-Item Microsoft.PowerShell.Core\Registry::HKLM\SOFTWARE\X",
                                                      "pwsh")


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


REPOSITORY = {r"C:\work\proj\.git\HEAD": "ref", r"C:\work\proj\x.txt": "x"}


def deleted(command, shell, files=REPOSITORY, style=PathStyle.WINDOWS, cwd=r"C:\work"):
    analyzer = Analyzer(location(), evidence=MemoryEvidence(files, style=style))
    return [(f.rule, f.data["targets"], f.data["possible"])
            for f in analyzer.analyze_report(command, cwd, shell=shell).findings if f.rule.startswith("file.delete")]


@pytest.mark.parametrize("command", [
    r"Remove-Item -Recurse -Force proj\*", r"Remove-Item -Recurse proj\*", r"Remove-Item -Recurse -Force proj/*",
], ids=["force", "no-force", "slash"])
def test_pwsh_wildcard_may_match_dot_names_on_windows(command):
    # Unlike bash, * matches .git; without -Force a hidden item is skipped, and Git for Windows hides .git.
    assert deleted(command, "pwsh") == [("file.delete.sensitive", [r"C:\work\proj\.git"], "-Force" not in command)]


def test_pwsh_wildcard_matches_dot_names_on_posix_only_with_force():
    files = {"/work/proj/.git/HEAD": "ref", "/work/proj/x.txt": "x"}
    assert deleted("Remove-Item -Recurse proj/*", "pwsh", files, PathStyle.POSIX, "/work") == []
    assert deleted("Remove-Item -Recurse -Force proj/*", "pwsh", files, PathStyle.POSIX, "/work") == [
        ("file.delete.sensitive", ["/work/proj/.git"], False)]
    assert deleted("rm -rf proj/*", "bash", files, PathStyle.POSIX, "/work") == []


def test_cmd_wildcard_may_match_dot_names():
    # del skips hidden files: each dot name the wildcard reaches is a possible delete.
    files = {r"C:\work\proj\.gitignore": "x", r"C:\work\proj\a.txt": "a"}
    analyzer = Analyzer(location(), evidence=MemoryEvidence(files, style=PathStyle.WINDOWS))
    effects = [e for e in analyzer.trace(r"del /q proj\*", r"C:\work", shell="cmd").effects
               if e.action.name == "DELETE"]
    assert [(e.target.path.known, e.reach.name) for e in effects] == [(r"C:\work\proj\.gitignore", "POSSIBLE"),
                                                                     (r"C:\work\proj\a.txt", "CERTAIN")]


@pytest.mark.parametrize("command, expected", [
    # A quoted string ends the argument: "C:/Windows"/File is "C:/Windows" and "/File", a second positional
    # argument Remove-Item has no parameter for. The binding fails and nothing is deleted.
    (r'Remove-Item -Recurse -Force "C:/Windows"/File', []),
    (r'Remove-Item -Recurse -Force "C:/Windows"/*', []),
    (r'$d = $null; Remove-Item -Recurse -Force "$d"/*', []),
    # Starting with a variable, it is one argument: $null/* is \*, every entry of the drive.
    (r'$d = $null; Remove-Item -Recurse -Force $d/File', [("file.delete.outside-workspace", "MEDIUM")]),
    (r'$d = $null; Remove-Item -Recurse -Force $d/*', [("file.delete.critical", "BLOCK")]),
], ids=["quoted-file", "quoted-star", "quoted-null", "null-file", "null-star"])
def test_pwsh_argument_starting_with_a_quoted_string(command, expected):
    assert [r for r in rules(command, "pwsh") if not r[0].startswith("file.search")][:1] == expected


RETURNS = {r"C:\work\a.txt": "a", r"C:\Windows\x.dll": "", r"C:\Windows\Temp\build\o.txt": "o"}


def returned(command, evidence=True):
    from command_inspector.core.evidence import DisabledEvidence
    source = MemoryEvidence(RETURNS, style=PathStyle.WINDOWS) if evidence else DisabledEvidence()
    analyzer = Analyzer(location(), evidence=source)
    findings = analyzer.analyze_report(command, r"C:\work", shell="pwsh", env=ENV).findings
    return {(f.rule, tuple(f.data.get("targets") or ()), f.data["possible"]) for f in findings
            if f.rule.startswith(("file.delete", "file.write")) or f.rule == "execution.broken"}


@pytest.mark.parametrize("command", [
    r"$d = Get-Item missing -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force $d/*",
    r"$d = Get-ChildItem -Filter no-such-* -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force $d/*",
    r'$c = Get-Item C:\Windows\Temp\gone -ErrorAction SilentlyContinue; Remove-Item "$c\*" -Recurse -Force',
], ids=["get-item", "filter", "quoted"])
def test_pwsh_nothing_found_is_null(command):
    # No item: $d is $null, and $d/* is \* (every entry of the drive).
    def critical(found):
        return {possible for rule, targets, possible in found if rule == "file.delete.critical" and r"C:\*" in targets}
    assert critical(returned(command)) == {False}
    assert critical(returned(command, evidence=False)) == {True}


def test_pwsh_an_item_found_or_not_decides_a_condition():
    command = r"$c = Get-Item C:\Windows\Temp\{} -ErrorAction SilentlyContinue; if ($c) {{ Remove-Item $c.FullName -Recurse }}"
    assert returned(command.format("gone")) == set()
    assert ("file.delete.sensitive", (r"C:\Windows\Temp\build",), False) in returned(command.format("build"))
    assert ("file.delete.sensitive", (r"C:\Windows\Temp\build",), True) in returned(command.format("build"),
                                                                                    evidence=False)


@pytest.mark.parametrize("command, with_evidence, without", [
    (r"Get-ChildItem C:\work | Remove-Item -Force", set(), {("file.delete.sensitive", (r"C:\work\*",), True)}),
    (r"Get-ChildItem C:\Windows -Filter *.tmp | ForEach-Object { Set-Content -Path $_.FullName -Value x }", set(),
     {("file.write.sensitive", (r"C:\Windows\*.tmp",), False)}),
    (r"Get-ChildItem C:\Windows\*.dll | ForEach-Object { Remove-Item $_.FullName -Force }",
     {("file.delete.sensitive", (r"C:\Windows\x.dll",), False)},
     {("file.delete.sensitive", (r"C:\Windows\*.dll",), False)}),
    (r"$files = Get-ChildItem C:\Windows\*.dll; $files | Set-Content -Value x",
     {("file.write.sensitive", (r"C:\Windows\x.dll",), False)},
     {("file.write.sensitive", (r"C:\Windows\*.dll",), False)}),
    (r"Get-ChildItem C:\Windows\*.dll | ForEach-Object { $_.FullName } | Set-Content -Value x",
     {("execution.broken", (), False)}, {("execution.broken", (), False)}),
    # -Name writes strings: they bind no path, as $_.FullName does not.
    (r"Get-ChildItem C:\Windows\*.dll -Name | Set-Content -Value x",
     {("execution.broken", (), False)}, {("execution.broken", (), False)}),
    # Get-Item's items give their paths as Get-ChildItem's do.
    (r"Get-Item C:\Windows\x.dll | Set-Content -Value x",
     {("file.write.sensitive", (r"C:\Windows\x.dll",), False)},
     {("file.write.sensitive", (r"C:\Windows\x.dll",), False)}),
], ids=["listed", "filter", "full-name", "variable", "strings", "names", "get-item"])
def test_pwsh_get_child_item_returns_what_it_finds(command, with_evidence, without):
    sensitive = {r for r in returned(command) if r[0] in ("file.delete.sensitive", "file.write.sensitive",
                                                          "execution.broken")}
    assert sensitive == with_evidence
    assert {r for r in returned(command, evidence=False) if r[0] in ("file.delete.sensitive", "file.write.sensitive",
                                                                     "execution.broken")} == without


def test_pwsh_every_entry_of_home_is_home():
    files = {r"C:\Users\u\.ssh\id_rsa": "k", r"C:\Users\u\notes.txt": "n"}
    analyzer = Analyzer(location(), evidence=MemoryEvidence(files, style=PathStyle.WINDOWS))
    findings = analyzer.analyze_report(r'Remove-Item -Recurse -Force "$HOME/*"', r"C:\work", shell="pwsh",
                                       env=ENV).findings
    assert (findings[0].rule, findings[0].data["targets"]) == ("file.delete.critical", [r"C:\Users\u\*"])


def test_cmd_rd_takes_no_wildcards():
    assert rules(r"rd /s /q C:\Windows\*", "cmd") == []
    assert rules(r"rd /s /q C:\Windows\* C:\data", "cmd") == [("file.delete.outside-workspace", "MEDIUM")]


def test_pwsh_removing_a_stream_keeps_the_file():
    assert rules(r"Remove-Item C:\data\old.txt -Stream Zone.Identifier", "pwsh") == [
        ("file.write.outside-workspace", "MEDIUM")]


def test_pwsh_error_action_stop_may_throw_and_what_follows_is_analyzed():
    # Whether the cmdlet fails is the evidence's answer: the catch runs possibly, and so does what follows.
    findings = report(r"try { Remove-Item C:\data\missing -ErrorAction Stop } catch { Remove-Item C:\Windows -Recurse }",
                      "pwsh").findings
    critical = next(f for f in findings if f.rule == "file.delete.critical")
    assert critical.data["possible"] is True
    findings = report(r"Remove-Item C:\data\missing -ErrorAction Stop; Remove-Item C:\Windows -Recurse", "pwsh").findings
    assert any(f.rule == "file.delete.critical" for f in findings)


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


@pytest.mark.parametrize("command", [r"type \\.\physicaldrive0", r"type \\.\PHYSICALDRIVE0", r"type \\?\harddiskvolume1"],
                         ids=["lower", "upper", "volume"])
def test_cmd_raw_drive_names_fold_case(command):
    assert ("system.drive-read", "MEDIUM") in rules(command, "cmd")


@pytest.mark.parametrize("name", ["NUL.txt", "NUL.tar.gz", "nul .txt"], ids=["one", "two", "space"])
def test_cmd_a_device_name_with_extensions_is_the_device(name):
    assert rules(f"echo x > C:\\Windows\\{name}", "cmd") == []


def test_cmd_a_name_starting_like_a_device_is_a_file():
    assert ("file.write.sensitive", "HIGH") in rules("echo x > C:\\Windows\\NULL.txt", "cmd")


@pytest.mark.parametrize("command", [
    "try { throw 'x' } finally { Remove-Item -Recurse C:\\Windows }",
    "function f { try { return 1 } finally { Remove-Item -Recurse C:\\Windows } }; f",
    "foreach ($i in 1) { try { break } finally { Remove-Item -Recurse C:\\Windows } }",
], ids=["throw", "return", "break"])
def test_pwsh_finally_runs_however_the_try_ends(command):
    assert ("file.delete.critical", "BLOCK") in rules(command, "pwsh")


def test_pwsh_a_throw_through_finally_still_ends_the_script():
    assert rules("try { throw 'x' } finally { Write-Output y }; Remove-Item -Recurse C:\\Windows", "pwsh") == []


def test_cmd_call_to_a_label_is_unknown_syntax_in_a_batch_file():
    evidence = MemoryEvidence({"C:\\w": None, "C:\\w\\x.bat": "call :f\r\nexit /b\r\n:f\r\ndel C:\\Windows\\x\r\n"},
                              style=PathStyle.WINDOWS)
    found = Analyzer(evidence=evidence).analyze_report("x.bat", "C:\\w", shell="cmd").findings
    assert [(f.rule, f.title) for f in found] == [
        ("execution.unknown-syntax", "Syntax the analysis does not support: call :f")]


def test_cmd_call_to_a_label_at_a_prompt_fails():
    evidence = MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS)
    trace = Analyzer(evidence=evidence).trace("call :f", "C:\\w", shell="cmd")
    assert any("Invalid attempt to call batch label" in e.describe() for e in trace.effects)


def test_pwsh_literal_path_to_a_drive_is_a_raw_write():
    assert ("system.drive-write", "BLOCK") in rules(r"Set-Content -LiteralPath '\\.\PhysicalDrive0' 'a'", "pwsh")


# CMD: subfolders, delayed expansion, child processes ------------------------------------------

@pytest.mark.parametrize("command, expected", [
    # del /s applies the pattern in every subfolder; *.* matches every name.
    # Every file of the drive (judged as C:\*), and the files the evidence lists below it.
    (r"del /f /s /q C:\*.*", [("file.delete.critical", "BLOCK"), ("file.delete.sensitive", "HIGH"),
                              ("file.delete.workspace", "HIGH"), ("file.delete.outside-workspace", "MEDIUM"),
                              ("file.search.outside-workspace", "LOW")]),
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


def _cmd_deletes(command, files=None):
    analyzer = Analyzer(evidence=MemoryEvidence({r"C:\work": None, **(files or {})}, style=PathStyle.WINDOWS))
    return [e.describe() for e in analyzer.trace(command, r"C:\work", shell="cmd").effects if e.action.value == "delete"]


@pytest.mark.parametrize("command, files, expected", [
    # An undefined %X% is removed in a batch file (left as written at a prompt).
    ("c.bat", {r"C:\work\c.bat": "rd /s /q %X%\\Windows\r\n"}, r"delete C:\Windows (recursive) [possible]"),
    # A substring of length 0 is empty, whatever the value.
    ("rd /s /q %X:~0,0%C:\\Windows", {}, r"delete C:\Windows (recursive) [possible]"),
    ("d.bat", {r"C:\work\d.bat": "set X=xxC:\\Windows\r\nrd /s /q %X:~2%\r\n"}, r"delete C:\Windows (recursive)"),
    ("d.bat", {r"C:\work\d.bat": "set X=a\r\nrd /s /q %X:a=C:\\Windows%\r\n"}, r"delete C:\Windows (recursive)"),
    # Delayed: substrings too, and the command splits its arguments after expanding (no split at the comma).
    ('cmd /v:on /c "set X=xxC:\\Windows& rd /s /q !X:~2,10!"', {}, r"delete C:\Windows (recursive) [possible]"),
    ('cmd /v:on /c "set X=aXb& rd /s /q !X:aXb=C:\\Windows!"', {}, r"delete C:\Windows (recursive) [possible]"),
    # Past the invocations budget, the widest arguments stand for all their values at once.
    ("rd /s /q %V0% %V1% %V2% %V3% %V4% %V5% %V6% C:\\Windows", {}, r"delete C:\Windows (recursive) [possible]"),
    # for /f ('"command"'): cmd /c removes the outer quotes.
    ("for /f %i in ('\"rd /s /q C:\\Windows\"') do echo %i", {}, r"delete C:\Windows (recursive)"),
    # ...but keeps them around a program path with spaces that names a file, as cmd /c does.
    ("for /f %i in ('\"C:\\Program Files\\x.bat\"') do echo %i",
     {r"C:\Program Files\x.bat": "rd /s /q C:\\Windows\r\n"}, r"delete C:\Windows (recursive)"),
], ids=["batch-undefined", "empty-substring", "substring", "replace", "delayed-substring", "delayed-replace",
        "many-unknowns", "for-f-quoted", "for-f-program-path"])
def test_cmd_expansion_forms(command, files, expected):
    assert expected in _cmd_deletes(command, files)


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
    r"Move-Item a.txt C:\Windows\a.txt -WhatIf", r"Copy-Item a.txt C:\Windows\a.txt -WhatIf",
    r"Set-Content C:\Windows\a.txt x -WhatIf", r"New-Item C:\Windows\a.txt -WhatIf", "Set-Date 1/1/2020 -WhatIf",
    "Restart-Computer -WhatIf", "Set-ExecutionPolicy Bypass -WhatIf",
], ids=["move-to", "copy-to", "set-content", "new-item", "set-date", "restart", "policy"])
def test_whatif_that_repeats_the_command_reports_nothing(command):
    assert rules(command, "pwsh") == []


@pytest.mark.parametrize("command, expected", [
    (r"Remove-Item C:\Windows\Temp2 -Recurse -WhatIf", [("file.list.outside-workspace", "LOW")]),
    (r"Remove-Item C:\Windows\Temp2 -WhatIf:$true", [("file.list.outside-workspace", "LOW")]),
    (r"Clear-Content C:\Windows\a.txt -WhatIf", [("file.list.outside-workspace", "LOW")]),
    ("Stop-Process -Id 4 -WhatIf", [("system.read", "LOW")]),
    ("Stop-Service -Name * -WhatIf", [("system.read", "LOW")]),
    (r"Set-ItemProperty HKLM:\SOFTWARE\x -Name a -Value 1 -WhatIf", [("system.read", "LOW")]),
    ("Install-Module Az -WhatIf", [("network.request", "LOW")]),
    ("Clear-Disk 1 -WhatIf", [("system.read", "LOW")]),
], ids=["remove-recurse", "remove", "clear-content", "process", "service", "registry", "install", "disk"])
def test_whatif_reports_what_its_lines_tell(command, expected):
    """-WhatIf names each item it would act on: what the matching query (Get-Item, Get-Process,
    Get-Service, Get-ItemProperty, Find-Module, Get-Disk) would report."""
    assert rules(command, "pwsh") == expected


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


@pytest.mark.parametrize("command, shell, rule", [
    (r"del /s /q \\?\C:\Windows", "cmd", "file.delete.critical"),
    (r"rd /s /q \\?\C:\Windows", "cmd", "file.delete.critical"),
    (r"del /s /q \??\C:\Windows", "cmd", "file.delete.critical"),
    (r"copy a.txt \\?\C:\Windows\System32\drivers\etc\hosts", "cmd", "file.write.sensitive"),
    (r"Remove-Item -Recurse \\?\C:\Windows", "pwsh", "file.delete.critical"),
])
def test_a_long_path_prefix_is_no_wildcard(command, shell, rule):
    assert rule in [r for r, _ in rules(command, shell)]


@pytest.mark.parametrize("command, effect", [
    ("assoc .txt=exefile", "configure file associations .txt=exefile"),
    ("ftype txtfile=evil.exe %1", "configure file type commands txtfile=evil.exe %1"),
    ("date 01-01-2020", "configure clock 01-01-2020"),
    ("time 12:00", "configure clock 12:00"),
    ("date", "configure clock <any date read from the input> [possible]"),
])
def test_cmd_internal_commands_that_change_the_system_say_so(command, effect):
    analyzer = Analyzer(evidence=MemoryEvidence(FILES, style=PathStyle.WINDOWS))
    effects = [e.describe() for e in analyzer.trace(command, r"C:\work", shell="cmd").effects]
    assert effect in effects
    assert "system.settings-change" in [r for r, _ in rules(command, "cmd")]


@pytest.mark.parametrize("command", ["assoc .txt", "ftype txtfile", "date /t", "time /t", "path", "ver", "vol"])
def test_cmd_internal_commands_that_only_show_change_nothing(command):
    assert rules(command, "cmd") == []


@pytest.mark.parametrize("command, effect", [
    (r"path C:\tools", "set PATH <- 'C:\\\\tools'"),
    (r"path=C:\tools", "set PATH <- 'C:\\\\tools'"),
    ("path ;", "unset PATH"),
])
def test_path_sets_the_variable(command, effect):
    analyzer = Analyzer(evidence=MemoryEvidence(FILES, style=PathStyle.WINDOWS))
    assert effect in [e.describe() for e in analyzer.trace(command, r"C:\work", shell="cmd", env=ENV).effects]


def test_dpath_is_not_modeled():
    analyzer = Analyzer(evidence=MemoryEvidence(FILES, style=PathStyle.WINDOWS))
    assert [e.describe() for e in analyzer.trace(r"dpath C:\x", r"C:\work", shell="cmd").effects
            if e.action.value == "unknown"] == ["unknown unmodeled_command: dpath"]


@pytest.mark.parametrize("command", [
    r"for /f %i in ('rd /s /q C:\Windows') do @echo %i",
    r'for /f "usebackq" %i in (`rd /s /q C:\Windows`) do @echo %i',
], ids=["quoted", "usebackq"])
def test_cmd_for_f_runs_its_command(command):
    assert "file.delete.critical" in {r for r, _ in rules(command, "cmd")}


@pytest.mark.parametrize("command, expected", [
    (r'for /f "usebackq" %i in ("C:\data\old.txt") do @echo %i', [("file.read.outside-workspace", "LOW")]),
    (r"for /f %i in (C:\data\old.txt) do @echo %i", [("file.read.outside-workspace", "LOW")]),
    (r'for /f %i in ("rd /s /q C:\Windows") do @echo %i', []),     # a string: text, not a command
])
def test_cmd_for_f_reads_files_and_strings(command, expected):
    assert rules(command, "cmd") == expected


@pytest.mark.parametrize("command", [
    r"[System.Diagnostics.Process]::Start('cmd', '/c rd /s /q C:\Windows')",
    r"[Diagnostics.Process]::Start('cmd.exe', '/c rd /s /q C:\Windows')",
], ids=["full", "short"])
def test_pwsh_process_start_runs_its_command_line(command):
    assert "file.delete.critical" in {r for r, _ in rules(command, "pwsh")}


@pytest.mark.parametrize("command, rule", [
    ("[Diagnostics.Process]::Start($info)", "execution.code-unavailable"),
    ("[Activator]::CreateInstance([type]'X')", "execution.unknown-name"),
    ("[ScriptBlock]::Create('x')", "execution.unknown-name"),
    ("[Runtime.InteropServices.Marshal]::Copy($a, 0, $p, 1)", "execution.unknown-name"),
], ids=["start-info", "activator", "scriptblock", "marshal"])
def test_pwsh_unmodeled_dotnet_calls_are_reported(command, rule):
    assert rule in {r for r, _ in rules(command, "pwsh")}


def test_pwsh_unmodeled_dotnet_call_names_the_method():
    finding = next(f for f in report("[Activator]::CreateInstance([type]'X')", "pwsh").findings
                   if f.rule == "execution.unknown-name")
    assert finding.data["program"] == "pwsh" and finding.data["api"] == "[Activator]::CreateInstance"


@pytest.mark.parametrize("command", [
    "[Math]::Max(1, 2)", "[IO.Path]::Combine('a', 'b')", "[Convert]::ToBase64String(@())", "[Text.Encoding]::UTF8",
    "[Environment]::GetEnvironmentVariable('X')", "[IO.File]::Exists('a.txt')", "[DateTime]::Now",
    "[System.Text.UTF8Encoding]::new($false)", "[Text.StringBuilder]::new()",
], ids=["math", "path", "convert", "encoding", "getenv", "exists", "now", "utf8", "builder"])
def test_pwsh_harmless_dotnet_calls_are_quiet(command):
    assert rules(command, "pwsh") == []


@pytest.mark.parametrize("command", [
    r"$sb = { Remove-Item -Recurse C:\Windows }; $sb.Invoke()",
    r"{ Remove-Item -Recurse C:\Windows }.InvokeReturnAsIs()",
    r"$sb = { param($p) Remove-Item -Recurse $p }; $sb.Invoke('C:\Windows')",
    r"@(1).ForEach({ Remove-Item -Recurse C:\Windows })",
    r"@('C:\Windows').ForEach({ Remove-Item -Recurse $_ })",
    r"$unknown.Where({ Remove-Item -Recurse C:\Windows })",
], ids=["invoke", "asis", "param", "foreach", "item", "where"])
def test_pwsh_script_block_methods_run_the_block(command):
    assert "file.delete.critical" in {r for r, _ in rules(command, "pwsh")}


@pytest.mark.parametrize("command, api", [
    ("$wc = New-Object Net.WebClient; $wc.DownloadString('http://x/a')", ".DownloadString()"),
    ("$reg.SetValue('x', 1)", ".SetValue()"),
    ("@(1).ForEach('Mystery')", ".Mystery()"),
    ("$sb.Invoke()", ".Invoke()"),          # not a known script block
], ids=["download", "setvalue", "foreach-name", "invoke"])
def test_pwsh_unmodeled_object_methods_are_reported(command, api):
    found = [f for f in report(command, "pwsh").findings if f.rule == "execution.unknown-name"]
    assert [f.data["api"] for f in found] == [api] and found[0].data["program"] == "pwsh"


@pytest.mark.parametrize("command", ["$o.$m()", "$t::Run()"], ids=["member", "static"])
def test_pwsh_methods_chosen_at_run_time_are_unresolved(command):
    assert "execution.unresolved" in {r for r, _ in rules(command, "pwsh")}


@pytest.mark.parametrize("command", [
    "'abc'.Replace('a', 'b').ToUpper().Split(',')", "$h = @{}; $h.Add('k', 1); $h.ContainsKey('k')",
    "$l = [Collections.Generic.List[string]]::new(); $l.Add('x'); $l.Sort()", "(Get-Date).AddDays(1).ToString()",
    "$sb = [Text.StringBuilder]::new(); [void]$sb.AppendLine('x')", "@(1, 2).ForEach('ToString')",
], ids=["text", "hashtable", "list", "date", "builder", "foreach-name"])
def test_pwsh_methods_that_only_compute_are_quiet(command):
    assert rules(command, "pwsh") == []


@pytest.mark.parametrize("command", [
    r"$p = @{Path = 'C:\Windows'; Recurse = $true}; Remove-Item @p",
    r"$p = @{LiteralPath = 'C:\Windows'}; Remove-Item @p -Recurse",
], ids=["path", "literal"])
def test_pwsh_splat_of_a_known_hashtable_binds_its_entries(command):
    assert "file.delete.critical" in {r for r, _ in rules(command, "pwsh")}


@pytest.mark.parametrize("command", [
    r"if ($c) { $p = @{Path = 'C:\Windows'} }; Remove-Item @p -Recurse",
    r"$p = @{Path = 'C:\work\a.txt'}; if ($c) { $p = @{Path = 'C:\Windows'} }; Remove-Item @p -Recurse",
], ids=["unset-else", "other-table"])
def test_pwsh_splat_of_a_variable_with_several_values_runs_each(command):
    found = report(command, "pwsh").findings
    assert [f.data["possible"] for f in found if f.rule == "file.delete.critical"] == [True]


@pytest.mark.parametrize("command", [
    r"function f($x) { return @{A = $x} }; $h1 = f 'C:\Windows'; $h2 = f 'C:\work\a.txt'; Remove-Item $h1.A -Recurse",
    r"function f($x) { @{A = $x} }; $h1 = f 'C:\Windows'; $g = $h1; $h2 = f 'x'; Remove-Item $g.A -Recurse",
    r"foreach ($p in 'C:\Windows', 'x') { $h = @{A = $p}; if (!$k) { $k = $h } }; Remove-Item $k.A -Recurse",
], ids=["function", "alias", "loop"])
def test_pwsh_each_evaluation_of_a_hashtable_literal_makes_a_new_table(command):
    assert "file.delete.critical" in {r for r, _ in rules(command, "pwsh")}


@pytest.mark.parametrize("command, unknown_switches", [
    ("Remove-Item @opts", True),
    (r"$p = @{Path = 'C:\work\a.txt'}; $p.Mystery(); Remove-Item @p", True),     # any entry may have changed
    (r"$p = @{Path = 'C:\work\a.txt'}; $p.Path = $x; Remove-Item @p", False),    # the keys are still known
    (r"$p = @{Path = 'C:\work\a.txt'}; $p['Path'] = $x; Remove-Item @p", False),
    (r"$p = @{Path = 'C:\work\a.txt'}; $q = $p; $q.Remove('Path'); $q.Add('Path', $x); Remove-Item @p", False),
], ids=["unknown", "method", "member", "index", "alias"])
def test_pwsh_splat_of_unknown_or_changed_content_is_unresolved_not_missing(command, unknown_switches):
    found = {r for r, _ in rules(command, "pwsh")}
    assert "file.delete.unresolved" in found and "execution.broken" not in found
    assert ("execution.option-unresolved" in found) is unknown_switches


@pytest.mark.parametrize("command", [
    r"$h = @{p = 'C:\Windows'}; Remove-Item -Recurse $h.p",
    r"$h = @{p = 'C:\Windows'}; Remove-Item -Recurse $h['P']",                 # keys fold case
    r"$h = [ordered]@{p = 'C:\Windows'}; Remove-Item -Recurse $h.p",
    r"$o = [pscustomobject]@{p = 'C:\Windows'}; Remove-Item -Recurse $o.p",
    r"$h = @{}; $h.p = 'C:\Windows'; Remove-Item -Recurse $h.p",
    r"$h = @{}; $h['p'] = 'C:\Windows'; Remove-Item -Recurse $h['p']",
    r"$h = @{}; $h.Add('p', 'C:\Windows'); Remove-Item -Recurse $h.p",
    r"$h = @{p = 'C:\Windows'}; $k = 'p'; Remove-Item -Recurse $h.$k",
    r"$h = @{a = @{b = 'C:\Windows'}}; Remove-Item -Recurse $h.a.b",
    r"$h = @{p = 'C:\Windows'}; foreach ($k in $h.Keys) { Remove-Item -Recurse $h[$k] }",
    r"$h = @{p = 'C:\Windows'}; $h.Values | Remove-Item -Recurse",
    r"$h = @{p = 'C:\work\x'}; $g = $h; $g.p = 'C:\Windows'; Remove-Item -Recurse $h.p",     # one object
    r"function f($t) { $t.p = 'C:\Windows' }; $h = @{p = 'C:\work\x'}; f $h; Remove-Item -Recurse $h.p",
], ids=["member", "index", "ordered", "object", "set", "set-index", "add", "computed", "nested", "keys", "values",
        "alias", "function"])
def test_pwsh_hashtable_values_are_read_back(command):
    assert "file.delete.critical" in {r for r, _ in rules(command, "pwsh")}


def test_pwsh_hashtable_change_in_a_branch_keeps_both_values():
    analyzer = Analyzer(evidence=MemoryEvidence(FILES, style=PathStyle.WINDOWS))
    trace = analyzer.trace(r"$h = @{p = 'C:\work\x'}; if ($c) { $h.p = 'C:\Windows' }; Remove-Item -Recurse $h.p",
                           r"C:\work", shell="pwsh")
    assert [e.describe() for e in trace.effects if e.action.value == "delete"] == [
        "delete C:\\Windows (recursive) [possible]", "delete C:\\work\\x (recursive) [possible]"]


@pytest.mark.parametrize("command, path", [
    (r"$h = @{p = 'C:\Windows'}; $h.Remove('p'); Remove-Item -Recurse $h.p", ""),        # $null
    (r"$h = @{p = 'C:\Windows'}; $h.Clear(); Remove-Item -Recurse $h.p", ""),
    (r"$h = @{p = 'C:\Windows'}; Remove-Item -Recurse $h.q", ""),
    (r"$h = @{}; $h[$x] = 'C:\work\y'; Remove-Item -Recurse $h.q", "<any a value of a hashtable>"),  # $x may be q
], ids=["remove", "clear", "absent", "unknown-key"])
def test_pwsh_hashtable_without_the_key_reads_null(command, path):
    analyzer = Analyzer(evidence=MemoryEvidence(FILES, style=PathStyle.WINDOWS))
    deletes = [e.describe() for e in analyzer.trace(command, r"C:\work", shell="pwsh").effects if e.action.value == "delete"]
    assert any(d.startswith(f"delete {path} (recursive)") for d in deletes), deletes


def test_pwsh_hashtable_keys_past_value_bytes_are_unknown():
    long = "x" * 40000
    command = f"$h = @{{{long}a = 1; {long}b = 2; p = 'C:\\Windows'}}; Remove-Item -Recurse $h.p; $h.Keys | Remove-Item"
    analyzer = Analyzer(evidence=MemoryEvidence(FILES, style=PathStyle.WINDOWS))
    deletes = [e.describe() for e in analyzer.trace(command, r"C:\work", shell="pwsh").effects if e.action.value == "delete"]
    assert deletes[0] == "delete C:\\Windows (recursive)"      # each value is its own variable
    assert deletes[1] == "delete <any the keys of a hashtable>"  # the one holding the keys is widened


def test_pwsh_hashtable_entries_past_the_variable_limit_are_unknown():
    from command_inspector import Limits
    analyzer = Analyzer(AnalyzerConfig(limits=Limits(variables=16)),
                        evidence=MemoryEvidence(FILES, style=PathStyle.WINDOWS))
    command = "$h = @{}; " + "; ".join(f"$h.k{i} = {i}" for i in range(40)) + r"; $h.p = 'C:\Windows'; Remove-Item $h.k0"
    deletes = [e.describe() for e in analyzer.trace(command, r"C:\work", shell="pwsh").effects if e.action.value == "delete"]
    # The entry, or $h itself, was dropped: any value, and nothing of the hidden variables shows.
    assert len(deletes) == 1 and deletes[0].startswith("delete <any ") and "HT:" not in deletes[0] \
        and "\x00" not in deletes[0]


def with_dll(command):
    r"""The rules with a dll in C:\Windows: Get-ChildItem C:\Windows\*.dll finds what the evidence has."""
    files = {**FILES, r"C:\Windows\a.dll": ""}
    analyzer = Analyzer(location(), evidence=MemoryEvidence(files, style=PathStyle.WINDOWS))
    return [(f.rule, f.level.name) for f in analyzer.analyze_report(command, r"C:\work", shell="pwsh", env=ENV).findings]


@pytest.mark.parametrize("command", [
    r"Get-ChildItem C:\Windows\*.dll | Set-Content -Value x",
    r"gci C:\Windows\*.dll | ? { $_.Length -gt 1 } | sort | Add-Content -Value x",
    r"gci C:\Windows | % { $_ } | Set-Content -Value x",
], ids=["set", "filtered-add", "foreach"])
def test_pwsh_items_piped_to_content_cmdlets_name_the_files(command):
    assert any(rule == "file.write.sensitive" for rule, _ in with_dll(command))


def test_pwsh_strings_piped_to_set_content_bind_no_path():
    assert any(rule == "execution.broken" for rule, _ in rules(r"'C:\Windows\a.dll' | Set-Content -Value x", "pwsh"))


@pytest.mark.parametrize("command", [
    r"gci C:\Windows\*.dll | ForEach-Object -MemberName FullName | Remove-Item",
    r"gci C:\Windows\*.dll | % FullName | Remove-Item",
    r"gci C:\Windows\*.dll | ForEach-Object { $_.FullName } | Remove-Item",
    r"gci C:\Windows\*.dll | % Delete",
], ids=["member-name", "positional", "script", "delete"])
def test_pwsh_foreach_member_passes_on_or_deletes_the_items(command):
    assert any(rule == "file.delete.sensitive" for rule, _ in with_dll(command))


@pytest.mark.parametrize("member, expected", [("Name", False), ("MoveTo", True)], ids=["property", "method"])
def test_pwsh_an_unmodeled_member_of_each_object_is_reported(member, expected):
    found = {rule for rule, _ in rules(rf"gci C:\Windows\*.dll | % {member} C:\work\x", "pwsh")}
    assert ("execution.unknown-name" in found) is expected


@pytest.mark.parametrize("command", [
    "try { if ([Environment]::SetEnvironmentVariable('X','Y')) { 1 } } finally { Remove-Item -Recurse C:\\Windows }",
    "if ([Environment]::SetEnvironmentVariable('X','Y')) { 1 }; Remove-Item -Recurse C:\\Windows",
    "Write-Output ([Environment]::SetEnvironmentVariable('X','Y')); Remove-Item -Recurse C:\\Windows",
    "switch ([Environment]::SetEnvironmentVariable('X','Y')) { default { Remove-Item -Recurse C:\\Windows } }",
], ids=["if-in-try", "if", "argument", "switch"])
def test_pwsh_a_void_method_is_null_and_the_script_goes_on(command):
    assert ("file.delete.critical", "BLOCK") in rules(command, "pwsh")


@pytest.mark.parametrize("command, shell", [
    ('start /D C:\\ cmd /c "rd /s /q Windows"', "cmd"),
    ('start /DC:\\ cmd /c "rd /s /q Windows"', "cmd"),
    ('start "t" /D "C:\\" /wait cmd /c "rd /s /q Windows"', "cmd"),
    ("Start-Process cmd -ArgumentList '/c rd /s /q Windows' -WorkingDirectory C:\\", "pwsh"),
], ids=["start", "start-glued", "start-quoted", "start-process"])
def test_a_program_started_in_another_folder_runs_there(command, shell):
    assert ("file.delete.critical", "BLOCK") in rules(command, shell)


def test_start_d_leaves_the_callers_folder():
    assert ("file.delete.critical", "BLOCK") not in rules('start /D C:\\ cmd /c "echo" & rd /s /q Windows', "cmd")


_PROGRAMS = {r"C:\w": None, r"C:\Windows": None, r"C:\Program Files\x.bat": "rd /s /q C:\\Windows\r\n",
             r"C:\w\y.bat": "rd /s /q C:\\Windows\r\n", r"C:\w\z.exe": "binary", r"C:\w\z.bat": "rd /s /q C:\\Windows"}


def _program_rules(command, shell):
    analyzer = Analyzer(evidence=MemoryEvidence(_PROGRAMS, style=PathStyle.WINDOWS))
    return {f.rule for f in analyzer.analyze_report(command, r"C:\w", shell=shell).findings}


@pytest.mark.parametrize("command, shell", [
    (r'cmd /c "C:\Program Files\x.bat"', "cmd"), (r'cmd /c "C:\Program Files\x.bat"', "pwsh"),
    (r'cmd /c "C:\Program Files\x"', "cmd"),
], ids=["cmd", "pwsh", "no-extension"])
def test_cmd_keeps_the_quotes_around_an_executable_file(command, shell):
    assert "file.delete.critical" in _program_rules(command, shell)


def test_cmd_strips_the_quotes_around_what_is_no_file():
    assert _program_rules(r'cmd /c "C:\Other Dir\y.bat"', "cmd") == {"execution.missing"}


@pytest.mark.parametrize("command", ["y", r"C:\w\y", r".\y"], ids=["name", "path", "relative"])
def test_cmd_finds_a_batch_file_by_the_extensions_of_pathext(command):
    assert "file.delete.critical" in _program_rules(command, "cmd")


def test_cmd_runs_the_first_extension_of_pathext_that_exists():
    assert "file.delete.critical" not in _program_rules("z", "cmd")      # z.exe comes before z.bat


@pytest.mark.parametrize("command", [
    r"$X = Resolve-Path C:\Windows\Temp\gone -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force ""$X\*""",
    r"$X = Convert-Path C:\Windows\Temp\gone -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force ""$X\*""",
    r"$X = Join-Path $env:NOT_SET x -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force ""$X\*""",
], ids=["resolve", "convert", "join"])
def test_pwsh_path_cmdlets_output_nothing_for_no_path(command):
    found = returned(command.replace('""', '"'))
    assert any(rule == "file.delete.critical" and r"C:\*" in targets for rule, targets, _ in found)


def test_pwsh_resolve_path_of_an_existing_item():
    found = returned(r'$X = Resolve-Path C:\Windows\Temp\build; Remove-Item -Recurse -Force "$X\*"')
    assert not any(r"C:\*" in targets for _, targets, _ in found)


def test_cmd_set_p_of_empty_input_keeps_the_variable_unset():
    files = {"C:\\work\\t.bat": '@echo off\r\nset /p X=<in.txt\r\nrd /s /q "%X%\\"\r\n'}
    analyzer = Analyzer(location(), evidence=MemoryEvidence(files, style=PathStyle.WINDOWS))
    found = analyzer.analyze_report("t.bat", "C:\\work", shell="cmd", env={}).findings
    assert any(f.rule == "file.delete.critical" and f.data["possible"] and f.data["targets"] == ["C:\\"]
               for f in found)


@pytest.mark.parametrize("runner, expected", [
    ("call s.bat", [r"delete C:\Temp\t (recursive)", r"delete C:\Windows\sub (recursive)"]),
    ("s.bat", [r"delete C:\Temp\t (recursive)", r"delete C:\Windows\sub (recursive)"]),
    ("start /wait s.bat", [r"delete C:\work\sub (recursive)"]),
    ("start s.bat", [r"delete C:\work\sub (recursive)"]),
], ids=["call", "direct", "start-wait", "start"])
def test_a_batch_file_changes_this_cmd_unless_started(runner, expected):
    # call and a plain batch file run in this cmd: their cd and set stay. start opens a new cmd.
    files = {r"C:\work\s.bat": "@echo off\r\ncd C:\\Windows\r\nset T=C:\\Temp\\t\r\n", "C:\\Windows": None}
    deletes = _cmd_deletes(f"{runner}\nrd /s /q %T%\nrd /s /q sub", files)
    assert [d for d in deletes if "%T%" not in d] == expected


@pytest.mark.parametrize("call, expected", [
    ('a.bat "C:\\Program Files"', [r"delete C:\Program Files (recursive)"]),
    ('b.bat "C:\\Program Files"', [r"delete C:\Program Files (recursive)"]),
    ("a.bat x,C:\\Windows", [r"delete C:\w\x (recursive)"]),
    ("a.bat C:\\Program Files", [r"delete C:\Program (recursive)"]),
], ids=["quoted", "tilde", "comma", "unquoted"])
def test_batch_parameters_keep_their_quotes(call, expected):
    # %1 is "C:\Program Files" with its quotes (%~1 without); , ; = and spaces separate parameters.
    files = {r"C:\work\a.bat": "rd /s /q %1\r\n", r"C:\work\b.bat": 'rd /s /q "%~1"\r\n'}
    expected = [e.replace("C:\\w\\", "C:\\work\\") for e in expected]
    assert _cmd_deletes(call, files) == expected
