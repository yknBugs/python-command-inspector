"""Code a command reads from a file or its input is analyzed, one effort lower."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.evidence import Effort, Evidence, Stat, FileKind
from command_inspector.core.limits import Limits
from command_inspector.core.paths import PathStyle, parse_absolute

POSIX = {
    "/w/code.txt": "rm -rf /etc\n",
    "/w/run.sh": "#!/bin/sh\nrm -rf /etc\n",
    "/w/env.sh": "#!/usr/bin/env bash\nrm -rf /etc\n",
    "/w/tool.py": "#!/usr/bin/env python3\nprint(1)\n",
    "/w/chain.sh": "bash code.txt\n",
    "/w/args.sh": 'rm -rf "$1"\n',
    "/etc/passwd": "x",
}
EXECUTABLE = frozenset({"/w/run.sh", "/w/env.sh", "/w/tool.py"})
WINDOWS = {
    r"C:\w\x.bat": "@echo off\r\nrd /s /q C:\\Windows\r\n",
    r"C:\w\args.bat": "@echo off\r\nrd /s /q %~1\r\nexit /b 0\r\nrd /s /q C:\\Users\r\n",
    r"C:\w\chain.bat": "call x.bat\r\n",
    r"C:\w\x.ps1": "Remove-Item -Recurse -Force C:\\Windows",
    r"C:\w\param.ps1": "param([string]$Target, [switch]$Force)\nRemove-Item $Target -Recurse\n",
    r"C:\w\bound.ps1": "[CmdletBinding()]\nparam(\n  [Parameter(Mandatory)][string[]]$Commands\n)\n"
                       "$Commands | ForEach-Object { Write-Output $_ }\n",
    r"C:\Windows\notepad.exe": b"MZ",
}


def rules(command, shell="bash", effort=Effort.FULL):
    windows = shell != "bash"
    evidence = MemoryEvidence(WINDOWS, style=PathStyle.WINDOWS) if windows \
        else MemoryEvidence(POSIX, executables=EXECUTABLE)
    report = Analyzer(evidence=evidence).analyze_report(command, r"C:\w" if windows else "/w", shell=shell,
                                                        effort=effort)
    return {f.rule for f in report.findings}


@pytest.mark.parametrize("command", [
    "cat code.txt | bash", "bash code.txt", "sh < code.txt", "bash -s < code.txt", "source code.txt",
    ". code.txt", "./run.sh", "./env.sh", "bash args.sh /etc", "sh -c 'rm -rf /etc'",
    "echo 'rm -rf /etc' | sh", "X=/etc bash -c 'rm -rf $X'",
])
def test_bash_reads_the_code_it_runs(command):
    assert "file.delete.critical" in rules(command)


@pytest.mark.parametrize("command, shell", [
    ("x.bat", "cmd"), ("call x.bat", "cmd"), (r".\x.bat", "cmd"), (r"args.bat C:\Windows", "cmd"),
    ("start x.bat", "cmd"), ("powershell -ExecutionPolicy Bypass -File x.ps1", "cmd"),
    (r"& .\x.ps1", "pwsh"), (r". .\x.ps1", "pwsh"), (r".\x.bat", "pwsh"), ("powershell -File x.ps1", "pwsh"),
])
def test_windows_scripts_are_read(command, shell):
    assert "file.delete.critical" in rules(command, shell)


def test_exit_b_ends_the_batch_file_only():
    # args.bat stops at exit /b; the line after it does not run.
    assert "file.delete.sensitive" in rules(r"args.bat C:\Windows", "cmd")
    found = Analyzer(evidence=MemoryEvidence(WINDOWS, style=PathStyle.WINDOWS)).analyze_report(
        r"args.bat C:\Windows", r"C:\w", shell="cmd")
    targets = {t for f in found.findings for t in f.data.get("targets", [])}
    assert r"C:\Users" not in targets


@pytest.mark.parametrize("command, shell", [
    ("bash chain.sh", "bash"),      # chain.sh is read at Full; code.txt it runs would need a second level
    ("chain.bat", "cmd"),
])
def test_one_level_of_content_per_effort(command, shell):
    found = rules(command, shell)
    assert "file.delete.critical" not in found
    assert "execution.code-unavailable" in found


@pytest.mark.parametrize("command, shell", [
    ("bash code.txt", "bash"), ("cat code.txt | bash", "bash"), ("x.bat", "cmd"), (r".\x.ps1", "pwsh"),
])
def test_partial_effort_reads_no_code(command, shell):
    found = rules(command, shell, Effort.PARTIAL)
    assert "file.delete.critical" not in found
    assert "execution.code-unavailable" in found


def test_a_script_for_another_interpreter_is_unreadable_code():
    assert rules("./tool.py") == {"execution.code-unavailable"}


def test_a_script_that_is_not_executable_does_not_run():
    evidence = MemoryEvidence(POSIX)            # no mode bits
    found = {f.rule for f in Analyzer(evidence=evidence).analyze_report("./run.sh", "/w").findings}
    assert found == {"execution.not-executable"}


def test_findings_from_a_file_point_at_the_command_that_runs_it():
    evidence = MemoryEvidence({"/w/f.txt": "echo one\necho two\n$((\n"})
    report = Analyzer(evidence=evidence).analyze_report("echo start; bash f.txt", "/w")
    [syntax] = [f for f in report.findings if f.rule == "execution.syntax-error"]
    assert syntax.data["span"] == [12, 22]         # "bash f.txt"


def test_partial_evidence_gives_no_byte_sizes():
    path = parse_absolute("/w/code.txt", PathStyle.POSIX)
    source = MemoryEvidence(POSIX)
    full, partial = Evidence(source, Effort.FULL, Limits()), Evidence(source, Effort.PARTIAL, Limits())
    assert isinstance(full.stat(path), Stat) and full.stat(path).size is not None
    assert partial.stat(path) == Stat(FileKind.FILE, None, partial.stat(path).executable)
    with full.lowered():
        assert full.effort is Effort.PARTIAL and full.stat(path).size is None
    assert full.effort is Effort.FULL


def test_the_number_of_paths_asked_about_is_bounded():
    source = MemoryEvidence(POSIX)
    evidence = Evidence(source, Effort.FULL, Limits(evidence_paths=2))
    a, b, c = (parse_absolute(p, PathStyle.POSIX) for p in ("/w/code.txt", "/w/run.sh", "/w/env.sh"))
    assert isinstance(evidence.stat(a), Stat) and isinstance(evidence.read(b), str)
    assert evidence.stat(c).name == "BUDGET"
    assert isinstance(evidence.stat(a), Stat)          # a path already asked about stays answered


@pytest.mark.parametrize("command, shell", [
    ("bash nope.sh", "bash"), ("source nope.sh", "bash"), (". ./nope.sh", "bash"),
    ("powershell -File nope.ps1", "pwsh"), ("powershell -File nope.ps1", "cmd"),
])
def test_a_missing_script_is_execution_missing(command, shell):
    assert "execution.missing" in rules(command, shell)


def test_a_script_this_command_wrote_is_not_judged_missing():
    assert "execution.missing" not in rules("echo 'echo hi' > new.sh; bash new.sh")


def test_the_binary_check_reads_only_the_first_bytes():
    reads = []

    class Counting(MemoryEvidence):
        def read(self, path, style, limit):
            reads.append(path)
            return super().read(path, style, limit)

    big = b"\x7fELF" + b"\x00" * (Limits().file_bytes * 2)      # larger than a whole read allows
    evidence = Counting({"/w/big": big, "/w/mach": b"\xcf\xfa\xed\xfe" + b"x" * 64},
                        executables=frozenset({"/w/big", "/w/mach"}))
    for command in ("./big", "./mach"):
        report = Analyzer(evidence=evidence).analyze_report(command, "/w")
        assert [(f.rule, f.data["possible"]) for f in report.findings] == [("execution.unknown-binary", False)]
    assert reads == []


@pytest.mark.parametrize("command", [
    r"& .\param.ps1 -Target C:\Windows", r"& .\param.ps1 C:\Windows", r"& .\param.ps1 -Tar C:\Windows",
    r". .\param.ps1 -Target C:\Windows", r"& .\param.ps1 -Force C:\Windows",       # a [switch] takes no value
])
def test_a_scripts_param_block_binds_the_callers_arguments(command):
    assert "file.delete.critical" in rules(command, "pwsh")


def test_a_script_with_a_param_block_and_an_array_argument_runs():
    command = r"& .\bound.ps1 -Commands @('gamemode creative', 'give Steve minecraft:diamond_sword')"
    assert rules(command, "pwsh") == set()
