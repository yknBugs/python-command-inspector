"""Windows programs: text tools, copies, forfiles, installers and repair,
script hosts and code loaders, session queries. Options are /X or -X,
case-insensitive; computed output is unresolved text."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle

FILES = {"C:\\w\\a.txt": "x", "C:\\w\\.env": "TOKEN=ghp_" + "a" * 36}


def rules(line, shell="cmd"):
    tool = Analyzer(evidence=MemoryEvidence(FILES, style=PathStyle.WINDOWS))
    return sorted({f.rule for f in tool.analyze_report(line, "C:\\w", shell=shell).findings})


@pytest.mark.parametrize("line", [
    "findstr /i foo a.txt", "FINDSTR /S /I password *.config", "type a.txt | findstr x", 'find /c "x" a.txt',
    "more a.txt", "sort /r a.txt", "fc a.txt a.txt", "comp a.txt a.txt /m", "echo hi | clip", "chcp 65001",
    "choice /c yn /m Continue", "tree /f", "ver", "xcopy src dst /s /e /i", "robocopy src dst /mir",
    "forfiles /s /m *.tmp", 'forfiles /p . /m *.log /c "cmd /c del @file"', "cl /c a.c", "explorer .",
])
def test_quiet(line):
    assert rules(line) == []


@pytest.mark.parametrize("line, rule", [
    ("findstr password .env", "credentials.read"),
    ("sort a.txt /o C:\\Windows\\x", "file.write.sensitive"),
    ("tree C:\\Users", "file.list.outside-workspace"),
    ("xcopy a.txt C:\\Windows\\ /y", "file.write.critical"),   # into the folder itself
    ("robocopy C:\\Users\\u dst /e", "file.read.outside-workspace"),
    ("robocopy src C:\\Windows /move", "file.write.sensitive"),
    ('forfiles /p C:\\Windows /s /c "cmd /c del @path"', "file.delete.sensitive"),
    ("query user", "system.read"), ("quser", "system.read"), ("getmac", "system.read"),
    ("msiexec /i app.msi /qn", "system.package-install"),
    ("msiexec /x {12345678-1234-1234-1234-123456789012} /quiet", "system.package-uninstall"),
    ("msiexec /uninstall {12345678-1234-1234-1234-123456789012}", "system.package-uninstall"),
    ("dism /online /Remove-Package /PackageName:x", "system.package-uninstall"),
    ("dism /online /Disable-Feature /FeatureName:x", "system.package-change"),
    ("msiexec /i https://example.com/a.msi", "network.request"),
    ("sfc /scannow", "system.package-change"), ("sfc /verifyonly", "system.read"),
    ("dism /online /get-features", "system.read"), ("dism /online /enable-feature /featurename:x", "system.package-install"),
    ("dism /online /cleanup-image /restorehealth", "system.package-change"),
    ("cscript //nologo a.vbs", "execution.code-unavailable"), ("wscript x.js", "execution.code-unavailable"),
    ("regsvr32 /s x.dll", "system.registry-change"), ("regsvr32 /s x.dll", "execution.code-unavailable"),
    ("regsvr32 /s /n /u /i:http://example.com/x.sct scrobj.dll", "network.request"),
    ("rundll32 user32.dll,LockWorkStation", "execution.code-unavailable"),
    ("findstr /bogus x", "execution.unknown-option"),
])
def test_effects(line, rule):
    assert rule in rules(line)


@pytest.mark.parametrize("line", ["findstr foo a.txt", "robocopy src dst /mir", "sort.exe a.txt"])
def test_from_powershell(line):
    assert rules(line, "pwsh") == []


@pytest.mark.parametrize("line", ["task.cmd", "call task.cmd", "cmd /c task.cmd"])
def test_a_batch_file_run_from_cmd_uses_the_windows_models(line):
    files = {"C:\\w\\task.cmd": "taskkill /f /im x.exe\nshutdown /s"}
    tool = Analyzer(evidence=MemoryEvidence(files, style=PathStyle.WINDOWS))
    found = {f.rule for f in tool.analyze_report(line, "C:\\w", shell="cmd").findings}
    assert {"system.power-change", "system.process-termination"} <= found
    assert "execution.unknown-name" not in found
