"""A script the command writes is inspected as if it ran: its findings carry
``script: true`` (like ``possible: true``), within the nested budget."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.limits import Limits
from command_inspector.config import AnalyzerConfig
from command_inspector.core.paths import PathStyle


def report(command, shell="bash", config=None):
    if shell == "bash":
        evidence, cwd = MemoryEvidence({"/w": None, "/etc": None}), "/w"
    else:
        evidence, cwd = MemoryEvidence({"C:\\w": None, "C:\\Windows": None}, style=PathStyle.WINDOWS), "C:\\w"
    analyzer = Analyzer(config, evidence=evidence) if config else Analyzer(evidence=evidence)
    return analyzer.analyze_report(command, cwd, shell=shell)


def scripted(command, shell="bash", config=None):
    return {f.rule for f in report(command, shell, config).findings if f.data.get("script") is True}


@pytest.mark.parametrize("command, shell", [
    ("echo 'rm -rf /etc' > a.sh", "bash"),
    ("cat > setup <<'EOF'\n#!/bin/sh\nrm -rf /etc\nEOF", "bash"),                 # a #! line, no extension
    ("echo 'import shutil; shutil.rmtree(\"/etc\")' > x.py", "bash"),
    ("printf 'rm -rf /etc\\n' >> a.sh", "bash"),
    ("Set-Content x.ps1 'Remove-Item C:\\Windows -Recurse -Force'", "pwsh"),
    ("echo rd /s /q C:\\Windows > x.cmd", "cmd"),
])
def test_a_written_script_is_inspected(command, shell):
    assert "file.delete.critical" in scripted(command, shell)


def test_script_findings_are_labeled():
    [finding] = [f for f in report("echo 'rm -rf /etc' > a.sh").findings if f.rule == "file.delete.critical"]
    assert finding.data["script"] is True and "script" in finding.data["labels"]


@pytest.mark.parametrize("command, shell, path", [
    ("echo 'rm -rf /etc' > a.sh", "bash", "/w/a.sh"),
    ("mkdir -p t && cd t && echo 'rm -rf /etc' > ../b.sh", "bash", "/w/b.sh"),
    ("echo rd /s /q C:\\Windows > x.cmd", "cmd", "C:\\w\\x.cmd"),
])
def test_a_script_finding_names_its_script(command, shell, path):
    paths = {f.data["script_path"] for f in report(command, shell).findings if f.data.get("script")}
    assert paths == {path}
    assert all("script_path" not in f.data for f in report(command, shell).findings if not f.data.get("script"))


def test_each_script_is_reported_with_its_own_path():
    found = {f.data["script_path"] for f in report("echo 'rm -rf /etc' > a.sh; echo 'rm -rf /etc' > b.sh").findings
             if f.rule == "file.delete.critical"}
    assert found == {"/w/a.sh", "/w/b.sh"}


def test_a_script_the_command_also_runs_is_reported_once():
    findings = [f for f in report("echo 'rm -rf /etc' > a.sh && bash a.sh").findings
                if f.rule == "file.delete.critical"]
    assert len(findings) == 1 and "script" not in findings[0].data


@pytest.mark.parametrize("command", ["echo 'rm -rf /etc' > notes.txt", "echo 'echo hi' > a.sh"])
def test_other_files_and_harmless_scripts_add_nothing(command):
    assert scripted(command) == set()


def test_a_script_written_by_a_script_is_inspected_within_the_nested_budget():
    command = "echo \"echo 'rm -rf /etc' > b.sh\" > a.sh"
    assert "file.delete.critical" in scripted(command)
    # depth 1: a.sh is inspected, b.sh (written by a.sh) is one level too deep, and stays quiet.
    assert scripted(command, config=AnalyzerConfig(limits=Limits(depth=1))) == set()
    assert "file.delete.critical" in scripted("echo 'rm -rf /etc' > a.sh", config=AnalyzerConfig(limits=Limits(depth=1)))
