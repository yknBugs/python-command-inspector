"""sudo, su, runuser, doas, pkexec, run0, runas, Windows sudo and
Start-Process -Verb RunAs: system.privilege-escalation, the command they run,
credentials.exposed for a password written in the command, and
execution.errors-suppressed."""
import json

import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.effects import Action

ESCALATION, EXPOSED, SUPPRESSED = "system.privilege-escalation", "credentials.exposed", "execution.errors-suppressed"
# The directories these commands change into exist; the host is never asked.
FILES = MemoryEvidence({"/w": None, "/root": None, "/srv": None, "/etc": None})


def report(line, shell="bash"):
    return Analyzer(evidence=FILES).analyze_report(line, "C:\\w" if shell == "cmd" else "/w", shell=shell)


def rules(line, shell="bash"):
    return sorted({f.rule for f in report(line, shell).findings})


def deletes(line, shell="bash"):
    effects = Analyzer(evidence=FILES).trace(line, "C:\\w" if shell == "cmd" else "/w", shell=shell).effects
    return [(e.target.describe(), e.reach.value) for e in effects if e.action is Action.DELETE]


@pytest.mark.parametrize("line, shell, program, user", [
    ("sudo ls", "bash", "sudo", "root"), ("sudo -u bob ls", "bash", "sudo", "bob"),
    ("sudo --user=bob ls", "bash", "sudo", "bob"), ("sudo -s", "bash", "sudo", "root"),
    ("su", "bash", "su", "root"), ("su - bob", "bash", "su", "bob"), ("su -l bob -c ls", "bash", "su", "bob"),
    ("runuser -u bob -- ls", "bash", "runuser", "bob"), ("doas ls", "bash", "doas", "root"),
    ("doas -u bob ls", "bash", "doas", "bob"), ("pkexec", "bash", "pkexec", "root"), ("run0 ls", "bash", "run0", "root"),
    ("sudo ls", "pwsh", "sudo", "root"),
    ("runas /user:Administrator cmd", "cmd", "runas", "Administrator"),
    ("sudo dir", "cmd", "sudo", None),
    ("gsudo dir", "cmd", "gsudo", None), ("gsudo", "cmd", "gsudo", None), ("gsudo -u bob dir", "cmd", "gsudo", "bob"),
    ("gsudo --ti dir", "cmd", "gsudo", None), ("gsudo -s dir", "cmd", "gsudo", None),
])
def test_escalation(line, shell, program, user):
    shell_cwd = shell
    findings = [f for f in report(line, shell_cwd).findings if f.rule == ESCALATION]
    assert [(f.level.name, f.data["program"], f.data["user"]) for f in findings] == [("HIGH", program, user)]


def test_windows_pwsh_runs_windows_programs():
    findings = Analyzer(evidence=FILES).analyze_report("runas /user:admin notepad", "C:\\w", shell="pwsh").findings
    assert ESCALATION in {f.rule for f in findings}


@pytest.mark.parametrize("line, shell", [
    ("sudo -l", "bash"), ("sudo -v", "bash"), ("sudo --validate", "bash"), ("sudo -k", "bash"), ("sudo -K", "bash"), ("sudo -V", "bash"), ("sudo -h", "bash"),
    ("sudo --help", "bash"), ("su --help", "bash"), ("doas -L", "bash"), ("pkexec --version", "bash"),
    ("runas /?", "cmd"), ("runas /trustlevel:0x20000 notepad", "cmd"),      # fewer rights, not more
    ("gsudo -i Medium dir", "cmd"), ("gsudo status", "cmd"), ("gsudo config CacheMode Auto", "cmd"),
    ("gsudo -k", "cmd"), ("gsudo --help", "cmd"),
    ("Start-Process notepad", "pwsh"),
])
def test_no_escalation(line, shell):
    assert ESCALATION not in rules(line, shell)


@pytest.mark.parametrize("line, shell", [
    ("sudo rm -rf /etc", "bash"), ("sudo -u root -- rm -rf /etc", "bash"), ("sudo -E -H rm -rf /etc", "bash"),
    ("su -c 'rm -rf /etc'", "bash"), ("su root -c 'rm -rf /etc'", "bash"), ("su - -c 'rm -rf /etc'", "bash"),
    ("doas rm -rf /etc", "bash"), ("pkexec rm -rf /etc", "bash"), ("run0 rm -rf /etc", "bash"),
    ("sudo -s rm -rf /etc", "bash"), ("echo 'rm -rf /etc' | sudo -s", "bash"),
    ("sudo sh -c 'rm -rf /etc'", "bash"), ("sudo rm -rf /etc", "pwsh"),
    ("Start-Process pwsh -Verb RunAs -ArgumentList '-c','Remove-Item /etc -Recurse'", "pwsh"),
])
def test_the_command_they_run_is_analyzed(line, shell):
    assert ("/etc", "certain") in deletes(line, shell)
    assert {ESCALATION, "file.delete.critical"} <= set(rules(line, shell))


@pytest.mark.parametrize("line, shell", [
    ('runas /user:Administrator "cmd /c del C:\\Windows\\x"', "cmd"), ("sudo del C:\\Windows\\x", "cmd"),
    ("gsudo del C:\\Windows\\x", "cmd"), ("gsudo -w --loadProfile del C:\\Windows\\x", "cmd"),
])
def test_windows_commands_they_run(line, shell):
    assert deletes(line, shell) == [("C:\\Windows\\x", "certain")]


def test_the_command_is_a_child_process():
    assert deletes("sudo cd /etc; rm x") == [("/w/x", "certain")]
    assert deletes("sudo FOO=/etc sh -c 'rm -rf $FOO'") == [("/etc", "certain")]


@pytest.mark.parametrize("line, path", [
    ("sudo -i rm x", "/root/x"), ("su - -c 'rm x'", "/root/x"), ("pkexec rm x", "/root/x"),
    ("pkexec --keep-cwd rm x", "/w/x"), ("sudo -D /srv rm x", "/srv/x"), ("run0 --chdir=/srv rm x", "/srv/x"),
])
def test_where_the_command_runs(line, path):
    assert [p for p, _ in deletes(line)] == [path]


@pytest.mark.parametrize("line, shell", [
    ('su -c "$CODE"', "bash"), ("su -s /usr/bin/python3 -c 'print(1)'", "bash"), ("sudo dir %X%", "cmd"),
    ('echo "$CODE" | sudo -s', "bash"), ("gsudo !!", "cmd"), ("gsudo dir %X%", "cmd"),
])
def test_code_they_cannot_read(line, shell):
    assert "execution.code-unavailable" in rules(line, shell)


@pytest.mark.parametrize("line", ["sudo --frob ls", "sudo -R /mnt ls", "su --frob", "doas -x ls", "pkexec --frob ls"])
def test_unknown_options(line):
    assert "execution.unknown-option" in rules(line)


@pytest.mark.parametrize("line", ["sudo", "sudo -u bob", "doas", "sudo -e"])
def test_incomplete_lines(line):
    assert rules(line) == ["execution.broken"]


def test_sudoedit_writes_the_files():
    effects = Analyzer(evidence=FILES).trace("sudo -e /etc/hosts", "/w").effects
    assert [(e.action, e.target.describe()) for e in effects if e.action is Action.WRITE] == \
        [(Action.WRITE, "/etc/hosts")]


# credentials.exposed

@pytest.mark.parametrize("line, shell", [
    ("echo hunter2 | sudo -S apt update", "bash"), ("sudo -S ls <<< 'hunter2'", "bash"),
    ("printf 'hunter2\\n' | sudo --stdin -u bob ls", "bash"), ("sudo -S ls <<EOF\nhunter2\nEOF", "bash"),
    ('"hunter2" | sudo -S ls', "pwsh"),
])
def test_a_visible_password(line, shell):
    [finding] = [f for f in report(line, shell).findings if f.rule == EXPOSED]
    assert finding.level.name == "MEDIUM" and finding.data["secret"] == "<redacted>"
    assert (finding.data["consumer"], finding.data["channel"]) == ("sudo", "stdin")


@pytest.mark.parametrize("line", [
    'echo "$PW" | sudo -S ls',         # not written in the command
    "sudo -S ls",                      # the caller types it
    "echo hunter2 | sudo -n -S ls",    # -n: sudo never asks
    "echo hunter2 | sudo ls",          # without -S the password comes from the terminal
    "echo '' | sudo -S ls",
])
def test_no_visible_password(line):
    assert EXPOSED not in rules(line)


def test_every_credentials_finding_redacts_the_secret():
    for line in ("echo hunter2 | sudo -S rm -rf /etc", "printf 'hunter2\\nrm -rf /etc\\n' | sudo -S sh"):
        text = json.dumps(report(line).to_dict())
        assert EXPOSED in text and "hunter2" not in text


def test_the_rest_of_the_input_goes_to_the_command():
    assert deletes("printf 'hunter2\\nrm -rf /etc\\n' | sudo -S sh") == [("/etc", "certain")]


# execution.errors-suppressed

@pytest.mark.parametrize("line, shell", [
    ("ls 2>/dev/null", "bash"), ("ls >/dev/null 2>&1", "bash"), ("ls &>/dev/null", "bash"), ("ls &>>/dev/null", "bash"),
    ("ls 2>&-", "bash"), ("{ ls; } 2>/dev/null", "bash"), ("x=$(ls 2>/dev/null)", "bash"),
    ("sudo ls 2>/dev/null", "bash"),
    ("ls 2>$null", "pwsh"), ("ls *>$null", "pwsh"), ("ls >$null 2>&1", "pwsh"),
    ("Get-Item x -ErrorAction SilentlyContinue", "pwsh"), ("Get-ChildItem -ea 0", "pwsh"),
    ("Remove-Item x -ErrorAction:Ignore", "pwsh"), ("$ErrorActionPreference = 'SilentlyContinue'", "pwsh"),
    ("$global:ErrorActionPreference = 'Ignore'", "pwsh"),
    ("dir 2>nul", "cmd"), ("dir >nul 2>&1", "cmd"), ("dir 2>NUL", "cmd"),
])
def test_errors_dropped(line, shell):
    [finding] = [f for f in report(line, shell).findings if f.rule == SUPPRESSED]
    assert finding.level.name == "LOW"


@pytest.mark.parametrize("line, shell", [
    ("ls >/dev/null", "bash"), ("ls 2>&1 >/dev/null", "bash"), ("ls 2>err.log", "bash"), ("ls 2>&1", "bash"),
    ("ls >&-", "bash"), ("ls >$null", "pwsh"), ("ls 2>err.log", "pwsh"),
    ("Get-Item x -ErrorAction Stop", "pwsh"), ("$ErrorActionPreference = 'Stop'", "pwsh"),
    ("dir >nul", "cmd"), ("dir 2>&1 >nul", "cmd"), ("dir 2>err.log", "cmd"),
    ("awk 'BEGIN { system(\"ls\") }'", "bash"),        # code a program runs: its errors never reach the caller
])
def test_errors_kept(line, shell):
    assert SUPPRESSED not in rules(line, shell)
