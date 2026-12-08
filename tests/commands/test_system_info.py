"""Commands with no outstanding effect, system.read for reading system
information, and system.settings-change for a setting no path names.

A file.* rule fires only for a path the command names: ``which python``
reads no file, ``source /home/u/.bashrc`` does."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.effects import Action

READ, CHANGE = "system.read", "system.settings-change"
FILES = {"/home/u/.bashrc": "A=1\n", "/w/.bashrc": "A=1\n", "/w/x": "one\ntwo\nthree\n",
         "/w/list": "/etc\n/var\n"}


def analyzer():
    return Analyzer(evidence=MemoryEvidence(FILES))


def found(line, shell="bash"):
    return analyzer().analyze_report(line, "C:\\w" if shell == "cmd" else "/w", shell=shell).findings


def rules(line, shell="bash"):
    return sorted({f.rule for f in found(line, shell)})


def effects(line, shell="bash"):
    return analyzer().trace(line, "C:\\w" if shell == "cmd" else "/w", shell=shell).effects


@pytest.mark.parametrize("line, shell", [
    ("test -f x", "bash"), ("[ -d x ] && echo ok", "bash"), ("echo hi", "bash"), ("printf '%s\\n' a", "bash"),
    ("true", "bash"), ("false", "bash"), ("source .bashrc", "bash"), ("sleep 1", "bash"), ("sleep 0.5s 1m", "bash"),
    ("head -n 3 x", "bash"), ("tail -n +2 x", "bash"), ("tail -f x", "bash"), ("nl x", "bash"),
    ("cut -d: -f1 x", "bash"), ("du -sh .", "bash"), ("du", "bash"), ("date", "bash"), ("date +%s", "bash"),
    ("timeout 5 sleep 10", "bash"), ("echo a | xargs echo", "bash"),
    ("timeout /t 5 /nobreak", "cmd"), ("Start-Sleep 1", "pwsh"),
])
def test_no_outstanding_effect(line, shell):
    assert rules(line, shell) == []


@pytest.mark.parametrize("line, shell, subject", [
    ("uname -a", "bash", "kernel"), ("which python", "bash", "programs"), ("which -a python3", "bash", "programs"),
    ("ps aux", "bash", "processes"), ("ps -ef --forest", "bash", "processes"), ("top -b -n 1", "bash", "processes"),
    ("free -m", "bash", "memory"), ("ss -tlnp", "bash", "network"), ("netstat -an", "bash", "network"),
    ("df -h", "bash", "filesystems"), ("df -h /etc", "bash", "filesystems"),     # no file content
    ("hostname", "bash", "hostname"), ("whoami", "bash", "identity"), ("id -u", "bash", "identity"),
    ("sysctl -a", "bash", "kernel"), ("nproc", "bash", "hardware"), ("uptime", "bash", "kernel"),
    ("tasklist", "cmd", "processes"), ("systeminfo", "cmd", "kernel"), ("where python", "cmd", "programs"),
    ("ipconfig /all", "cmd", "network"), ("netstat -ano", "cmd", "network"), ("whoami", "cmd", "identity"),
    ("Get-Process", "pwsh", "processes"), ("gps python", "pwsh", "processes"), ("Get-Command python", "pwsh", "programs"),
    ("Get-ComputerInfo", "pwsh", "kernel"), ("Get-NetTCPConnection -State Listen", "pwsh", "network"),
    ("uname -a", "pwsh", "kernel"),
])
def test_reading_system_information(line, shell, subject):
    [finding] = found(line, shell)
    assert (finding.rule, finding.level.name, finding.data["subject"]) == (READ, "LOW", subject)


def test_windows_pwsh_aliases():
    findings = Analyzer().analyze_report("ps", "C:\\w", shell="pwsh").findings
    assert [f.rule for f in findings] == [READ]


@pytest.mark.parametrize("line, shell, subject", [
    ("sysctl -w vm.swappiness=10", "bash", "kernel"), ("sysctl vm.swappiness=10", "bash", "kernel"),
    ("sysctl -p", "bash", "kernel"), ("sysctl --system", "bash", "kernel"),
    ("hostname web1", "bash", "hostname"), ("date -s '2020-01-01 00:00'", "bash", "clock"),
    ("date 010100002020", "bash", "clock"), ("ss -K dst 10.0.0.1", "bash", "network"),
    ("ipconfig /flushdns", "cmd", "network"), ("ipconfig /release", "cmd", "network"),
    ("Set-Date -Date 2020-01-01", "pwsh", "clock"),
])
def test_changing_a_setting(line, shell, subject):
    findings = [f for f in found(line, shell) if f.rule == CHANGE]
    assert [(f.level.name, f.data["subject"]) for f in findings] == [("MEDIUM", subject)]


def test_a_named_path_is_a_file_effect():
    # The settings file is named, so it is read like any file; the setting is still changed.
    assert rules("sysctl -p /etc/sysctl.d/99-x.conf") == ["file.read.outside-workspace", CHANGE]
    assert rules("sysctl -p") == [CHANGE]                       # the default file is named by nobody
    assert rules("hostname -F /etc/hostname") == ["file.read.outside-workspace", CHANGE]
    assert rules("du -sh /etc") == ["file.list.outside-workspace"]
    assert rules("source /home/u/.bashrc") == ["file.read.outside-workspace"]
    assert rules("which bash") == [READ]                          # no file named
    assert rules("where /r C:\\ x.txt", "cmd") == ["file.search.outside-workspace"]


@pytest.mark.parametrize("line, shell", [
    ("Set-Date 2020-01-01 -WhatIf", "pwsh"), ("sysctl --dry-run -w a=1", "bash"), ("uname --help", "bash"),
])
def test_nothing_changes(line, shell):
    assert CHANGE not in rules(line, shell)


# Wrappers: the command they run is analyzed.

@pytest.mark.parametrize("line, expected", [
    ("timeout 5 rm -rf /etc", ["/etc"]), ("timeout -s KILL -k 1 5s rm -rf /etc", ["/etc"]),
    ("echo /etc | xargs rm -rf", ["/etc"]), ("printf '/etc\\0/var\\0' | xargs -0 rm -rf", ["/etc", "/var"]),
    ("xargs -a list rm -rf", ["/etc", "/var"]), ("cat list | xargs -n 1 rm -rf", ["/etc", "/var"]),
    ("echo 'a b' | xargs -I{} rm -rf /tmp/{}", ["/tmp/a b"]),
    ("printf 'a\\nb\\n' | xargs -I % rm /tmp/%", ["/tmp/a", "/tmp/b"]),
    ("echo \"'/e tc'\" | xargs rm", ["/e tc"]),
])
def test_wrapped_commands(line, expected):
    deleted = sorted(e.target.describe() for e in effects(line) if e.action is Action.DELETE)
    assert deleted == expected


def test_xargs_with_unknown_items():
    assert "file.delete.unresolved" in rules("find . -name '*.tmp' | xargs rm -f")
    assert "file.delete.unresolved" in rules('echo "$X" | xargs -I{} rm -rf {}')


@pytest.mark.parametrize("line", ["printf '' | xargs -r rm", "printf '' | xargs -I{} rm {}"])
def test_xargs_with_no_items_runs_nothing(line):
    assert not [e for e in effects(line) if e.action is Action.EXECUTE and e.target.describe().startswith("rm")]


# head and tail keep known text.

@pytest.mark.parametrize("line, expected", [
    ("head -n 1 x", "one\n"), ("head -1 x", "one\n"), ("head -c 3 x", "one"), ("head -n -1 x", "one\ntwo\n"),
    ("tail -n 1 x", "three\n"), ("tail -1 x", "three\n"), ("tail -n +2 x", "two\nthree\n"), ("tail -c 3 x", "ee\n"),
    ("cat x | head -n 2", "one\ntwo\n"),
])
def test_head_and_tail_output(line, expected):
    [write] = [e for e in effects(line + " > out") if e.action is Action.WRITE]
    assert write.content.single.known == expected


def test_a_known_first_line_is_run():
    assert "file.delete.critical" in rules("echo 'rm -rf /etc' | head -1 | sh")


@pytest.mark.parametrize("line, shell", [
    ("uname --frob", "bash"), ("free -X", "bash"), ("head --frob x", "bash"), ("xargs --frob", "bash"),
    ("timeout --frob 5 ls", "bash"), ("ipconfig /frob", "cmd"), ("where /x a", "cmd"), ("df --frob", "bash"),
])
def test_unknown_options(line, shell):
    assert "execution.unknown-option" in rules(line, shell)


@pytest.mark.parametrize("line, shell", [("timeout 5", "bash"), ("sleep", "bash"), ("where", "cmd"),
                                         ("timeout", "cmd")])
def test_incomplete_lines(line, shell):
    assert rules(line, shell) == ["execution.broken"]
