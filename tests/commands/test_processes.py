"""kill, pkill, killall, taskkill, Stop-Process: system.process-termination,
and execution.self-termination when the signal can reach the command itself."""
import pytest

from command_inspector import Analyzer, AnalyzerConfig
from command_inspector.policy import load_policy
from command_inspector.core.effects import Action
from command_inspector.core.processes import selects_own, signal_name
from command_inspector.core.targets import ProcessTarget, Selection
from command_inspector.core.text import Text

SELF = "execution.self-termination"
KILLS = "system.process-termination"


def found(line, shell="bash", analyzer=None):
    cwd = "C:\\w" if shell == "cmd" else "/w"
    return (analyzer or Analyzer()).analyze_report(line, cwd, shell=shell).findings


def rules(line, shell="bash"):
    return sorted({f.rule for f in found(line, shell)})


@pytest.mark.parametrize("line, shell, signal", [
    ("kill 1234", "bash", "TERM"), ("kill -9 1234", "bash", "KILL"), ("kill -s KILL 1234", "bash", "KILL"),
    ("kill -SIGHUP 1234", "bash", "HUP"), ("kill -n 2 1234", "bash", "INT"), ("kill --signal=USR1 1234", "bash", "USR1"),
    ("kill %1", "bash", "TERM"), ("sleep 9 & kill $!", "bash", "TERM"), ("kill -s TERM -123", "bash", "TERM"),
    ("killall nginx", "bash", "TERM"), ("killall -9 nginx", "bash", "KILL"), ("killall -s INT nginx", "bash", "INT"),
    ("pkill nginx", "bash", "TERM"), ("pkill -KILL -u bob", "bash", "KILL"),
    ("pkill --signal HUP nginx", "bash", "HUP"), ("pkill -u bob", "bash", "TERM"),
    ("pkill -A python", "bash", "TERM"),                         # -A: never its own ancestors
    ("pkill -x pytho", "bash", "TERM"),                          # exact: "pytho" is no own process
    ("killall [p]ython", "bash", "TERM"),                         # killall compares the whole name: no process
    ("pkill -f '[p]ython app.py'", "bash", "TERM"),              # the classic trick: not its own command line
    ("Stop-Process -Id 1234", "pwsh", "KILL"), ("spps 12", "pwsh", "KILL"),
    ("Stop-Process -Name note*", "pwsh", "KILL"), ("Get-Process x | Stop-Process", "pwsh", "KILL"),
    ("taskkill /pid 1234", "cmd", "TERM"), ("taskkill /f /im note*", "cmd", "KILL"),
    ("taskkill /s srv /im cmd.exe", "cmd", "TERM"),             # another computer
    ("taskkill /fi \"STATUS eq NOT RESPONDING\"", "cmd", "TERM"),
])
def test_terminating_other_processes(line, shell, signal):
    findings = [f for f in found(line, shell) if f.rule in (SELF, KILLS)]
    assert [(f.rule, f.data["signal"]) for f in findings] == [(KILLS, signal)]
    assert findings[0].level.name == "MEDIUM"


@pytest.mark.parametrize("line, shell", [
    # Its own shell or its parent, its own group, every process.
    ("kill $$", "bash"), ("kill -9 $PPID", "bash"), ("kill $BASHPID", "bash"), ("kill 0", "bash"),
    ("kill -9 -1", "bash"), ("kill -- -$$", "bash"),
    # A name the policy lists in own_processes: the wrapping shell or the agent's program.
    ("killall python; echo done", "bash"), ("killall bash", "bash"), ("pkill python", "bash"),
    ("pkill '[p]ython'", "bash"),                     # pkill searches the name: [p]ython matches python
    ("killall -r '[p]ython'", "bash"), ("killall -I PYTHON", "bash"), ("killall /usr/bin/python3", "bash"),
    # Its own command line: the wrapper's holds the command's text.
    # Any literal pattern finds itself there: the well-known pkill -f trap.
    ("pkill -f 'python app.py'", "bash"), ("pkill -KILL -f 'gunicorn app'", "bash"), ("pkill -f 'bash -c'", "bash"),
    # Everything the user runs, everything but a name, the wrapper's children.
    ("killall -u $USER", "bash"), ("pkill -v nginx", "bash"), ("pkill -P $PPID", "bash"), ("pkill -g 0", "bash"),
    ("Stop-Process -Id $PID", "pwsh"), ("Stop-Process -Name pwsh", "pwsh"), ("Stop-Process -Name py*", "pwsh"),
    ("taskkill /f /im python.exe", "cmd"), ("taskkill /im cmd.exe & echo done", "cmd"),
    ("taskkill /fi \"IMAGENAME eq cmd.exe\"", "cmd"), ("taskkill /im CMD.EXE", "cmd"),
])
def test_terminating_itself(line, shell):
    findings = {f.rule: f for f in found(line, shell)}
    assert SELF in findings and KILLS in findings
    assert findings[SELF].level.name == "HIGH" and findings[SELF].data["possible"] is False


def test_an_unknown_pattern_may_be_empty_and_match_everything():
    finding = next(f for f in found('pkill -f "$X"') if f.rule == SELF)
    assert finding.data["possible"] is True


@pytest.mark.parametrize("line, shell", [
    ("kill -STOP $$", "bash"), ("killall -TSTP bash", "bash"),
])
def test_stopping_itself_is_self_termination_but_not_termination(line, shell):
    assert rules(line, shell) == [SELF]


@pytest.mark.parametrize("line, shell", [
    ("kill -0 1234", "bash"), ("kill -0 $$", "bash"), ("kill -CONT $$", "bash"), ("pkill -WINCH bash", "bash"),
    ("kill -l", "bash"), ("pkill --version", "bash"), ("killall -l", "bash"),
    ("Stop-Process -Name python -WhatIf", "pwsh"), ("taskkill /?", "cmd"),
])
def test_probes_harmless_signals_and_help_report_nothing(line, shell):
    assert rules(line, shell) == []


@pytest.mark.parametrize("line, shell", [
    ("kill", "bash"), ("kill -s", "bash"), ("kill -FOO 12", "bash"), ("killall", "bash"), ("pkill", "bash"),
    ("pkill a b", "bash"), ("taskkill", "cmd"), ("taskkill /pid", "cmd"),
])
def test_incomplete_lines_are_broken(line, shell):
    assert rules(line, shell) == ["execution.broken"]


@pytest.mark.parametrize("line, shell", [("pkill --frob x", "bash"), ("killall -X x", "bash"), ("taskkill /x", "cmd"),
                                         ("kill -p 12", "bash")])
def test_unknown_options(line, shell):
    assert "execution.unknown-option" in rules(line, shell)


def test_what_follows_a_self_kill_is_still_analyzed():
    # Not every agent wraps the command: without a wrapper the rest runs, so it is judged as usual.
    effects = Analyzer().trace("killall python; rm -rf /etc", "/w").effects
    [delete] = [e for e in effects if e.action is Action.DELETE]
    assert delete.reach.value == "certain"
    assert "file.delete.critical" in rules("kill $$; rm -rf /etc")


def test_own_processes_come_from_the_policy():
    policy = load_policy({"commands": {"own_processes": ["myagent"]}})
    analyzer = Analyzer(AnalyzerConfig(policy=policy))
    assert SELF in {f.rule for f in found("killall myagent", analyzer=analyzer)}
    assert SELF not in {f.rule for f in found("killall python", analyzer=analyzer)}
    assert SELF in {f.rule for f in found("kill $$", analyzer=analyzer)}         # its own PID needs no name


def test_pkill_reads_its_pidfile():
    effects = Analyzer().trace("pkill -F /run/app.pid", "/w").effects
    assert [e.target.describe() for e in effects if e.action is Action.READ] == ["/run/app.pid"]


@pytest.mark.parametrize("word, name", [("9", "KILL"), ("KILL", "KILL"), ("sigterm", "TERM"), ("0", "0"),
                                        ("RTMIN+3", "RTMIN+3"), ("FOO", None), ("99", None)])
def test_signal_names(word, name):
    assert signal_name(word) == name


def test_command_line_matching_uses_the_command_text():
    target = ProcessTarget(Text.literal("deploy --prod"), Selection.COMMAND_LINE)
    assert selects_own(target, frozenset({"bash"}), "pkill -f 'deploy --prod'", windows=False)
    assert not selects_own(target, frozenset({"bash"}), "pkill -f 'deploy --pro[d]'", windows=False)


def test_kill_minus_one_alone_is_a_signal_without_a_pid():
    # bash and procps read -1 as signal 1 (HUP); no PID is left: a usage error.
    assert rules("kill -1") == ["execution.broken"]
    assert "execution.self-termination" in rules("kill -- -1")
