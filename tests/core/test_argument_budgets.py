"""One syntax node can hold any number of arguments, so the step and node
budgets do not bound a single command. Effects, arguments per command and
tracked file changes have budgets of their own; past them the analysis
reports budget_exceeded and anything may have changed, and stays fast."""
import time

import pytest

from command_inspector import Analyzer, AnalyzerConfig, Limits, MemoryEvidence
from command_inspector.core.effects import Action
from command_inspector.core.targets import UnknownReason


def analyze(line, shell="bash", limits=None):
    analyzer = Analyzer(AnalyzerConfig(limits=limits or Limits()), evidence=MemoryEvidence({}))
    cwd = "C:\\w" if shell == "cmd" else "/w"
    started = time.perf_counter()
    trace = analyzer.trace(line, cwd, shell=shell)
    report = analyzer.analyze_report(line, cwd, shell=shell)
    return trace, report, time.perf_counter() - started


def budget(trace):
    return [e for e in trace.effects if e.action is Action.UNKNOWN
            and e.target.reason is UnknownReason.BUDGET_EXCEEDED]


@pytest.mark.parametrize("line, shell", [
    ("rm -rf " + " ".join(f"f{i}" for i in range(20000)) + "; rm -rf /etc", "bash"),
    ("Remove-Item " + ",".join(f"/w/f{i}" for i in range(20000)) + "; Remove-Item -Recurse /etc", "pwsh"),
    ("del " + " ".join(f"f{i}" for i in range(20000)) + " & rd /s /q C:\\Windows", "cmd"),
], ids=["bash", "pwsh", "cmd"])        # the lines themselves are too long for a test id (see conftest)
def test_too_many_arguments_is_analyzed_in_part_and_what_follows_is(line, shell):
    trace, report, seconds = analyze(line, shell)
    assert budget(trace) and seconds < 10
    assert "file.delete.critical" in {f.rule for f in report.findings}


def test_the_argument_budget_is_configurable():
    # Over the budget: the first quarter and the last quarter of it are analyzed.
    trace, _, _ = analyze("rm a b c d", limits=Limits(arguments=3))
    assert budget(trace) and [e.target.describe() for e in trace.effects if e.action is Action.DELETE] == ["/w/a", "/w/d"]


@pytest.mark.parametrize("line, shell", [
    ("rm -rf " + " ".join(["/etc"] * 8192), "bash"),
    ("rd /s /q " + " ".join(["C:\\Windows"] * 8192), "cmd"),
    ("Remove-Item -Recurse " + ",".join(["/etc"] * 8192), "pwsh"),
], ids=["bash", "cmd", "pwsh"])
def test_repeated_arguments_count_once(line, shell):
    trace, report, seconds = analyze(line, shell)
    assert not budget(trace) and seconds < 10
    assert "file.delete.critical" in {f.rule for f in report.findings}


@pytest.mark.parametrize("line, shell", [
    ("rm -rf " + " ".join(f"f{i}" for i in range(500)) + " /etc", "bash"),
    ("rd /s /q " + " ".join(f"f{i}" for i in range(500)) + " C:\\Windows", "cmd"),
    ("Remove-Item -Recurse " + ",".join([f"f{i}" for i in range(500)] + ["/etc"]), "pwsh"),
], ids=["bash", "cmd", "pwsh"])
def test_the_last_of_too_many_arguments_is_analyzed(line, shell):
    trace, report, seconds = analyze(line, shell, limits=Limits(arguments=64))
    assert budget(trace) and seconds < 10
    assert "file.delete.critical" in {f.rule for f in report.findings}


def test_the_effect_budget_stops_the_analysis():
    trace, _, _ = analyze("rm a b c d e f", limits=Limits(effects=4))
    assert budget(trace)


def test_many_commands_stay_fast():
    _, report, seconds = analyze("".join(f"rm /etc/f{i};" for i in range(3200)))
    assert seconds < 10 and "file.delete.sensitive" in {f.rule for f in report.findings}


def test_tracked_changes_past_the_budget_mean_anything_may_have_changed():
    # Past file_changes, a file written earlier is no longer known: its content is not run.
    line = "echo 'rm -rf /etc' > s.sh; rm a b c; sh s.sh"
    assert "file.delete.critical" in {f.rule for f in Analyzer(evidence=MemoryEvidence({})).analyze_report(
        line, "/w").findings}
    trace, report, _ = analyze(line, limits=Limits(file_changes=2))
    # Only the written script itself (script: true) still shows what it would do.
    assert "file.delete.critical" not in {f.rule for f in report.findings if not f.data.get("script")}


@pytest.mark.parametrize("shell, line", [
    ("pwsh", '$x = "' + "-".join(f"$(f{i})" for i in range(40)) + '"; echo $x'),
    ("bash", 'x="' + "-".join(f"$(f{i})" for i in range(40)) + '"; echo $x'),
])
def test_a_value_of_many_unknown_pieces_stays_fast(shell, line):
    # Each piece may be empty; splitting them all would double the work per piece.
    _, _, seconds = analyze(line, shell)
    assert seconds < 5
