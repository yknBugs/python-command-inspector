"""Functions that call themselves: a call on every path never ends
(system.resource-exhaustion); recursion behind a condition is followed
like any call, and stops when it adds nothing new."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle

RULE = "system.resource-exhaustion"


def findings(command, shell="bash"):
    if shell == "bash":
        analyzer, cwd = Analyzer(evidence=MemoryEvidence({"/w": None, "/etc": None})), "/w"
    else:
        analyzer, cwd = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS)), "C:\\w"
    return analyzer.analyze_report(command, cwd, shell=shell).findings


def rules(command, shell="bash"):
    return {f.rule for f in findings(command, shell)}


@pytest.mark.parametrize("command, forks", [
    (":(){ :|:& };:", True),                       # the fork bomb
    ("bomb(){ bomb|bomb& }; bomb", True),
    ("f(){ f & }; f", True), ("f(){ ( f ); }; f", True), ("f(){ echo $(f); }; f", True),
    ("f(){ f; }; f", False),
    ("a(){ b; }; b(){ a; }; a", False),             # through another function
    ("f(){ f || true; }; f", False),                # the left side of || always runs
    ("f(){ echo x; f y$1; }; f", False),            # new arguments each time, still endless
])
def test_a_function_that_always_calls_itself_never_ends(command, forks):
    [finding] = [f for f in findings(command) if f.rule == RULE]
    assert finding.level.name == "HIGH" and finding.data["forks"] is forks
    assert "execution.budget-exceeded" not in rules(command)


@pytest.mark.parametrize("command", [
    'f(){ if [ "$1" -gt 0 ]; then f $(($1-1)); fi; }; f 3',
    'f(){ [ -n "$1" ] && f; }; f x',
    "a(){ b; }; b(){ [ -f x ] && a; }; a",
    "f(){ return; f; }; f",
    "f(){ true && f; }; f",
    "f(){ for i in 1 2; do f; done; }; f",
    "f(){ f; }",                                    # never called
    "f(){ echo hi; }; f",
])
def test_recursion_behind_a_condition_is_not_reported(command):
    assert rules(command) == set()


def test_recursion_with_new_arguments_is_followed():
    assert "file.delete.critical" in rules('f(){ rm -rf "$1"; [ -n "$2" ] && f "$2"; }; f a /etc')


def test_what_follows_the_endless_call_is_still_analyzed():
    assert {RULE, "file.delete.critical"} <= rules(":(){ :|:& };: ; rm -rf /etc")


def test_a_brace_joined_to_the_next_word_is_a_syntax_error_and_nothing_else():
    assert rules(":(){:|:&};:") == {"execution.syntax-error"}


@pytest.mark.parametrize("command", [
    "function f { f | f }; f", "function f { f }; f", "function F { f }; f",     # names ignore case
    "function f { try { f } finally { } }; f", "function f { do { f } while ($false) }; f",
])
def test_powershell_functions_that_always_call_themselves(command):
    [finding] = [f for f in findings(command, "pwsh") if f.rule == RULE]
    assert finding.data["forks"] is False          # a pipeline runs in one process


@pytest.mark.parametrize("command", [
    "function f($n) { if ($n -gt 0) { f ($n - 1) } }; f 3", "function f { return; f }; f",
    "function f { $false && f }; f",
])
def test_powershell_recursion_behind_a_condition_is_not_reported(command):
    assert rules(command, "pwsh") == set()
