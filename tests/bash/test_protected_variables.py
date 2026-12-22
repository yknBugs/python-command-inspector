"""Variables Bash protects keep their value; the policy lists them."""
from conftest import lines

import pytest

from command_inspector import Analyzer, AnalyzerConfig, MemoryEvidence
from command_inspector.policy import PolicyError, load_policy

FILES = {"/work/a.txt": "A"}


def test_assignment_to_a_readonly_variable_fails_and_the_rest_is_analyzed(run):
    # Non-interactive Bash exits there; only exit, exec and ${X:?} of an unset X end the shell in the
    # analysis: the assignment fails, the old value stays, and what follows is analyzed.
    result = run("UID=0; echo $UID", env={"UID": "1000"})
    assert lines(result, "output") == ["output stderr <- 'UID: readonly variable\\n'", "output stdout <- '1000\\n'"]
    result = run("UID=0 || echo handled; echo after", env={"UID": "1000"})
    assert lines(result, "output")[1:] == ["output stdout <- 'handled\\n'", "output stdout <- 'after\\n'"]


def test_prefix_assignment_to_a_readonly_variable_skips_the_command(run):
    result = run("UID=0 rm a.txt && echo ran; echo next", FILES)
    assert lines(result, "delete") == []
    assert lines(result, "output")[-1] == "output stdout <- 'next\\n'"


def test_unset_and_declare_cannot_change_it(run):
    result = run("unset PPID; declare PPID=5; echo $PPID", env={"PPID": "42"})
    assert lines(result, "output")[-1] == "output stdout <- '42\\n'"


def test_bash_home_is_an_ordinary_variable(run):
    result = run('HOME=build; rm -rf "$HOME"', env={"HOME": "/home/user"})
    assert lines(result, "delete") == ["delete /work/build (recursive)"]


def test_the_list_is_configurable():
    policy = load_policy({"variables": {"bash": {"extend_readonly": ["PROJECT_ROOT"]}}})
    analyzer = Analyzer(AnalyzerConfig(policy=policy), evidence=MemoryEvidence(FILES))
    result = analyzer.trace('PROJECT_ROOT=/; rm -rf "$PROJECT_ROOT"/x', "/work", env={"PROJECT_ROOT": "/work"})
    assert lines(result, "delete") == ["delete /work/x (recursive)"]    # rejected: the old value stays


def test_pwsh_list_is_case_insensitive_and_from_the_source():
    pwsh = load_policy().variables["pwsh"]
    assert pwsh.is_readonly("home") and pwsh.is_readonly("HOME") and not pwsh.is_constant("Home")
    assert pwsh.is_constant("pid") and pwsh.is_readonly("True")
    assert not pwsh.is_readonly("null")          # assigning to $null discards the value
    assert not load_policy().variables["bash"].is_readonly("uid")


@pytest.mark.parametrize("overlay", [
    {"variables": {"bash": {"readonly": ["not a name"]}}},
    {"variables": {"pwsh": {"from_environment_windows": ["HOME"]}}},
    {"variables": {"bash": {"read_only": ["X"]}}},
])
def test_invalid_entries_are_rejected(overlay):
    with pytest.raises(PolicyError):
        load_policy(overlay)


@pytest.mark.parametrize("command", [
    'readonly i=/etc; ((i=0)); rm -rf "$i"',
    'readonly i=/etc; for ((i=0;i<3;i++)); do :; done; rm -rf "$i"',
    'readonly i=/etc; while ((i=0)); do :; done; rm -rf "$i"',
])
def test_arithmetic_cannot_change_a_readonly_variable(run, command):
    # Bash reports "i: readonly variable", the expression fails, and i keeps its value.
    assert lines(run(command, FILES), "delete") == ["delete /etc (recursive)"]


@pytest.mark.parametrize("command", [
    'x=/etc; case $k in a) readonly x;; esac; export x=/work/cache; rm -rf "$x"',
    'x=/etc; case $k in a) readonly x;; esac; declare x=/work/cache; rm -rf "$x"',
    'x=/etc; case $k in a) readonly x;; esac; x=/work/cache; rm -rf "$x"',
])
def test_a_possibly_readonly_variable_may_keep_its_old_value(run, command):
    deletes = lines(run(command, FILES), "delete")
    assert any(line.startswith("delete /etc") for line in deletes)
    assert any(line.startswith("delete /work/cache") for line in deletes)


def test_an_arithmetic_write_to_an_exported_variable_changes_the_environment(run):
    assert lines(run("for ((PATH=0;0;)); do :; done", FILES), "set") == ["set PATH <- '0'"]



@pytest.mark.parametrize("change", ["read X <<< /work/safe", "printf -v X /work/safe", "for X in /work/safe; do :; done",
                                    "mapfile -t X <<< /work/safe"], ids=["read", "printf", "for", "mapfile"])
def test_builtins_cannot_change_a_variable_made_readonly(change, run):
    # Each fails with "X: readonly variable"; X keeps "/".
    result = run(f'X=/; readonly X; {change}; rm -rf "$X"')
    assert lines(result, "delete") == ["delete / (recursive)"]


def test_a_variable_that_may_be_readonly_keeps_both_values(run):
    result = run('X=/; [ -n "$A" ] && readonly X; read X <<< /work/safe; rm -rf "$X"')
    assert "delete / (recursive)" in [line.replace(" [possible]", "") for line in lines(result, "delete")]
