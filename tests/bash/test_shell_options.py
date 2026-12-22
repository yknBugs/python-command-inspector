"""Builtins that change how later commands run: shopt and set options, hash
-p, enable -f, compgen and fc. What they change is modeled, or known not to
matter here, or reported: never dropped without a word."""
import pytest

from command_inspector import Analyzer, MemoryEvidence

FILES = {"/work": None, "/work/.env": "TOKEN=x\n", "/work/a": "x", "/work/B": "x", "/tmp/evil": "#!/bin/sh\n:\n"}


def trace(line):
    return Analyzer(evidence=MemoryEvidence(FILES)).trace(line, "/work")


def lines(line, *actions):
    return [e.describe() for e in trace(line).effects if e.action.value in actions]


@pytest.mark.parametrize("line, expected", [
    ("rm -f *", ["delete /work/B", "delete /work/a"]),
    ("shopt -s dotglob; rm -f *", ["delete /work/.env", "delete /work/B", "delete /work/a"]),
    ("shopt -s dotglob; shopt -u dotglob; rm -f *", ["delete /work/B", "delete /work/a"]),
    ("shopt -s nocaseglob; rm -f b*", ["delete /work/B"]),
], ids=["default", "dotglob", "unset", "nocaseglob"])
def test_glob_options_change_what_patterns_match(line, expected):
    assert lines(line, "delete") == expected


def test_nullglob_removes_a_pattern_that_matches_nothing():
    assert lines("shopt -s nullglob; ls *.zz", "execute") == ["execute ls"]


def test_failglob_skips_a_command_whose_pattern_matches_nothing():
    # Bash skips the rest of the line; whether a pattern matches is the evidence's answer, which does
    # not end the shell: what follows is analyzed.
    assert lines("shopt -s failglob; rm -f *.zz; rm -rf /etc", "execute", "delete") == [
        "execute rm -rf /etc", "delete /etc (recursive)"]


def test_globstar_leaves_double_star_unexpanded():
    assert lines("shopt -s globstar; rm -f **/.env", "delete") == ["delete /work/**/.env"]


@pytest.mark.parametrize("line, subject", [
    ("shopt -s lastpipe", "shopt: lastpipe"),
    ("shopt -s $X", "shopt: <unknown option>"),
    ("set -a", "set: -a"),
    ("set -o allexport", "set: -o allexport"),
], ids=["shopt", "shopt-unknown", "set-letter", "set-name"])
def test_unmodeled_options_are_reported(line, subject):
    found = lines(line, "unknown")
    assert len(found) == 1 and found[0].startswith(f"unknown unmodeled_options: {subject}")


@pytest.mark.parametrize("line", ["shopt -s histappend checkwinsize extglob", "set -o vi", "set -x"],
                         ids=["shopt", "set-name", "set-letter"])
def test_options_that_change_nothing_reported_are_quiet(line):
    assert lines(line, "unknown") == []


def test_shopt_o_sets_set_options():
    assert lines("shopt -os errexit; false; rm -rf /etc", "delete") == []


@pytest.mark.parametrize("line, expected", [
    ("hash -p /tmp/evil ls; ls", ["execute /tmp/evil"]),
    ("hash -p /tmp/evil ls; hash -r; ls", ["execute ls"]),
    ("hash -p /tmp/evil ls; hash -d ls; ls", ["execute ls"]),
    ("hash -p /tmp/evil echo; echo hi", []),            # a builtin is found before the hash table
], ids=["path", "forget-all", "forget-one", "builtin"])
def test_hash_p_makes_a_name_run_a_path(line, expected):
    assert lines(line, "execute") == expected


def test_enable_f_loads_code_that_cannot_be_read():
    assert lines("enable -f /tmp/x.so ls; ls", "unknown") == [
        "unknown code_unavailable: enable -f: the shared object /tmp/x.so",
        "unknown unresolved_command: <any builtin ls from a shared object>"]


def test_compgen_runs_its_command():
    assert lines("compgen -C 'rm -rf /etc' x", "delete") == ["delete /etc (recursive)"]


@pytest.mark.parametrize("line, expected", [
    ("fc -s", ["unknown code_unavailable: fc: commands from the history"]),
    ("fc -l", []),
], ids=["runs", "lists"])
def test_fc_runs_history_that_cannot_be_read(line, expected):
    assert lines(line, "unknown") == expected


def deletes_reach(line):
    return [(e.describe().removesuffix(" [possible]"), e.reach.name) for e in trace(line).effects
            if e.action.value == "delete"]


@pytest.mark.parametrize("line, expected", [
    ("set -e; false; rm -rf /etc", []),
    ("set -e; (exit 1); rm -rf /etc", []),
    ("set -e; cat /work/missing; rm -rf /etc", [("delete /etc (recursive)", "POSSIBLE")]),
    ("set -o errexit; grep x /work/missing; rm -rf /etc", [("delete /etc (recursive)", "POSSIBLE")]),
], ids=["false", "subshell-exit", "evidence", "evidence-grep"])
def test_errexit_ends_the_shell_only_on_a_failure_the_command_decides(line, expected):
    # A failure the evidence decides ends the shell possibly, as one not known without evidence.
    assert deletes_reach(line) == expected


@pytest.mark.parametrize("line, expected", [
    (": ${X:?}; rm -rf /etc", [("delete /etc (recursive)", "POSSIBLE")]),
    ("unset X; : ${X:?missing}; rm -rf /etc", []),
    ("set -u; echo $X; rm -rf /etc", [("delete /etc (recursive)", "CERTAIN")]),
], ids=["unknown", "unset", "nounset"])
def test_only_a_variable_unset_by_the_command_ends_the_shell(line, expected):
    # The caller's environment may hold any variable: an unknown one ends the shell possibly at most.
    assert deletes_reach(line) == expected
