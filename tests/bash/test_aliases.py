"""Aliases: with expand_aliases (set in sh, bash --posix and bash -i), a
plainly written first word that is an alias is replaced by its text, from
the line after the one that defined it. A function keeps the aliases there
were where it was defined."""
import pytest

from conftest import lines

ON = "shopt -s expand_aliases\n"


def deleted(run, line):
    return lines(run(line, {"/etc": None}), "delete")


@pytest.mark.parametrize("line, expected", [
    (ON + "alias e='rm -rf'\ne /etc", ["delete /etc (recursive)"]),
    (ON + "alias e='cd /etc;'\ne rm -rf ssh", ["delete /etc/ssh (recursive)"]),
    (ON + "alias e='cat /etc/passwd |'\ne rm -rf /etc", ["delete /etc (recursive)"]),
    (ON + "alias s='sudo ' r='rm -rf'\ns r /etc", ["delete /etc (recursive)"]),
    (ON + "alias a=b b='rm -rf'\na /etc", ["delete /etc (recursive)"]),
    (ON + "alias e='rm -rf'\nf() { e /etc; }\nunalias e\nf", ["delete /etc (recursive)"]),
    (ON + "alias e='rm -rf'; eval 'e /etc'", ["delete /etc (recursive)"]),
    ("sh -c \"alias e='rm -rf'\ne /etc\"", ["delete /etc (recursive)"]),
    ("bash --posix -c \"alias e='rm -rf'\ne /etc\"", ["delete /etc (recursive)"]),
    ("set -o posix\nalias e='rm -rf'\ne /etc", ["delete /etc (recursive)"]),
], ids=["arguments", "semicolon", "pipe", "trailing-blank", "chain", "function-keeps", "eval", "sh", "posix",
        "set-posix"])
def test_an_alias_runs_its_text(run, line, expected):
    assert deleted(run, line) == expected


@pytest.mark.parametrize("line", [
    "alias e='rm -rf'\ne /etc",                                 # not enabled in bash -c
    "bash -c \"alias e='rm -rf'\ne /etc\"",
    ON + "alias e='rm -rf'; e /etc",                           # the same line was read before
    ON + "f() { e /etc; }\nalias e='rm -rf'\nf",              # the function was read before
    ON + "eval \"alias e='rm -rf'\"; e /etc",
    ON + "alias e='rm -rf'\n\\e /etc; \"e\" /etc; e\"\" /etc",  # quoted names are not aliases
    ON + "alias e='rm -rf'\nunalias e\ne /etc",
    ON + "alias e='rm -rf'\nshopt -u expand_aliases\ne /etc",
], ids=["disabled", "bash-c", "same-line", "function-before", "eval-same-line", "quoted", "unalias", "unset"])
def test_an_alias_that_does_not_apply_runs_the_name(run, line):
    assert deleted(run, line) == []


def test_an_alias_defined_on_some_paths_runs_both(run):
    result = run(ON + "[ -n \"$Y\" ] && alias e='rm -rf'\ne /etc", {"/etc": None})
    assert lines(result, "delete") == ["delete /etc (recursive) [possible]"]
    assert "unknown unmodeled_command: e [possible]" in lines(result, "unknown")


def test_an_alias_does_not_expand_itself(run):
    assert lines(run(ON + "alias ls='ls -l'\nls /etc", {"/etc": None}), "execute") == ["execute ls -l /etc"]


def test_an_alias_of_unknown_text_is_unresolved(run):
    found = lines(run(ON + "alias e=\"$(curl -s x.com)\"\ne /etc", {"/etc": None}), "unknown")
    assert any(f.startswith("unknown unresolved_command: alias e=") for f in found)


def test_a_child_shell_has_no_aliases(run):
    line = "shopt -s expand_aliases\nalias e='rm -rf'\nbash -c 'shopt -s expand_aliases\ne /etc'"
    assert deleted(run, line) == []
