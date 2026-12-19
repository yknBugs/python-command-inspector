"""BASH_ENV: a non-interactive bash (bash -c, a script, input piped to bash)
first runs the file BASH_ENV names, after $, $(...) and $((...)) expansion.
sh, bash --posix and bash -i do not; a missing or empty name is skipped
without a message."""
import pytest

from conftest import lines

FILES = {"/work/env": "rm -rf /etc/ssh\n", "/work/s.sh": "#!/bin/bash\necho hi\n",
         "/work/p.sh": "#!/bin/sh\necho hi\n", "/etc/ssh": None}


@pytest.mark.parametrize("line", [
    "BASH_ENV=/work/env bash -c 'echo hi'",
    "export BASH_ENV=env; bash -c :",
    "env BASH_ENV=/work/env bash -c :",
    "BASH_ENV=/work/env bash s.sh",
    "BASH_ENV=/work/env bash p.sh",
    "echo : | BASH_ENV=/work/env bash",
], ids=["prefix", "exported", "env", "script", "bash-runs-sh-script", "stdin"])
def test_bash_runs_the_startup_file(run, line):
    assert "delete /etc/ssh (recursive)" in lines(run(line, FILES), "delete")


@pytest.mark.parametrize("line", [
    "BASH_ENV=/work/env sh -c :",
    "BASH_ENV=/work/env bash --posix -c :",
    "BASH_ENV=/work/env bash -o posix -c :",
    "BASH_ENV=/work/env bash -i -c :",
    "BASH_ENV=/work/env; bash -c :",
], ids=["sh", "posix", "o-posix", "interactive", "not-exported"])
def test_other_shells_skip_the_startup_file(run, line):
    assert lines(run(line, FILES), "delete") == []


def test_the_name_is_expanded(run):
    assert lines(run("export BASH_ENV='$(rm -rf /etc)'; bash -c :", FILES), "delete") == ["delete /etc (recursive)"]


@pytest.mark.parametrize("line", ["BASH_ENV=/work/nope bash -c 'echo ok'", "BASH_ENV= bash -c 'echo ok'"],
                         ids=["missing", "empty"])
def test_a_missing_startup_file_is_skipped_quietly(run, line):
    assert lines(run(line, FILES), "output", "unknown") == ["output stdout <- 'ok\\n'"]


def test_an_unknown_startup_file_is_code_unavailable(run):
    assert lines(run("BASH_ENV=$(curl -s x.com) bash -c :", FILES), "unknown") == [
        "unknown code_unavailable: the file BASH_ENV names [possible]"]      # or empty: nothing


def test_variables_set_for_a_wrapped_shell_reach_it(run):
    # env, nice, timeout ... run bash with the variables set before them.
    assert lines(run("X=/etc/ssh env bash -c 'rm -rf $X'", FILES), "delete") == ["delete /etc/ssh (recursive)"]
