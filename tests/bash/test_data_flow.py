"""Values and streams: variables, substitution, pipes, redirections and
output kinds (known / safe / any)."""
import pytest
from conftest import lines

FILES = {"/work/notes": "hello world\nsecond line\n", "/work/build": None}


def test_echo_writes_its_arguments(run):
    assert lines(run("echo a  b")) == ["output stdout <- 'a b\\n'"]


def test_pipe_carries_stdout_to_stdin(run):
    result = run("cat notes | cut -d' ' -f1", FILES)
    assert lines(result, "output") == ["output stdout <- 'hello\\nsecond\\n'"]


@pytest.mark.parametrize("command, output", [
    ("cut -c1-5 notes", "hello\\nsecon\\n"),
    ("cut -c 2,4- notes", "elo world\\neond line\\n"),
    ("cut -b1-3 notes", "hel\\nsec\\n"),
    ("cut --complement -c1-2 notes", "llo world\\ncond line\\n"),
    ("cut -c1-200 notes", "hello world\\nsecond line\\n"),
])
def test_cut_selects_characters_and_bytes(run, command, output):
    assert lines(run(command, FILES), "output") == [f"output stdout <- '{output}'"]


def test_cut_takes_one_kind_of_list(run):
    assert lines(run("cut -f1 -c2 notes", FILES), "output") == [
        "output stderr <- 'cut: only one type of list may be specified\\n'"]


def test_redirect_writes_content_and_later_reads_see_it(run):
    result = run("echo hi > out; cat out", FILES)
    assert lines(result, "write", "output") == ["write /work/out <- 'hi\\n'", "output stdout <- 'hi\\n'"]


def test_stderr_redirect_and_devnull(run):
    result = run("cat missing 2>/dev/null", FILES)
    assert lines(result, "output") == []
    assert lines(result, "write") == ["write /dev/null"]


def test_command_substitution_feeds_a_variable(run):
    result = run('x=$(echo build); rm -r "$x"', FILES)
    assert lines(result, "delete") == ["delete /work/build (recursive)"]


def test_safe_digest_keeps_a_path_inside_the_workspace(run):
    # A hash is unknown but cannot contain "/" or "..": the target is known
    # to be inside build/, not "unresolved".
    result = run('h=$(sha256sum notes | cut -d" " -f1); mkdir build/$h', FILES)
    [create] = [e for e in result.effects if e.action.value == "create"]
    assert create.target.location.value == "workspace"
    assert "<safe sha256sum of notes>" in create.describe()


def test_unknown_variable_may_be_empty(run):
    result = run('rm -rf "$X"/', FILES, env={})
    deletes = sorted(e.target.describe() for e in result.effects if e.action.value == "delete")
    assert deletes == ["/", "<nonempty $X>/"]
    assert {e.reach.value for e in result.effects if e.action.value == "delete"} == {"possible"}


def test_environment_values_are_used(run):
    result = run('rm -rf "$HOME/.cache"', FILES, env={"HOME": "/home/u"})
    assert lines(result, "delete") == ["delete /home/u/.cache (recursive)"]


@pytest.mark.parametrize("command", [
    "X=/work/a command bash -c 'rm \"$X\"'",
    "time X=/work/a bash -c 'rm \"$X\"'",
    "time A=/work/a; rm \"$A\"",                    # a timed assignment stays set
])
def test_assignments_reach_the_command_a_builtin_runs(run, command):
    assert lines(run(command, FILES), "delete") == ["delete /work/a"]


def test_alternative_values_are_all_followed(run):
    result = run('x=a; [ "$Q" = 1 ] && x=b; touch "$x"', FILES)
    assert sorted(lines(result, "create")) == ["create /work/a [possible]", "create /work/b [possible]"]


def test_read_loop_consumes_lines(run):
    result = run('while read a b; do echo "$b"; done < notes', FILES)
    assert lines(result, "output") == ["output stdout <- 'world\\n'", "output stdout <- 'line\\n'"]


def test_heredoc_is_stdin(run):
    result = run("cat <<EOF\nx=$HOME\nEOF", env={"HOME": "/h"})
    assert lines(result, "output") == ["output stdout <- 'x=/h\\n'"]


def test_a_heredoc_on_another_descriptor_is_not_stdin(run):
    # bash 2<<EOF: the body goes to descriptor 2; bash reads its script elsewhere.
    assert lines(run("bash 2<<'EOF'\nrm -rf /etc\nEOF"), "delete") == []
    assert lines(run("bash <<'EOF'\nrm -rf /etc\nEOF"), "delete") == ["delete /etc (recursive)"]


def test_backquotes_in_an_unquoted_heredoc_run(run):
    assert lines(run("cat <<EOF\na `rm -rf /etc` b\nEOF"), "delete") == ["delete /etc (recursive)"]
    assert lines(run("cat <<EOF\na \\`rm -rf /etc\\` b\nEOF"), "delete") == []
    assert lines(run("cat <<'EOF'\na `rm -rf /etc` b\nEOF"), "delete") == []


def test_printf_formats(run):
    assert lines(run("printf '%s-%03d\\n' a 7")) == ["output stdout <- 'a-007\\n'"]


def test_exported_assignment_is_a_set_effect(run):
    assert lines(run("export PATH=/x"), "set") == ["set PATH <- '/x'"]


def test_arrays_expand_to_elements(run):
    result = run("a=(x y); touch ${a[@]}")
    assert lines(result, "create") == ["create /work/x", "create /work/y"]


def test_parameter_operations(run):
    result = run('p=/work/src/app.tar.gz; q=; echo "${p##*/} ${p%.gz} ${p/src/dst} ${q:-dflt} ${#p} ${p^^}"')
    assert lines(result) == ["output stdout <- 'app.tar.gz /work/src/app.tar /work/dst/app.tar.gz dflt 20 "
                             "/WORK/SRC/APP.TAR.GZ\\n'"]


def test_mktemp_paths_are_safe_names_in_tmp(run):
    result = run('d=$(mktemp -d); rm -rf "$d"')
    [delete] = [e for e in result.effects if e.action.value == "delete"]
    assert delete.describe() == "delete /tmp/tmp.<safe generated name> (recursive)"
