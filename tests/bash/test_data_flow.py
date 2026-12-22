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


def test_read_write_redirect_reads_and_opens_for_writing_without_truncating(run):
    assert lines(run("exec 3<>notes", FILES)) == ["read /work/notes", "append /work/notes <- ''"]
    assert lines(run("cat <>notes", FILES), "output") == ["output stdout <- 'hello world\\nsecond line\\n'"]


def test_read_write_redirect_creates_a_missing_file(run):
    # Unlike <, <> does not fail on a missing file: what follows runs.
    assert lines(run("cat <>new.txt && rm notes", FILES), "append", "delete") == [
        "append /work/new.txt <- ''", "delete /work/notes"]


def test_a_descriptor_variable_gets_the_new_descriptor_number(run):
    assert lines(run("exec {a}>x {b}>y; echo $a $b", FILES), "output") == ["output stdout <- '10 11\\n'"]
    # The redirection opens a new descriptor: standard output stays where it was.
    assert lines(run("exec {fd}>out; echo hi", FILES), "output") == ["output stdout <- 'hi\\n'"]


def test_a_duplicated_descriptor_from_a_variable_is_not_a_file(run):
    result = run("exec {fd}>out; echo hi >&$fd; exec {fd}>&-", FILES)
    assert lines(result, "write") == ["write /work/out <- ''"]


def test_exec_with_only_redirections_sends_later_output_to_the_file(run):
    # bash writes at once: the script exec filled is read back by the next command.
    result = run("exec > /work/s.sh; echo 'rm -rf /'; bash /work/s.sh", FILES)
    assert lines(result, "write", "append")[:2] == ["write /work/s.sh <- ''", "append /work/s.sh <- 'rm -rf /\\n'"]
    assert "delete / (recursive)" in lines(result, "delete")


def test_exec_through_command_or_builtin_also_lasts_for_the_shell(run):
    for line in ("command exec > /work/s.sh; echo 'rm -rf /'; bash /work/s.sh",
                 "builtin exec > /work/s.sh; echo 'rm -rf /'; bash /work/s.sh"):
        assert "delete / (recursive)" in lines(run(line, FILES), "delete")


@pytest.mark.parametrize("line, expected", [
    ('x=/etc; echo "${x/"#"/work}"', "'/etc\\n'"),            # a quoted # is a character, not an anchor
    ("x=a#b; echo \"${x/\\#/-}\"", "'a-b\\n'"),
    ("x=/etc; echo \"${x/#\\/e/E}\"", "'Etc\\n'"),
    ("x=abc; echo ${x/'b'/-}", "'a-c\\n'"),                    # single quotes in a pattern are removed
    ("x=abc; echo ${x/'*'/-}", "'abc\\n'"),                    # and make it literal
    ("x=a%b; echo ${x/'%'/-}", "'a-b\\n'"),
], ids=["quoted-hash", "escaped-hash", "anchor", "single-quoted", "quoted-star", "quoted-percent"])
def test_quotes_in_a_replace_pattern(run, line, expected):
    assert lines(run(line), "output") == [f"output stdout <- {expected}"]


@pytest.mark.parametrize("line, expected", [
    ("exec 3>out; echo hi >&3; cat out", ["write /work/out <- ''", "append /work/out <- 'hi\\n'",
                                          "output stdout <- 'hi\\n'"]),
    ("exec {fd}>out; echo hi >&$fd; cat out", ["write /work/out <- ''", "append /work/out <- 'hi\\n'",
                                               "output stdout <- 'hi\\n'"]),
    ("exec >>log; echo a; echo b", ["append /work/log <- ''", "append /work/log <- 'a\\n'",
                                     "append /work/log <- 'b\\n'"]),
    ("f(){ exec >log; }; f; echo in", ["write /work/log <- ''", "append /work/log <- 'in\\n'"]),
    ("(exec >log; echo in); echo out", ["write /work/log <- ''", "append /work/log <- 'in\\n'",
                                        "output stdout <- 'out\\n'"]),
    ("exec >&-; echo gone", []),
])
def test_exec_redirections_last_for_the_shell_or_subshell(run, line, expected):
    assert lines(run(line), "write", "append", "output") == expected


def test_exec_redirections_leave_pipes_and_substitutions_their_own_output(run):
    result = run("exec >log; x=$(echo cap); echo $x | cat")
    assert lines(result, "append") == ["append /work/log <- 'cap\\n'"]


def test_exec_on_some_paths_only_writes_possibly(run):
    result = run('if [ -n "$X" ]; then exec >s.sh; fi; echo "rm -rf /"')
    assert lines(result, "write", "append") == ["write /work/s.sh <- '' [possible]",
                                                 "append /work/s.sh <- 'rm -rf /\\n' [possible]"]


@pytest.mark.parametrize("command, output", [
    ("X=abcabc; echo ${X//b/Z} ${X/b*/Z} ${X//[ac]/-} ${X//?b/_}", "aZcaZc aZ -b--b- _c_c"),
    ("X=abc; echo ${X/#a/Q} ${X/%c/Q} ${X/#*/Q} ${X/#/Q} ${X/%/Q} ${X/#b/Q}", "Qbc abQ Q Qabc abcQ abc"),
    ("X=abcb; echo ${X/%b*/Q}", "aQ"),
    ("X=a.b.c; echo ${X#*.} ${X##*.} ${X%.*} ${X%%.*} ${X#zz}", "b.c c a.b a a.b.c"),
])
def test_pattern_replacement_and_trimming_match_bash(run, command, output):
    assert lines(run(command), "output") == [f"output stdout <- '{output}\\n'"]


@pytest.mark.parametrize("line, expected", [
    ("f() { rm -rf $X; }; X=/etc f", ["delete /etc (recursive)"]),
    ("X=/etc eval 'rm -rf $X'", ["delete /etc (recursive)"]),
    ("unset X; X=/etc :; rm -rf \"${X:-safe}\"", ["delete /work/safe (recursive)"]),
], ids=["function", "eval", "gone-after"])
def test_assignments_before_a_builtin_or_function_last_while_it_runs(run, line, expected):
    assert lines(run(line), "delete") == expected


@pytest.mark.parametrize("expression, expected", [
    ("18446744073709551615", "-1"), ("9223372036854775808", "-9223372036854775808"),
    ("11111111111111111111 % 1000", "-505"), ("11111111111111111111 / 7", "-1047947566085491500"),
    ("-7 / 2", "-3"), ("-7 % 2", "-1"), ("7 % -2", "1"), ("1" * 5000 + " % 1000", "607"),
], ids=["max", "min", "mod", "div", "neg-div", "neg-mod", "mod-neg", "long"])
def test_arithmetic_wraps_and_divides_as_bash(run, expression, expected):
    assert lines(run(f"echo $(({expression}))"), "output") == [f"output stdout <- '{expected}\\n'"]


@pytest.mark.parametrize("command", ["while read l; do rm -rf \"$l\"; done <<< /etc",
                                     "if read l; then rm -rf \"$l\"; fi <<< /etc"], ids=["while", "if"])
def test_a_here_string_after_a_compound_command_is_its_input(run, command):
    assert "delete /etc (recursive)" in lines(run(command))


@pytest.mark.parametrize("command", ["{ read l; rm -rf \"$l\"; } <<< /etc", "( read l; rm -rf \"$l\" ) <<< /etc",
                                     "{ read l; rm -rf \"$l\"; } <<<\"/etc\" 2>/dev/null"],
                         ids=["group", "subshell", "glued"])
def test_a_here_string_after_a_group_is_its_input(run, command):
    result = run(command)
    assert "delete /etc (recursive)" in lines(result) and not result.diagnostics


def test_a_process_substitution_is_a_pipe_not_a_file(run):
    # <(cmd) names /dev/fd/N: a descriptor of the command, read without touching any folder.
    result = run("diff <(echo a) <(echo b)")
    reads = [e for e in result.effects if e.action.value == "read"]
    assert reads and all(type(e.target).__name__ == "DeviceTarget" for e in reads)
    assert lines(run('bash <(echo "rm -rf /etc")'), "delete") == ["delete /etc (recursive)"]


@pytest.mark.parametrize("command, expected", [
    ("bash /opt/app/clean.sh", "delete /opt/app/cache (recursive)"),
    ("bash clean.sh", "delete /work/cache (recursive)"),
    ("bash -c 'rm -rf \"$0\"/x' /srv", "delete /srv/x (recursive)"),
    ("source /opt/app/clean.sh", "delete /work/cache (recursive)"),
], ids=["path", "relative", "dash-c-name", "source"])
def test_dollar_zero_is_the_script_as_named(run, command, expected):
    # A sourced file keeps the caller's $0 (bash): dirname bash is ".".
    script = 'rm -rf "$(dirname "$0")/cache"\n'
    files = {"/work": None, "/opt/app/clean.sh": script, "/work/clean.sh": script}
    assert lines(run(command, files), "delete") == [expected]
