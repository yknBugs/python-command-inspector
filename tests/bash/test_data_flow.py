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


SUBSTITUTED = {"/work": None, "/work/list": "/etc\n", "/work/cmd": "rm -rf /usr\n"}


@pytest.mark.parametrize("command, expected", [
    ('rm -rf "$(< list)"', ["delete /etc (recursive)"]),
    ("x=$( <list ); rm -rf $x", ["delete /etc (recursive)"]),
    ("rm -rf $(0< list)", ["delete /etc (recursive)"]),
    ("rm -rf `< list`", ["delete /etc (recursive)"]),
    ('f=list; rm -rf "$(< $f)"', ["delete /etc (recursive)"]),
    ('eval "$(< cmd)"', ["delete /usr (recursive)"]),
], ids=["quoted", "spaces", "fd-zero", "backquotes", "variable", "eval"])
def test_a_substitution_of_one_input_redirection_is_the_file_content(run, command, expected):
    assert lines(run(command, SUBSTITUTED), "delete") == expected


@pytest.mark.parametrize("body", ["< list 2>/dev/null", "< list; echo -n", "< list >/dev/null", "1< list"],
                         ids=["second-redirect", "more-commands", "output-redirect", "other-fd"])
def test_anything_more_than_one_input_redirection_outputs_nothing(run, body):
    # bash copies the file only for exactly "< file" (or "0< file"): otherwise a command with no name runs.
    result = run(f'x=$({body}); echo "[$x]"', SUBSTITUTED)
    assert lines(result, "output") == ["output stdout <- '[]\\n'"]
    assert "read /work/list" in lines(result, "read")


def test_a_command_of_redirections_only_opens_its_files(run):
    assert lines(run("< list; > out", SUBSTITUTED), "read", "write") == ["read /work/list", "write /work/out <- ''"]
    assert not [e for e in run("< list", SUBSTITUTED).effects if e.action.value == "unknown"]


@pytest.mark.parametrize("expansion, output", [
    ("${v:1:2}", "bc"), ("${v: -1}", "f"), ("${v:(-2)}", "ef"), ("${v:2}", "cdef"), ("${v:1:-1}", "bcde"),
    ("${v:1: -2}", "bcd"), ("${v::2}", "ab"), ("${v:2:0}", ""), ("${v:10}", ""), ("${v: -9}", ""),
    ("${v:i}", "cdef"), ("${v:(i>1?2:0):1}", "c"), ("${v:-1}", "abcdef"),
], ids=["offset-length", "from-end", "parenthesized", "offset", "end-from-end", "spaced-end", "no-offset",
        "zero-length", "past-end", "before-start", "variable", "ternary", "default-not-substring"])
def test_a_substring_of_a_value(run, expansion, output):
    # Checked against bash 5. ${v:-1} is the default operator, not an offset of -1.
    result = run(f'v=abcdef; i=2; echo "{expansion}"')
    assert lines(result, "output") == [f"output stdout <- '{output}\\n'"]


@pytest.mark.parametrize("expansion, output", [
    ('"${@:2}"', "b c d"), ('"${@:2:2}"', "b c"), ('"${@: -1}"', "d"), ('"${@: -5}"', "bash a b c d"),
    ('"${@:9}"', ""), ('"${*:3}"', "c:d"), ('"${arr[@]:1}"', "y z w"), ('"${arr[@]: -2:1}"', "z"),
    ('"${arr:1}"', ""), ('"${arr[1]:0:1}"', "y"),
], ids=["args", "args-length", "last-arg", "reaches-zero", "past-end", "joined", "array", "array-from-end",
        "first-element", "element"])
def test_a_slice_of_the_arguments_or_an_array(run, expansion, output):
    # Elements, not characters: ${@:0} is $0 (bash here), and a negative offset counts $0 too.
    result = run(f"set -- a b c d; arr=(x y z w); IFS=:; echo {expansion}")
    assert lines(result, "output") == [f"output stdout <- '{output}\\n'"]


def test_a_substring_names_the_files_it_selects(run):
    assert lines(run('v=/etc/passwd; rm -rf "/${v:1:3}"'), "delete") == ["delete /etc (recursive)"]
    assert lines(run('set -- a /etc; rm -rf "${@:2}"'), "delete") == ["delete /etc (recursive)"]
    assert lines(run('rm -rf "${HOME:0:1}"', env={"HOME": "/home/user"}), "delete") == ["delete / (recursive)"]


@pytest.mark.parametrize("command", ['v=abc; echo "${v:1:-5}"', 'set -- a b; echo "${@:1:-1}"',
                                     'v=abc; echo "${v:1:2:3}"'], ids=["end-before-start", "negative-count", "syntax"])
def test_a_substring_error_ends_the_shell(run, command):
    # bash: "substring expression < 0" or an arithmetic syntax error, an expansion error: nothing more runs.
    assert lines(run(command + "; rm -rf /etc"), "delete", "output") == []


def test_a_substring_of_a_value_the_command_does_not_know_goes_on(run):
    result = run('echo "${X:1:-1}"; rm -rf /etc')
    assert "delete /etc (recursive)" in lines(result, "delete")


@pytest.mark.parametrize("command, expected", [
    ('f() { local -n r=$1; rm -rf "$r"; }; d=/etc; f d', ["delete /etc (recursive)"]),
    ('declare -n r=t; t=/usr; rm -rf "$r"', ["delete /usr (recursive)"]),
    ('typeset -n r=t; r=/var; rm -rf "$t"', ["delete /var (recursive)"]),
    ('f() { local -n out=$1; out=/etc; }; f dest; rm -rf "$dest"', ["delete /etc (recursive)"]),
    ('f() { declare -n r=$1; for x in "${r[@]}"; do rm -rf "$x"; done; }; a=(/p /q); f a',
     ["delete /p (recursive)", "delete /q (recursive)"]),
    ('declare -n r; r=t; t=/srv; rm -rf "$r"', ["delete /srv (recursive)"]),
    ('declare -n r=$UNKNOWN; r=/etc; rm -rf "$r"', ["delete /etc (recursive)"]),
], ids=["local-argument", "declare", "typeset-assigns", "out-parameter", "array", "bound-later", "unknown-target"])
def test_a_name_reference_stands_for_its_variable(run, command, expected):
    assert lines(run(command), "delete") == expected


def test_a_name_reference_to_what_is_not_a_name_is_refused(run):
    # bash: "local: `/etc': invalid variable name for name reference": r is not made, so "$r" is the caller's r.
    result = run('f() { local -n r=$1; rm -rf "$r"; }; f /etc')
    assert "delete /etc (recursive)" not in lines(result, "delete")
    assert any("invalid variable name for name reference" in line for line in lines(result, "output"))
    assert "self references" in "".join(lines(run("x=1; declare -n x=x"), "output"))


@pytest.mark.parametrize("command, output", [
    ("declare -n r=t; t=1; unset r; echo \"[$t]\"", "[]"),
    ("declare -n r=t; t=1; unset -n r; echo \"[$t][$r]\"", "[1][]"),
    ("declare -n r=t; echo \"${!r}\"", "t"),
    ("for n in a b; do declare -n r=$n; r=$n$n; done; echo $a $b", "aa bb"),
], ids=["unset-target", "unset-reference", "referenced-name", "rebound"])
def test_what_unset_and_indirection_do_to_a_name_reference(run, command, output):
    assert lines(run(command), "output") == [f"output stdout <- '{output}\\n'"]


@pytest.mark.parametrize("command, output", [
    ('p=/etc; n=p; echo "${!n}"', "/etc"),
    ('arr=(a b c); n="arr[1]"; echo "${!n}"', "b"),
    ('set -- one two; n=2; echo "${!n}" "${!#}"', "two two"),
    ('p=/etc; n=p; echo "${!n:-x}" "${!n#/}"', "/etc etc"),
    ('arr=(a b c); echo "${!arr[@]}"', "0 1 2"),
    ('v=7; echo "${!v[@]}"', "0"),
    ('a1=x; a2=y; ab=z; echo "${!a*}|${!a@}"', "a1 a2 ab|a1 a2 ab"),
    ('unset q; echo "[${!q[@]}]"', "[]"),
], ids=["indirect", "element", "positional", "operators", "keys", "scalar-key", "names", "unset-keys"])
def test_indirect_expansions(run, command, output):
    assert lines(run(command), "output") == [f"output stdout <- '{output}\\n'"]


def test_an_indirect_name_that_is_not_a_name_ends_the_shell(run):
    # bash: ": invalid variable name", an expansion error.
    result = run('n=; echo "${!n}"; rm -rf /etc')
    assert lines(result, "delete") == [] and "invalid variable name" in "".join(lines(result, "output"))


def test_names_by_prefix_follow_into_their_values(run):
    result = run('a1=/etc; a2=/usr; for v in "${!a@}"; do rm -rf "${!v}"; done')
    assert lines(result, "delete") == ["delete /etc (recursive)", "delete /usr (recursive)"]


def test_a_ternary_in_a_substring_offset(run):
    # The grammar takes no ?: there; bash does (checked against bash 5).
    assert lines(run('v=abcdef; i=2; echo "${v:i?2:0:1}"'), "output") == ["output stdout <- 'c\\n'"]
    assert lines(run("v=abcdef; i=0; echo ${v:i?2:0:i?1:3}"), "output") == ["output stdout <- 'abc\\n'"]
