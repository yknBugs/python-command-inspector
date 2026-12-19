"""Which commands run: ``;`` vs ``&&``/``||``, conditions, loops, ``set -e``,
``exit`` and functions."""
import pytest

from conftest import lines

FILES = {"/work/dir": None, "/work/a.txt": "A", "/work/b.txt": "B"}


def test_semicolon_runs_after_a_failure(run):
    # cd fails, so rm runs in the original directory.
    assert lines(run("cd missing; rm -f a.txt", FILES), "delete") == ["delete /work/a.txt"]


def test_and_skips_after_a_failure(run):
    assert lines(run("cd missing && rm -f a.txt", FILES), "delete") == []


def test_or_runs_only_after_a_failure(run):
    assert lines(run("cd dir || rm -f a.txt", FILES), "delete") == []
    assert lines(run("cd missing || rm -f a.txt", FILES), "delete") == ["delete /work/a.txt"]


def test_unknown_status_makes_later_effects_possible(run):
    result = run("unmodeled && rm a.txt", FILES)
    assert lines(result, "delete") == ["delete /work/a.txt [possible]"]


def test_errexit_stops_at_a_failure(run):
    assert lines(run("set -e; false; rm a.txt", FILES), "delete") == []
    assert lines(run("set -e; false || true; rm a.txt", FILES), "delete") == ["delete /work/a.txt"]
    assert lines(run("set -e; if false; then :; fi; rm a.txt", FILES), "delete") == ["delete /work/a.txt"]


def test_exit_ends_the_script_but_not_a_subshell(run):
    assert lines(run("exit 1; rm a.txt", FILES), "delete") == []
    assert lines(run("(exit 1); rm a.txt", FILES), "delete") == ["delete /work/a.txt"]
    assert run("exit 3").status.value == "failure"


def test_if_with_evidence_picks_one_branch(run):
    result = run("if [ -d dir ]; then rm a.txt; else rm b.txt; fi", FILES)
    assert lines(result, "delete") == ["delete /work/a.txt"]


def test_if_without_evidence_keeps_both_branches_possible(run):
    result = run('if [ "$X" = 1 ]; then rm a.txt; else rm b.txt; fi', FILES)
    assert lines(result, "delete") == ["delete /work/a.txt [possible]", "delete /work/b.txt [possible]"]


def test_case_with_known_subject(run):
    result = run("x=b.txt; case $x in a*) rm a.txt;; b*) rm b.txt;; esac", FILES)
    assert lines(result, "delete") == ["delete /work/b.txt"]


def test_case_fallthrough(run):
    result = run("case a in a) rm a.txt;& b) rm b.txt;; esac", FILES)
    assert lines(result, "delete") == ["delete /work/a.txt", "delete /work/b.txt"]


def test_case_continue_matching_tests_the_next_patterns(run):
    result = run("case a in a) rm a.txt;;& b) rm b.txt;;& *) rm dir;; esac", FILES)
    assert lines(result, "delete") == ["delete /work/a.txt", "delete /work/dir"]


def test_case_continue_matching_reaches_a_catch_all_surely(run):
    # Whether a) ran or not, *) is tested next and matches.
    assert lines(run("case $X in a) rm a.txt;;& *) rm b.txt;; esac", FILES), "delete") == [
        "delete /work/a.txt [possible]", "delete /work/b.txt"]
    # Unless a) may leave first.
    assert lines(run("case $X in a) exit;;& *) rm b.txt;; esac", FILES), "delete") == [
        "delete /work/b.txt [possible]"]


def test_a_last_case_item_may_end_with_fallthrough(run):
    assert lines(run("case a in a) rm a.txt;& esac; rm b.txt", FILES), "delete") == [
        "delete /work/a.txt", "delete /work/b.txt"]


def test_for_over_known_words_unrolls(run):
    result = run("for f in a.txt b.txt; do rm $f; done", FILES)
    assert lines(result, "delete") == ["delete /work/a.txt", "delete /work/b.txt"]


def test_while_loop_with_counter(run):
    result = run("i=0; while [ $i -lt 2 ]; do touch f$i; i=$((i+1)); done", FILES)
    assert lines(result, "create") == ["create /work/f0", "create /work/f1"]


def test_break_leaves_the_loop(run):
    result = run("for f in a.txt b.txt; do rm $f; break; done", FILES)
    assert lines(result, "delete") == ["delete /work/a.txt"]


def test_failed_arithmetic_condition_skips_the_loop(run):
    result = run('i=/etc; while ((i < 3)); do ((i++)); done; rm -rf "$i"', FILES)
    assert lines(result, "delete") == ["delete /etc (recursive)"]


def test_functions_get_arguments_and_return(run):
    result = run('f() { rm "$1"; return 0; rm b.txt; }; f a.txt', FILES)
    assert lines(result, "delete") == ["delete /work/a.txt"]


@pytest.mark.parametrize("line, deleted", [
    ('f() { rm a.txt; }; bash -c f', []),                                     # not exported
    ('f() { rm a.txt; }; export -f f; bash -c f', ["delete /work/a.txt"]),
    ('f() { rm a.txt; }; declare -fx f; bash -c "bash -c f"', ["delete /work/a.txt"]),
    ('f() { rm a.txt; }; export -f f; export -fn f; bash -c f', []),
    ('f() { rm a.txt; }; export -f f; f() { :; }; bash -c f', []),            # the definition when it starts
    ("f() { rm \"$1\"; }; export -f f; xargs -n1 bash -c 'f \"$@\"' _ <<< a.txt", ["delete /work/a.txt"]),
])
def test_an_exported_function_runs_in_a_child_bash(run, line, deleted):
    assert [d.removesuffix(" [possible]") for d in lines(run(line, FILES), "delete")] == deleted


def test_exporting_a_name_that_is_not_a_function_fails(run):
    assert run("export -f nope", FILES).status.value == "failure"


def test_parameter_error_aborts_the_script(run):
    result = run('unset NOPE; rm -rf "${NOPE:?}"/; rm a.txt', FILES)
    assert lines(result, "delete") == []


def test_variable_outside_the_given_environment_may_be_set(run):
    result = run('rm -rf "${NOPE:?}"/; rm a.txt', FILES)
    # ${NOPE:?} exits on the empty value, so only the non-empty one is left.
    assert lines(result, "delete") == ["delete <nonempty $NOPE>/ (recursive) [possible]", "delete /work/a.txt [possible]"]


def test_an_unknown_status_does_not_weaken_later_iterations():
    from command_inspector import Analyzer
    from command_inspector.core.evidence import Effort
    trace = Analyzer().trace("for i in a b; do rm -rf /srv/$i; done", "/work", effort=Effort.NONE)
    deletes = [e for e in trace.effects if e.action.value == "delete"]
    assert [(e.target.describe(), e.reach.value) for e in deletes] == [("/srv/a", "certain"), ("/srv/b", "certain")]


def test_continue_in_a_c_style_for_still_runs_the_update(run):
    # i++ runs after continue too, so the loop ends and what follows runs.
    assert lines(run("for ((i=0;i<3;i++)); do continue; done; rm a.txt", FILES), "delete") == ["delete /work/a.txt"]


def test_a_c_style_for_header_part_may_hold_several_expressions(run):
    result = run('j=/etc; for ((i=0,j=1;i<1;i++,j++)); do rm -rf "/work/x$j"; done', FILES)
    assert lines(result, "delete") == ["delete /work/x1 (recursive)"]


@pytest.mark.parametrize("line", [
    "select x in a; do rm -rf /etc; done",
    "select f in /etc /usr; do rm -rf $f; break; done",
    "f(){ select x; do rm -rf /etc; done; }; f a",
])
def test_a_select_body_may_run_with_any_item(run, line):
    assert "delete /etc (recursive) [possible]" in lines(run(line, FILES), "delete")


def test_select_sets_the_item_or_nothing_and_reply(run):
    outputs = lines(run("select x in a b; do echo $x $REPLY; break; done"), "output")
    assert outputs[0] == "output stderr <- '<any menu of select x>'"
    assert "output stdout <- 'a <nonempty line read by select>\\n' [possible]" in outputs
    assert "output stdout <- '<nonempty line read by select>\\n' [possible]" in outputs   # a number not in the menu


def test_select_with_no_items_does_nothing(run):
    assert lines(run("select x; do rm -rf /etc; done")) == []


@pytest.mark.parametrize("line, expected", [
    ('x=1; ((0 && (x=0))); [ "$x" = 1 ] && rm -f a.txt', ["delete /work/a.txt"]),   # 0 && ...: not evaluated
    ('x=1; ((1 || (x=0))); [ "$x" = 1 ] && rm -f a.txt', ["delete /work/a.txt"]),
    ('x=1; ((1 ? 0 : (x=0))); [ "$x" = 1 ] && rm -f a.txt', ["delete /work/a.txt"]),
    ('x=1; ((1 && (x=0))); [ "$x" = 1 ] && rm -f a.txt', []),
    ("((0 && 1/0)) || rm -f a.txt", ["delete /work/a.txt"]),                        # no division error
], ids=["and", "or", "ternary", "taken", "no-error"])
def test_arithmetic_short_circuits(run, line, expected):
    assert lines(run(line, FILES), "delete") == expected


def test_arithmetic_on_an_unknown_condition_may_assign(run):
    result = run('x=1; u=$RANDOM; ((u && (x=0))); [ "$x" = 1 ] && rm -f a.txt', FILES)
    assert [e.reach.value for e in result.effects if e.action.value == "delete"] == ["possible"]


@pytest.mark.parametrize("line, expected", [
    ('! x=/work/a.txt; rm -f "$x"', ["delete /work/a.txt"]),          # one command: runs in this shell
    ("! if true; then rm -f a.txt; fi", ["delete /work/a.txt"]),
    ("! { rm -f a.txt; }", ["delete /work/a.txt"]),
    ("! { true; } && rm -f a.txt", []),
    ("! { false; } && rm -f a.txt", ["delete /work/a.txt"]),
    ("! while false; do :; done || rm -f a.txt", ["delete /work/a.txt"]),      # status 0, negated
], ids=["assignment", "if", "group", "negated-true", "negated-false", "while"])
def test_negation(run, line, expected):
    assert lines(run(line, FILES), "delete") == expected


@pytest.mark.parametrize("line, expected", [
    ("[ a b c ] || rm -f a.txt", ["delete /work/a.txt"]),       # bash: too many arguments, status 2
    ("[ a b c ] && rm -f a.txt", []),
    ("if [ a b c ]; then :; else rm -f a.txt; fi", ["delete /work/a.txt"]),
], ids=["or", "and", "if"])
def test_a_test_bash_rejects_fails_and_the_line_goes_on(run, line, expected):
    assert lines(run(line, FILES), "delete") == expected


@pytest.mark.parametrize("command", [
    "time exec > s.sh\necho 'rm -rf /etc'\nbash s.sh",
    "time -p exec > s.sh; echo 'rm -rf /etc'; bash s.sh",
    "time { exec > s.sh; }\necho 'rm -rf /etc'\nbash s.sh",
    "! exec > s.sh\necho 'rm -rf /etc'\nbash s.sh",
], ids=["time", "time-p", "time-group", "negated"])
def test_exec_redirections_stay_after_time_and_negation(run, command):
    assert "delete /etc (recursive)" in lines(run(command, FILES))


@pytest.mark.parametrize("command", [
    "time ( rm -rf /etc )", "time ! rm -rf /etc", "time -p if true; then rm -rf /etc; fi",
    "time for i in 1; do rm -rf /etc; done", "f() { time ( rm -rf /etc ); }; f",
], ids=["subshell", "negated", "if", "for", "in-function"])
def test_time_runs_a_compound_command(run, command):
    result = run(command, FILES)
    assert "delete /etc (recursive)" in lines(result) and not result.diagnostics
