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
