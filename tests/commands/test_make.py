"""make: the Makefile is read and evaluated, and the recipes it runs are analyzed."""
import pytest

from command_inspector import Analyzer, Effort, MemoryEvidence


def report(line, makefile=None, files=None, env=None, effort=Effort.FULL):
    evidence = {"/w": None, **(files or {})}
    if makefile is not None:
        evidence["/w/Makefile"] = makefile
    analyzer = Analyzer(evidence=MemoryEvidence(evidence))
    return analyzer.analyze_report(line, "/w", env=env or {}, effort=effort).findings


def found(line, makefile=None, **kwargs):
    """(rule, targets, possible) of each finding."""
    return {(f.rule, tuple(f.data.get("targets") or ()), bool(f.data.get("possible")))
            for f in report(line, makefile, **kwargs)}


def rules(line, makefile=None, **kwargs):
    return {f.rule for f in report(line, makefile, **kwargs)}


DELETES = "file.delete.outside-workspace"


def deleted(line, makefile=None, **kwargs):
    """The folders deleted outside the workspace: (path, possible)."""
    return {(t, possible) for rule, targets, possible in found(line, makefile, **kwargs) if rule == DELETES
            for t in targets}


# Reading the makefile.

def test_without_evidence_the_recipes_are_code_unavailable():
    findings = report("make", "all:\n\techo hi\n", effort=Effort.PARTIAL)
    assert [f.rule for f in findings] == ["execution.code-unavailable"]
    findings = report("make", effort=Effort.NONE)
    assert [(f.rule, f.data["possible"]) for f in findings] == [("execution.code-unavailable", True)]


def test_the_recipes_of_the_default_goal_run():
    assert deleted("make", "all:\n\trm -rf /srv/a\nclean:\n\trm -rf /srv/b\n") == {("/srv/a", False)}
    assert deleted("make clean", "all:\n\trm -rf /srv/a\nclean:\n\trm -rf /srv/b\n") == {("/srv/b", False)}
    assert rules("make", "all:\n\techo hi\n") == set()


def test_makefile_names_and_options():
    assert deleted("make -f other.mk", files={"/w/other.mk": "all:\n\trm -rf /srv/o\n"}) == {("/srv/o", False)}
    assert deleted("make", files={"/w/makefile": "all:\n\trm -rf /srv/l\n"}) == {("/srv/l", False)}
    sub = {"/w/sub": None, "/w/sub/Makefile": "all:\n\trm -rf ../../srv/c\n"}
    assert deleted("make -C sub", files=sub) == {("/srv/c", False)}


def test_an_unknown_goal_is_code_unavailable():
    assert "execution.code-unavailable" in rules('make "$T"', "all:\n\techo\n")


# Prerequisites and when recipes run.

def test_prerequisites_run_first_and_once():
    makefile = ".PHONY: all a b\nall: a b a\na:\n\trm -rf /srv/a\nb: a\n\trm -rf /srv/b\n"
    assert deleted("make", makefile) == {("/srv/a", False), ("/srv/b", False)}


def test_an_existing_target_may_be_up_to_date():
    makefile = "out.txt:\n\trm -rf /srv/o\n"
    assert deleted("make", makefile, files={"/w/out.txt": "x"}) == {("/srv/o", True)}
    assert deleted("make -B", makefile, files={"/w/out.txt": "x"}) == {("/srv/o", False)}
    assert deleted("make", ".PHONY: out.txt\n" + makefile, files={"/w/out.txt": "x"}) == {("/srv/o", False)}


def test_a_failing_line_stops_make():
    assert deleted("make", "all:\n\tfalse\n\trm -rf /srv/k\n") == set()
    assert deleted("make", "all:\n\t-false\n\trm -rf /srv/k\n") == {("/srv/k", False)}
    assert deleted("make -i", "all:\n\tfalse\n\trm -rf /srv/k\n") == {("/srv/k", False)}
    assert deleted("make", "all: b\n\trm -rf /srv/after\nb:\n\tfalse\n") == set()


def test_each_line_is_its_own_shell_unless_oneshell():
    files = {"/srv": None, "/srv/data": None}
    assert deleted("make", "all:\n\tcd /srv\n\trm -rf data\n", files=files) == set()
    assert deleted("make", ".ONESHELL:\nall:\n\tcd /srv\n\trm -rf data\n", files=files) == {("/srv/data", False)}


def test_dry_runs_run_only_what_make_runs_anyway():
    makefile = "all:\n\trm -rf /srv/a\n\t+rm -rf /srv/b\n"
    assert deleted("make -n", makefile) == {("/srv/b", False)}
    assert deleted("make -q", makefile) == {("/srv/b", False)}


# Variables and functions.

def test_variables_and_functions_are_expanded():
    makefile = ("DIRS = a b\nROOT := /srv\nall:\n\t$(foreach d,$(DIRS),rm -rf $(ROOT)/$(d);)\n"
                "\trm -rf $(addprefix $(ROOT)/,$(patsubst %.c,%.o,x.c))\n")
    assert deleted("make", makefile) == {("/srv/a", False), ("/srv/b", False), ("/srv/x.o", False)}


def test_call_define_and_eval():
    makefile = ("define RULE\n$(1):\n\trm -rf /srv/$(1)\nendef\n$(eval $(call RULE,gen))\n"
                "all: gen\n.DEFAULT_GOAL := all\n")
    assert deleted("make", makefile) == {("/srv/gen", False)}


def test_command_line_variables_win():
    makefile = "D = /srv/file\nall:\n\trm -rf $(D)\n"
    assert deleted("make D=/srv/line", makefile) == {("/srv/line", False)}
    assert deleted("make D=/srv/line", "override " + makefile) == {("/srv/file", False)}


def test_variables_the_makefile_does_not_set_come_from_the_environment():
    assert deleted("make", "all:\n\trm -rf /srv/$(NAME)\n", env={"NAME": "n"}) == {("/srv/n", False)}
    assert "file.delete.unresolved" in rules("make", "all:\n\trm -rf /srv/$(NAME)x\n") | rules(
        "make", "all:\n\trm -rf $(NAME)\n")


def test_target_specific_variables():
    assert deleted("make", "all: T = /srv/t\nall:\n\trm -rf $(T)\n") == {("/srv/t", False)}


def test_shell_function_runs_its_code():
    assert deleted("make", "X := $(shell rm -rf /srv/y)\nall:\n\techo\n") == {("/srv/y", False)}
    assert deleted("make", "V = $(shell echo /srv/v)\nall:\n\trm -rf $(V)\n") == {("/srv/v", False)}


def test_exported_variables_reach_the_recipes():
    makefile = "export SUB = s\nall:\n\tsh -c 'rm -rf \"/srv/$$SUB\"'\n"
    assert deleted("make", makefile) == {("/srv/s", False)}


# Conditionals.

CONDITIONAL = "ifeq ($(MODE),prod)\nall:\n\trm -rf /srv/prod\nelse\nall:\n\trm -rf /srv/dev\nendif\n"


def test_a_known_condition_takes_one_branch():
    assert deleted("make MODE=prod", CONDITIONAL) == {("/srv/prod", False)}
    assert deleted("make", "MODE = dev\n" + CONDITIONAL) == {("/srv/dev", False)}
    assert deleted("make", CONDITIONAL, env={"MODE": "prod"}) == {("/srv/prod", False)}


def test_a_condition_on_the_environment_takes_both_branches():
    assert deleted("make", CONDITIONAL) == {("/srv/prod", True), ("/srv/dev", True)}


# Rules.

def test_pattern_static_and_suffix_rules():
    files = {"/w/a.c": "", "/w/b.c": ""}
    assert ("file.write.outside-workspace", ("/srv/a.o", "/srv/b.o"), False) in found(
        "make", "OBJS = a.o b.o\nall: $(OBJS)\n$(OBJS): %.o: %.c\n\tcp $< /srv/$@\n", files=files)
    assert ("file.write.outside-workspace", ("/srv/a.o",), False) in found(
        "make", "all: a.o\n%.o: %.c\n\tcp $< /srv/$@\n", files=files)
    assert ("file.write.outside-workspace", ("/srv/a.o",), False) in found(
        "make", "all: a.o\n.c.o:\n\tcp $< /srv/$@\n", files=files)


def test_double_colon_rules_each_run():
    assert deleted("make", "all::\n\trm -rf /srv/1\nall::\n\trm -rf /srv/2\n") == {("/srv/1", False),
                                                                                  ("/srv/2", False)}


def test_include_reads_another_makefile():
    files = {"/w/rules.mk": "clean:\n\trm -rf /srv/z\n"}
    assert deleted("make clean", "include rules.mk\nall:\n", files=files) == {("/srv/z", False)}
    assert rules("make", "-include missing.mk\nall:\n\techo\n") == set()


def test_recursive_make_is_analyzed():
    files = {"/w/sub": None, "/w/sub/Makefile": "all:\n\trm -rf /srv/sub\n"}
    assert deleted("make", ".PHONY: all\nall:\n\t$(MAKE) -C sub\n", files=files) == {("/srv/sub", False)}


def test_a_shell_not_modeled_is_code_unavailable():
    assert "execution.code-unavailable" in rules("make", "SHELL = /bin/zsh\nall:\n\trm -rf /srv/z\n")


# Errors.

@pytest.mark.parametrize("makefile", [
    "all:\n    echo spaces\n", "ifeq (a,a)\nall:\n\techo\n", "endif\n", "\techo before\nall:\n",
    "all:\n\techo $(oops\n", "a = $(b)\nb = $(a)\nall:\n\techo $(a)\n", "define X\nall:\n",
], ids=["missing-separator", "missing-endif", "extra-endif", "recipe-first", "unterminated", "self-reference",
        "missing-endef"])
def test_a_broken_makefile_is_a_syntax_error(makefile):
    assert rules("make", makefile) == {"execution.syntax-error"}


def test_a_broken_makefile_runs_nothing():
    assert rules("make", "all:\n\trm -rf /srv/x\nbad line\n") == {"execution.syntax-error"}


@pytest.mark.parametrize("line, makefile, files", [
    ("make nope", "all:\n\techo\n", {}),
    ("make", "all: missing.h\n\techo\n", {}),
    ("make", None, {}),
    ("make", "include missing.mk\nall:\n", {}),
    ("make", "$(error stop here)\nall:\n", {}),
], ids=["goal", "prerequisite", "no-makefile", "include", "error"])
def test_a_target_that_does_not_exist_is_broken(line, makefile, files):
    assert rules(line, makefile, files=files) == {"execution.broken"}


def test_a_target_that_is_a_file_needs_no_rule():
    assert rules("make data.txt", "all:\n\techo\n", files={"/w/data.txt": "x"}) == set()
