"""The working directory as a tracked value, globbing, and how evidence
effort changes what is known."""
from conftest import lines

from command_inspector import Effort, Limits

FILES = {"/work/a.txt": "A", "/work/b.log": "B", "/work/sub/c.txt": "C", "/work/.hidden": ""}


def test_cd_changes_where_relative_paths_point(run):
    assert lines(run("cd sub && rm c.txt", FILES), "delete") == ["delete /work/sub/c.txt"]


def test_subshell_cd_does_not_leak(run):
    assert lines(run("(cd sub); rm a.txt", FILES), "delete") == ["delete /work/a.txt"]


def test_cd_to_one_of_several_directories(run):
    result = run('d=sub; [ "$Q" = 1 ] && d=/tmp; cd "$d" && touch x', {**FILES, "/tmp": None})
    assert sorted(lines(result, "create")) == ["create /tmp/x [possible]", "create /work/sub/x [possible]"]


def test_cd_dash_and_pwd(run):
    result = run("cd sub; cd -; pwd", FILES)
    assert lines(result, "output")[-1] == "output stdout <- '/work\\n'"


def test_glob_expands_from_evidence_without_hidden_files(run):
    assert lines(run("rm *", FILES), "delete") == ["delete /work/a.txt", "delete /work/b.log", "delete /work/sub"]
    assert lines(run("rm *.txt", FILES), "delete") == ["delete /work/a.txt"]


def test_glob_sees_files_created_earlier(run):
    result = run("touch new.txt; rm *.txt", FILES)
    assert lines(result, "delete") == ["delete /work/a.txt", "delete /work/new.txt"]


def test_glob_without_listing_stays_a_pattern(run):
    result = run("rm *.txt", FILES, effort=Effort.NONE)
    assert lines(result, "delete") == ["delete /work/*.txt"]


def test_partial_effort_knows_existence_but_not_content(run):
    full = run("cat a.txt", FILES)
    partial = run("cat a.txt", FILES, effort=Effort.PARTIAL)
    assert lines(full, "output") == ["output stdout <- 'A'"]
    assert lines(partial, "output") == ["output stdout <- '<any content of /work/a.txt>'"]
    assert partial.status.value == "success"


def test_no_effort_leaves_status_unknown(run):
    assert run("cd sub", FILES, effort=Effort.NONE).status.value == "unknown"
    assert run("cd sub", FILES).status.value == "success"


def test_overlay_sees_deletions(run):
    result = run("rm -r sub; cd sub && rm a.txt", FILES)
    assert lines(result, "delete") == ["delete /work/sub (recursive)"]


def test_possible_values_limit_is_configurable(run):
    many = "; ".join(f'[ "$Q" = {i} ] && d=d{i}' for i in range(6))
    narrow = run(f"d=x; {many}; touch $d", limits=Limits(possible_values=3))
    wide = run(f"d=x; {many}; touch $d")
    assert len(lines(narrow, "create")) == 1
    assert len(lines(wide, "create")) == 7
