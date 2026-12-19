"""Earlier changes in the same command override the evidence for later ones.

Changes made outside the command between analysis and execution (TOCTOU)
are accepted; changes the command itself visibly makes are not ignored.
"""
from conftest import lines

from command_inspector.core.evidence import FileKind

FILES = {"/work/old.txt": "x", "/work/d": None, "/work/d/f": ""}


def _effects(result, action):
    return [e for e in result.effects if e.action.value == action]


def test_written_file_exists_for_a_later_delete(run):
    result = run('echo "context" > file.txt && rm file.txt', FILES)
    [write] = _effects(result, "write")
    [delete] = _effects(result, "delete")
    assert write.before is FileKind.MISSING
    assert delete.before is FileKind.FILE
    assert result.status.value == "success"


def test_the_same_file_under_another_spelling(run):
    result = run("echo x > ./d/../file.txt; rm file.txt", FILES)
    assert _effects(result, "delete")[0].before is FileKind.FILE


def test_deleted_file_is_missing_later(run):
    result = run("rm old.txt; cat old.txt", FILES)
    [delete] = _effects(result, "delete")
    [read] = _effects(result, "read")
    assert delete.before is FileKind.FILE
    assert read.before is FileKind.MISSING
    assert result.status.value == "failure"


def test_recursive_delete_removes_the_subtree(run):
    result = run("rm -r d; cat d/f", FILES)
    assert _effects(result, "read")[0].before is FileKind.MISSING


def test_created_directory_can_be_entered(run):
    result = run("mkdir n && cd n && echo hi > f && cat f", FILES)
    assert lines(result, "write", "output") == ["write /work/n/f <- 'hi\\n'", "output stdout <- 'hi\\n'"]


def test_a_possible_write_makes_later_evidence_unknown(run):
    result = run('[ "$Q" ] && echo x > new.txt; rm new.txt', FILES)
    assert lines(result, "write") == ["write /work/new.txt <- 'x\\n' [possible]"]
    assert _effects(result, "delete")[0].before is None
    assert result.status.value == "unknown"


def test_an_unmodeled_command_invalidates_evidence(run):
    result = run("mystery; rm old.txt", FILES)
    assert _effects(result, "delete")[0].before is None


def test_a_write_to_an_unknown_path_invalidates_evidence(run):
    result = run('echo x > "$P"; rm old.txt', FILES)
    assert _effects(result, "delete")[0].before is None


def test_truncation_happens_before_the_command_reads(run):
    # "cat f > f" empties f first, so cat reads nothing.
    result = run("cat old.txt > old.txt", FILES)
    assert lines(result, "write") == ["write /work/old.txt <- ''"]
    assert _effects(result, "write")[0].before is FileKind.FILE


def test_redirect_after_a_list_binds_to_the_last_command(run):
    # tree-sitter-bash attaches the redirect to the whole list.
    result = run("echo a && echo b > out; cat out", FILES)
    assert lines(result, "write", "output") == [
        "output stdout <- 'a\\n'", "write /work/out <- 'b\\n'", "output stdout <- 'b\\n'"]


def test_redirect_after_a_pipeline_binds_to_the_last_stage(run):
    result = run("echo a | cat > out", FILES)
    assert lines(result, "write", "output") == ["write /work/out <- 'a\\n'"]


def test_group_redirect_covers_the_whole_group(run):
    result = run("{ echo a && echo b; } > out", FILES)
    assert lines(result, "write") == ["write /work/out <- 'a\\nb\\n'"]


def test_a_cloned_tree_can_be_entered(run):
    result = run("git clone https://example.com/r.git repo && cd repo && rm -rf build", FILES)
    assert [e.target.path.describe() for e in _effects(result, "delete")] == ["/work/repo/build"]


def test_files_in_a_copied_tree_are_no_longer_known_missing():
    from command_inspector import Analyzer, MemoryEvidence
    analyzer = Analyzer(evidence=MemoryEvidence(FILES))
    found = {f.rule for f in analyzer.analyze_report(
        "git clone https://example.com/r.git repo && bash repo/setup.sh", "/work").findings}
    assert "execution.missing" not in found and "execution.code-unavailable" in found
    found = {f.rule for f in analyzer.analyze_report("cp -r d e && bash e/f", "/work").findings}
    assert "execution.missing" not in found


def test_input_redirection_is_read_after_the_output_is_emptied(run):
    # "cat < f > f": bash opens both, then cat reads the already empty f.
    result = run("cat < old.txt > old.txt", FILES)
    assert lines(result, "write") == ["write /work/old.txt <- ''"]
