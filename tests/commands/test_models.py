"""Command models in isolation and through the registry."""
import pytest

from conftest import lines

from command_inspector.commands import default_models, default_registry
from command_inspector.commands.base import CommandRegistry
from command_inspector.commands.options import OptionSpec, parse
from command_inspector.core.text import Arg, Text, TextKind

FILES = {"/work/a.txt": "one two\n", "/work/dir": None, "/work/dir/x": ""}


def _args(*words):
    return tuple(Arg(Text.literal(w)) for w in words)


def test_registry_rejects_duplicate_names():
    with pytest.raises(ValueError):
        CommandRegistry([*default_models(), *default_models()[:1]])
    assert {"cat", "rm", "sha256sum"} <= default_registry().names()


def test_option_parser_clusters_and_values():
    parsed = parse(_args("-rf", "-d,", "--fields=2", "x", "--", "-y"),
                   OptionSpec.of("rf", "d", long_valued=("--fields",)))
    assert parsed.has("-r") and parsed.has("-f")
    assert parsed.value("-d").known == ","
    assert parsed.value("--fields").known == "2"
    assert [a.known for a in parsed.operands] == ["x", "-y"]


def test_option_parser_reports_undeclared_options_and_ambiguous_words():
    parsed = parse((*_args("-z"), Arg(Text.opaque(TextKind.ANY, "$X"))), OptionSpec.of("f"))
    assert parsed.unknown == ["-z"]
    assert len(parsed.ambiguous) == 1 and len(parsed.operands) == 1


def test_rm_status_follows_evidence(run):
    assert run("rm missing", FILES).status.value == "failure"
    assert run("rm -f missing", FILES).status.value == "success"
    assert run("rm dir", FILES).status.value == "failure"
    assert run("rm -r dir", FILES).status.value == "success"


def test_rm_reports_the_requested_delete_even_when_it_fails(run):
    assert lines(run("rm dir", FILES), "delete") == ["delete /work/dir"]


def test_an_unknown_option_is_reported_and_left_out(run):
    # A newer version's option does not hide what the known ones do.
    result = run("rm --weird a.txt", FILES)
    assert lines(result, "delete") == ["delete /work/a.txt"]
    assert any(e.action.value == "unknown" for e in result.effects)


@pytest.mark.parametrize("line, deleted", [
    ("rm -Zrf dir", ["delete /work/dir (recursive)"]),              # left out of its cluster
    ("rm --weird=1 a.txt", ["delete /work/a.txt"]),
    ("rm --weird -- a.txt", ["delete /work/a.txt"]),
])
def test_an_unknown_option_leaves_the_known_ones(run, line, deleted):
    assert lines(run(line, FILES), "delete") == deleted


def test_an_unknown_option_takes_a_value_when_the_rest_is_rejected_without_one():
    from command_inspector import Analyzer
    from command_inspector.core.evidence import DisabledEvidence
    from command_inspector.commands.base import without_options
    from command_inspector.core.text import Arg, Text
    words = tuple(Arg(Text.literal(w)) for w in ("-c", "1-3", "f"))
    assert [a.known for a in without_options(words, ["-c"])] == ["1-3", "f"]
    assert [a.known for a in without_options(words, ["-c"], valued=True)] == ["f"]
    report = Analyzer(evidence=DisabledEvidence()).analyze_report(r"Remove-Item -Frob 1 C:\Windows", "C:\\w",
                                                                   shell="pwsh")
    assert {"execution.unknown-option", "file.delete.critical"} <= {f.rule for f in report.findings}


def test_mkdir_and_touch(run):
    assert lines(run("mkdir -p dir new", FILES), "create") == ["create /work/new"]
    assert lines(run("touch a.txt b", FILES), "change_metadata", "create") == [
        "change_metadata /work/a.txt", "create /work/b"]


def test_basename_dirname(run):
    result = run('echo "$(basename /a/b.tar.gz .gz) $(dirname /a/b/c)"')
    assert lines(result, "output") == ["output stdout <- 'b.tar /a/b\\n'"]


def test_the_folder_of_an_empty_name_is_the_current_one(run):
    # dirname "" prints ".", as dirname "a" does: "$(dirname "$X")/" with X empty is ./, not /,
    # which rm refuses (POSIX: no operand ending in . or ..).
    result = run('X=; rm -rf "$(dirname "$X")/"')
    assert lines(result, "delete") == [] and len(lines(result, "reject")) == 1


def test_unmodeled_program_is_an_explicit_unknown(run):
    result = run("frobnicate --all")
    actions = [e.action.value for e in result.effects]
    assert actions[:2] == ["execute", "unknown"]
    assert result.status.value == "unknown"
    assert [d.reason.value for d in result.diagnostics] == ["unmodeled_command"]
