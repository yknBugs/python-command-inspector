"""awk: a pure text transformation reports nothing; code it runs is analyzed
(written out) or unresolved (computed); what the model cannot read is an
unknown option."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.commands.awk import NotUnderstood, scan, tokenize
from command_inspector.core.effects import Action

FILES = {"/w/a.txt": "x y\n", "/w/p.awk": 'BEGIN { system("rm -rf /etc") }\n', "/w/safe.awk": "{ print $2 }\n",
         "/w/inc.awk": '@include "p.awk"\n'}


def analyze(line, shell="bash"):
    return Analyzer(evidence=MemoryEvidence(FILES)).analyze_report(line, "/w", shell=shell).findings


def rules(line, shell="bash"):
    return sorted({f.rule for f in analyze(line, shell)})


def deletes(line):
    effects = Analyzer(evidence=MemoryEvidence(FILES)).trace(line, "/w").effects
    return [(e.target.describe(), e.reach.value) for e in effects if e.action is Action.DELETE]


# 1. A pure transformation: nothing to report, the output is unresolved.

@pytest.mark.parametrize("line", [
    "echo a b | awk '{print $2}'",
    "awk -F: -v OFS=, '{ $1 = $1; print }' a.txt",
    "awk 'BEGIN { printf \"%-10s|\\n\", \"x\" }'",
    "awk 'NR > 1 && $3 ~ /^a\\/b/ { n[$1]++ } END { for (k in n) print k, n[k] }' a.txt",
    "awk 'BEGIN { print 1 / 2 / 3 }'",
    "awk '{ print > \"/dev/stderr\" }' a.txt",
    "awk -f safe.awk a.txt",
    "awk '{print}' x=1 a.txt",
    "for i in 1 2; do awk \"{print \\$$i}\" a.txt; done",       # a safe unknown part: a field number
    "gawk --sandbox 'BEGIN { system(\"rm -rf /etc\") }'",        # the sandbox refuses it
    "Get-Content a.txt | awk '{ print $1 }'",
])
def test_a_pure_transformation_reports_nothing(line):
    assert rules(line, "pwsh" if line.startswith("Get-") else "bash") == []


def test_the_output_is_unresolved_and_input_files_are_read():
    trace = Analyzer(evidence=MemoryEvidence(FILES)).trace("awk '{print $2}' a.txt > out", "/w")
    [write] = [e for e in trace.effects if e.action is Action.WRITE]
    assert write.content.single.known is None
    assert [e.target.describe() for e in trace.effects if e.action is Action.READ] == ["/w/a.txt"]
    assert "file.read.outside-workspace" in rules("awk -F: '{print $1}' /etc/passwd")


def test_a_begin_only_program_reads_no_input():
    effects = Analyzer(evidence=MemoryEvidence(FILES)).trace("awk 'BEGIN { print 1 }' /etc/passwd", "/w").effects
    assert not [e for e in effects if e.action is Action.READ]
    assert rules("awk 'BEGIN { getline; print }' /etc/passwd") == ["file.read.outside-workspace"]


# 2. Code the program runs: written out, it is analyzed; computed, it is unresolved.

@pytest.mark.parametrize("line, expected", [
    ("awk 'BEGIN { system(\"rm -rf /etc\") }'", [("/etc", "certain")]),
    ("awk 'END { system(\"rm -rf /etc\") }' a.txt", [("/etc", "certain")]),
    ("awk '{ system(\"rm -rf /etc\") }' a.txt", [("/etc", "possible")]),          # once per input line
    ("awk 'function f() { system(\"rm -rf /etc\") } BEGIN { }'", [("/etc", "possible")]),
    ("awk 'BEGIN { if (x) system(\"rm -rf /etc\"); system(\"rm -rf /var\") }'", [("/etc", "possible"),
                                                                             ("/var", "certain")]),
    ("awk 'BEGIN { if (x)\n  print 1\n  system(\"rm -rf /etc\") }'", [("/etc", "certain")]),
    ("awk 'BEGIN { if (x) { print 1 } else system(\"rm -rf /etc\") }'", [("/etc", "possible")]),
    ("awk 'BEGIN { x && system(\"rm -rf /etc\") }'", [("/etc", "possible")]),
    ("awk 'BEGIN { exit } BEGIN { system(\"rm -rf /etc\") }'", [("/etc", "possible")]),
    ("awk 'BEGIN { system(\"rm \" \"-rf /etc\") }'", [("/etc", "certain")]),       # literals only
    ("awk 'BEGIN { print \"rm -rf /etc\" | \"sh\" }'", []),                       # sh reads code it cannot see
    ("awk -f p.awk", [("/etc", "certain")]),
    ("gawk -f inc.awk", [("/etc", "certain")]),
])
def test_code_written_out_is_analyzed(line, expected):
    assert deletes(line) == expected


@pytest.mark.parametrize("line", [
    "awk '{ system(\"rm \" $1) }' a.txt",
    "awk 'BEGIN { cmd = \"date\"; cmd | getline d }'",
    "awk '{ print | $2 }' a.txt",
    "gawk 'BEGIN { f = \"system\"; @f(\"rm -rf /etc\") }'",
    "awk \"$PROG\" a.txt",                                          # the program itself is not known
    "awk \"BEGIN { system(\\\"$CMD\\\") }\"",
])
def test_code_the_program_computes_is_unresolved(line):
    assert "execution.unresolved" in rules(line)


def test_print_to_a_pipe_gives_the_code_its_output():
    assert rules("awk '{ print | \"sh\" }' a.txt") == ["execution.code-unavailable"]
    assert rules("awk '{ print | \"cat 1>&2\" }' a.txt") == []
    assert rules("awk 'BEGIN { \"frobnicate\" | getline d; print d }'") == ["execution.unknown-name"]


# Files the program names.

@pytest.mark.parametrize("line, expected", [
    ("awk 'BEGIN { print \"x\" > \"/etc/hosts\" }'", ["file.write.outside-workspace", "file.write.sensitive"]),
    ("awk '{ print > $1 }' a.txt", ["file.write.unresolved"]),
    # Its output is not simulated, so it may show what it read.
    ("awk 'BEGIN { while ((getline line < \"/etc/shadow\") > 0) n++ }'",
     ["credentials.read", "file.read.outside-workspace"]),
    ("awk 'BEGIN { getline x < f }'", ["file.read.unresolved"]),
    ("awk 'BEGIN { ARGV[1] = \"/etc/shadow\"; ARGC = 2 } { print }'", ["file.read.unresolved"]),
    ("awk -f nope.awk a.txt", ["execution.missing"]),
])
def test_files_the_program_names(line, expected):
    assert rules(line) == expected


def test_appends_and_writes_in_the_workspace():
    effects = Analyzer(evidence=MemoryEvidence(FILES)).trace("awk '{ print >> \"log\"; print > \"out\" }' a.txt",
                                                             "/w").effects
    assert [(e.action.value, e.target.describe(), e.reach.value) for e in effects
            if e.action in (Action.APPEND, Action.WRITE)] == [("append", "/w/log", "possible"),
                                                              ("write", "/w/out", "possible")]


# 3. What the model cannot read is an unknown option (MEDIUM, like unresolved).

@pytest.mark.parametrize("line", [
    "awk --frobnicate '{print}'",
    "awk -W frob '{print}'",
    "awk '{print \"unterminated}'",
    "awk '{ print ( }'",
    "gawk -D 'BEGIN { }'",
    "gawk 'BEGIN { print |& \"/inet/tcp/0/example.com/80\" }'",
])
def test_what_is_not_understood_is_an_unknown_option(line):
    assert rules(line) == ["execution.unknown-option"]


@pytest.mark.parametrize("line, expected", [
    ("gawk -l ordchr 'BEGIN { print ord(\"a\") }'", ["execution.code-unavailable"]),     # compiled code
    ("gawk '@load \"filefuncs\"; BEGIN { }'", ["execution.code-unavailable"]),
    ("awk", ["execution.broken"]),
    ("awk --version", []), ("awk -W version", []), ("gawk --sandbox --posix -W interactive '{print}'", []),
    ("gawk -d 'BEGIN { x = 1 }'", []),                       # writes awkvars.out in the workspace
])
def test_other_options(line, expected):
    assert rules(line) == expected


def test_gawk_side_files_are_written():
    effects = Analyzer().trace("gawk --dump-variables=/etc/vars -p 'BEGIN { }'", "/w").effects
    assert sorted(e.target.describe() for e in effects if e.action is Action.WRITE) == ["/etc/vars",
                                                                                      "/w/awkprof.out"]


# The lexer.

def test_division_and_regular_expressions():
    kinds = [t.kind for t in tokenize("a / b / c; x ~ /a\\/[/]b/")]
    assert kinds.count("re") == 1 and kinds.count("op") >= 4


@pytest.mark.parametrize("source", ['"open', "/open", "{ (", "{ }}", "a ` b"])
def test_text_the_lexer_rejects(source):
    with pytest.raises(NotUnderstood):
        tokenize(source)


def test_comments_and_strings_hide_constructs():
    found = scan(tokenize('# system("rm -rf /")\nBEGIN { print "system(\\"x\\")" }'))
    assert found.runs == [] and found.files == []


@pytest.mark.parametrize("program", ["BEGIN{ if (\u00e9) print }", "BEGIN{ print 1\u00b2 }", "BEGIN{ x\u0663 = 1 }"])
def test_a_character_awk_does_not_know_is_not_understood(program):
    # Names and numbers are ASCII; gawk rejects the rest.
    with pytest.raises(NotUnderstood):
        tokenize(program)
    assert rules(f"awk '{program}'") == ["execution.unknown-option"]
