"""Every part of the syntax tree the analysis reads is processed, or known not
to run. A part that is neither is execution.unresolved-syntax (LOW): the
syntax was not processed at all. execution.unknown-syntax (MEDIUM) is syntax
that was recognized but whose behavior is not modeled.

Code that cannot run stays quiet: a branch that is never taken, what follows
exit or return, the right side of a short circuit that is decided, the body
of a function that is never called. When a budget stops the analysis, only
the budget is reported.

No input is known to reach a construct the front ends leave unprocessed, so
the tests below make one: they wrap a front end's entry point so that it
passes one kind of node over, as a front end missing a handler would."""
from dataclasses import replace

import pytest

from command_inspector import Analyzer, AnalyzerConfig, MemoryEvidence
from command_inspector.bash.interpreter import BashInterpreter
from command_inspector.cmd import ast as cmd_ast
from command_inspector.cmd.interpreter import CmdInterpreter
from command_inspector.core.limits import Limits
from command_inspector.core.paths import PathStyle
from command_inspector.core.state import Status
from command_inspector.languages import javascript, sql
from command_inspector.languages.python import PythonAnalysis
from command_inspector.pwsh import ast as pwsh_ast
from command_inspector.pwsh.interpreter import PwshInterpreter
from command_inspector.shell import ast as bash_ast

UNRESOLVED_SYNTAX = "execution.unresolved-syntax"


def report(code, *, shell="bash", language=None, limits=None, dialect=None):
    windows = shell in ("pwsh", "cmd")
    evidence = MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS) if windows else MemoryEvidence({"/w": None})
    config = AnalyzerConfig(limits=limits) if limits is not None else AnalyzerConfig()
    kwargs = {"language": language, "dialect": dialect} if language else {"shell": shell}
    return Analyzer(config, evidence=evidence).analyze_report(code, "C:\\w" if windows else "/w", **kwargs)


def gaps(code, **kwargs):
    return [f.data["description"] for f in report(code, **kwargs).findings if f.rule == UNRESOLVED_SYNTAX]


def passing_over(monkeypatch, owner, method, skipped):
    """Make ``owner.method`` do nothing for nodes ``skipped`` accepts: a shell
    goes on as if the node had run and succeeded."""
    from command_inspector.shell.runtime import Outcome
    original = getattr(owner, method)
    shell = owner in (BashInterpreter, PwshInterpreter, CmdInterpreter)

    def wrapper(self, node, *args, **kwargs):  # type: ignore[no-untyped-def]
        if skipped(node):
            return Outcome.of(args[0], Status.SUCCESS) if shell else None
        return original(self, node, *args, **kwargs)
    monkeypatch.setattr(owner, method, wrapper)


DROPPED = [
    ("bash", "{ rm -rf /etc; }", BashInterpreter, "run", lambda n: isinstance(n, bash_ast.Group), "bash Group"),
    ("pwsh", "try { Remove-Item C:\\w\\x } catch { }", PwshInterpreter, "run",
     lambda n: isinstance(n, pwsh_ast.Try), "pwsh Try"),
    ("cmd", "for %i in (a) do del %i", CmdInterpreter, "run", lambda n: isinstance(n, cmd_ast.For), "cmd For"),
    ("python", "if x:\n    import os\n", PythonAnalysis, "statement",
     lambda n: type(n).__name__ == "If", "Python If at line 1"),
]
if javascript.available():
    DROPPED.append(("javascript", "if (x) { y(); }", javascript.JavaScriptAnalysis, "js_statement",
                    lambda n: n.type == "if_statement", "JavaScript if_statement at line 1"))


@pytest.mark.parametrize("language, code, owner, method, skipped, described", DROPPED,
                         ids=[d[0] for d in DROPPED])
def test_a_construct_left_unprocessed_is_unresolved_syntax(monkeypatch, language, code, owner, method, skipped,
                                                           described):
    passing_over(monkeypatch, owner, method, skipped)
    kwargs = {"shell": language} if language in ("bash", "pwsh", "cmd") else {"language": language}
    found = [f for f in report(code, **kwargs).findings if f.rule == UNRESOLVED_SYNTAX]
    assert [f.level.name for f in found] == ["LOW"]
    assert described in found[0].data["description"]


IN_FUNCTIONS = [
    ("bash", "f() { ls; (rm -rf /etc); }; f", BashInterpreter, "run", lambda n: isinstance(n, bash_ast.Subshell),
     "bash Subshell"),
    ("pwsh", "function f { try { Remove-Item C:\\w\\x } catch { } }; f", PwshInterpreter, "run",
     lambda n: isinstance(n, pwsh_ast.Try), "pwsh Try"),
    ("python", "def f():\n    if x:\n        import os\nf()\n", PythonAnalysis, "statement",
     lambda n: type(n).__name__ == "If", "Python If at line 2"),
]
if javascript.available():
    IN_FUNCTIONS.append(("javascript", "function f() { if (x) { y(); } }\nf();", javascript.JavaScriptAnalysis,
                         "js_statement", lambda n: n.type == "if_statement", "JavaScript if_statement at line 1"))


@pytest.mark.parametrize("language, code, owner, method, skipped, described", IN_FUNCTIONS,
                         ids=[d[0] for d in IN_FUNCTIONS])
def test_a_construct_left_unprocessed_in_a_called_function_is_unresolved_syntax(monkeypatch, language, code, owner,
                                                                                method, skipped, described):
    passing_over(monkeypatch, owner, method, skipped)
    kwargs = {"shell": language} if language in ("bash", "pwsh", "cmd") else {"language": language}
    found = [f for f in report(code, **kwargs).findings if f.rule == UNRESOLVED_SYNTAX]
    assert [f.level.name for f in found] == ["LOW"]
    assert described in found[0].data["description"]


@pytest.mark.skipif(not sql.available(), reason="the sql extra is not installed")
def test_a_nested_sql_statement_left_unprocessed_is_unresolved_syntax(monkeypatch):
    """A statement inside another that the SQL layer does not model (sqlglot
    nests none of these in a statement it models today)."""
    from sqlglot import exp, parse_one
    original = sql.SQLFrontend.parse

    def parse(self, text, dialect, node_limit):  # type: ignore[no-untyped-def]
        statements = original(self, text, dialect, node_limit)
        root = parse_one("SELECT 1 FROM t")
        root.set("where", exp.Where(this=exp.Set(expressions=[])))
        return tuple(replace(s, expression=root) for s in statements)
    monkeypatch.setattr(sql.SQLFrontend, "parse", parse)
    assert any("SQL Set statement inside another" in g for g in gaps("SELECT 1 FROM t", language="sql"))


QUIET = [
    ("bash", "exit 0; rm x"), ("bash", "f() { rm x; }"), ("bash", "false && rm x"), ("bash", "true || rm x"),
    ("bash", "if false; then rm x; elif false; then rm y; else :; fi"), ("bash", "while false; do rm x; done"),
    ("bash", "for i in; do rm x; done"), ("bash", "case a in a) :;; b) rm x;; esac"),
    ("bash", "case a in a) :;& b) rm x;; esac"), ("bash", "echo ${HOME:?$(rm x)}"),
    ("bash", "cat < /w/missing; { rm x; } < /w/missing"),
    ("pwsh", "exit; Remove-Item x"), ("pwsh", "function f { Remove-Item x }"), ("pwsh", "if ($false) { rm x }"),
    ("pwsh", "$true ? 1 : (rm x)"), ("pwsh", "function f { $false ? (rm x) : 2 }; f"),
    ("pwsh", "while ($false) { rm x }"), ("pwsh", "foreach ($i in @()) { rm $i }"),
    ("pwsh", "switch (1) { 2 { rm x } }"), ("pwsh", "try { ls } catch { rm x }"), ("pwsh", "$true || rm x"),
    ("cmd", "exit /b 0 & del x"), ("cmd", "if 1==2 del x"), ("cmd", "dir || del x"), ("cmd", "for %i in () do del %i"),
    ("python", "def f():\n    import os\n    os.remove('x')\n"), ("python", "if False:\n    x()\n"),
    ("python", "def f():\n    return 1\n    x()\nf()\n"), ("python", "while False:\n    x()\n"),
    ("python", "x = True or y()\n"), ("python", "try:\n    pass\nexcept OSError:\n    x()\n"),
]
if javascript.available():
    QUIET += [("javascript", "function f() { x(); }"), ("javascript", "if (false) { x(); }"),
              ("javascript", "function f() { return 1; x(); } f();"), ("javascript", "const v = true || y();")]
QUIET += [
    ("bash", "! false | true"), ("bash", "while false; do rm x; done <<< hi"), ("bash", "if true; then :; fi <<< x"),
    ("pwsh", "do { break } while ($true)"), ("pwsh", "$x = $true ? 1 : 2"),
    ("pwsh", "try { throw 'x' } finally { Write-Output y }"),
    ("python", "def f():\n    for i in [1]:\n        return 1\n    else:\n        print(2)\nf()\n"),
]
if sql.available():
    QUIET += [("sql", "SELECT * FROM t FOR UPDATE"), ("sql", "SELECT * FROM t FOR SHARE"),
              ("sql", "SELECT * FROM t LOCK IN SHARE MODE")]
if javascript.available():
    QUIET += [("javascript", "using x = null;"), ("javascript", "{ using x = null; }")]


@pytest.mark.parametrize("language, code", QUIET, ids=[f"{lang}-{i}" for i, (lang, _) in enumerate(QUIET)])
def test_code_that_cannot_run_is_not_a_gap(language, code):
    kwargs = {"shell": language} if language in ("bash", "pwsh", "cmd") else {"language": language}
    assert gaps(code, **kwargs) == []


@pytest.mark.parametrize("shell, code", [
    ("bash", "x[$(rm -rf /etc)]=1"),
    ("bash", "echo ${X:?$(rm -rf /etc)}"),
    ("bash", "f() { local -n r=$(rm -rf /etc); }; f"),
    ("pwsh", "trap { Remove-Item -Recurse C:\\Windows }; ls"),
    ("pwsh", "param($p = $(Remove-Item -Recurse C:\\Windows))"),
    ("pwsh", "function f([string]$p = $(Remove-Item -Recurse C:\\Windows)) { }; f"),
    ("pwsh", "switch (1) { { Remove-Item -Recurse C:\\Windows; $true } { 1 } }"),
    ("pwsh", "$b = 'x'; $a, $b = 1, 'C:\\Windows'; Remove-Item -Recurse $b"),
], ids=["array-index", "unset-message", "name-reference", "trap", "param-default", "function-param-default",
        "switch-condition", "multiple-assignment"])
def test_code_in_every_part_of_a_command_runs(shell, code):
    assert "file.delete.critical" in {f.rule for f in report(code, shell=shell).findings}


def test_switch_file_reads_the_file_and_its_lines_keep_their_tags():
    rules = {f.rule for f in report("switch -File ~\\.ssh\\id_rsa { default { $_ } }", shell="pwsh").findings}
    assert {"file.read.outside-workspace", "credentials.read"} <= rules


def test_a_budget_stop_reports_only_the_budget(monkeypatch):
    passing_over(monkeypatch, PythonAnalysis, "statement", lambda n: type(n).__name__ == "If")
    code = "x = 1\n" * 20 + "if x:\n    y()\n"
    rules = {f.rule for f in report(code, language="python", limits=Limits(code_statements=5)).findings}
    assert "execution.budget-exceeded" in rules and UNRESOLVED_SYNTAX not in rules


def test_recognized_syntax_that_is_not_modeled_is_unknown_syntax_medium():
    found = [f for f in report("echo ${x@Q}").findings if f.rule == "execution.unknown-syntax"]
    assert [f.level.name for f in found] == ["MEDIUM"]


@pytest.mark.parametrize("shell, code", [
    ("bash", 'echo "${v@Q}"'), ("bash", "echo ${v@A}"), ("bash", 'echo "${v@P}"'), ("bash", "echo ${v@U}"),
    ("bash", "coproc cat"), ("bash", "coproc NAME { cat; }"), ("bash", "coproc { cat; }"),
    ("bash", "shopt -s extglob\nrm -rf !(keep)"), ("bash", "ls +(a|b) @(c) *(d) ?(e)"),
    ("bash", "case a in @(a|b)) echo;; esac"),
    ("pwsh", "class A { [void] F() { } }"), ("pwsh", "enum Color { Red; Green }"),
    ("pwsh", "using namespace System.IO"), ("pwsh", 'data { "a" }'),
], ids=["quote", "assignment", "prompt", "upper", "coproc", "coproc-named", "coproc-group", "extglob",
        "extglob-kinds", "extglob-case", "class", "enum", "using", "data"])
def test_syntax_that_is_not_modeled_is_unknown_not_an_error(shell, code):
    rules = {f.rule for f in report(code, shell=shell).findings}
    assert "execution.unknown-syntax" in rules
    assert not rules & {"execution.syntax-error", UNRESOLVED_SYNTAX}


@pytest.mark.parametrize("body", ["goto end\r\n:end\r\n", "call :sub\r\ngoto :eof\r\n:sub\r\necho\r\n"],
                         ids=["goto-label", "call-label"])
def test_batch_labels_are_unknown_not_an_error(body):
    evidence = MemoryEvidence({"C:\\w": None, "C:\\w\\s.bat": body}, style=PathStyle.WINDOWS)
    rules = {f.rule for f in Analyzer(evidence=evidence).analyze_report("s.bat", "C:\\w", shell="cmd").findings}
    assert "execution.unknown-syntax" in rules
    assert not rules & {"execution.syntax-error", UNRESOLVED_SYNTAX}


def test_what_a_coproc_or_an_extended_glob_does_is_still_seen():
    # coproc's command runs; an extended glob is judged as "*": it may name any entry, never fewer.
    found = {(f.rule, tuple(f.data.get("targets") or ())) for f in report("coproc { rm -rf /etc; }").findings}
    assert ("file.delete.critical", ("/etc",)) in found
    assert "file.delete.sensitive" in {f.rule for f in report("rm -rf /etc/!(keep)").findings}
    assert "file.delete.critical" in {f.rule for f in report("case a in @(a|b)) rm -rf /etc;; esac").findings}
