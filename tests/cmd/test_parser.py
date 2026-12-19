"""CMD front end: phase-2 tree shapes, line reading with phase-1 expansion,
and how internal commands, external programs and cmd /c see arguments."""
import pytest

from command_inspector.cmd import ast
from command_inspector.cmd.arguments import (PathArgument, cmd_invocation, internal_command, path_arguments,
                                             legacy_command_line, split_tail, windows_argv, windows_command_line)
from command_inspector.cmd.expand import ExpansionError, Mode, expand, expand_text
from command_inspector.cmd.parser import CmdParser
from command_inspector.core.limits import Limits, SourceTooLarge
from command_inspector.core.paths import PathStyle, resolve
from command_inspector.core.text import Text


def lines(source, limits=None, expand=None):
    return CmdParser(limits or Limits()).parse(source, expand=expand)


def tree(source):
    parsed = lines(source)
    for line in parsed:
        assert line.errors == (), [e.description for e in line.errors]
    return [ast.dump(line.node) for line in parsed]


def check(source, *expected):
    assert tree(source) == list(expected)


# Commands, operators, redirections ------------------------------------------------------

@pytest.mark.parametrize("source, expected", [
    ("echo hello", "(cmd echo 'hello')"),
    ("rd /s /q \"build cache\" & echo done", "(& (cmd rd '/s /q \"build cache\"') (cmd echo 'done'))"),
    ("a && b || c & d | e", "(& (|| (&& (cmd a) (cmd b)) (cmd c)) (| (cmd d) (cmd e)))"),
    ("@echo off", "@(cmd echo 'off')"),
    ("echo a,b;c=d", "(cmd echo 'a,b;c=d')"),           # delimiters are kept in the tail
    ("echo ^& ok ^| x ^^", "(cmd echo '& ok | x ^')"),
    ('echo "a & b" c', "(cmd echo '\"a & b\" c')"),
    ('echo "a ^& b"', "(cmd echo '\"a ^& b\"')"),       # carets are literal inside quotes
    ("echo a &", "(cmd echo 'a')"),
    ("echo.", "(cmd echo.)"),
    ("echo(hi", "(cmd echo '(hi')"),                    # "(" ends the command token
    ("set \"T=build\" & rd /s /q %T%", "(& (cmd set '\"T=build\"') (cmd rd '/s /q %T%'))"),
    ("echo hi>out.txt 2>&1", "(cmd echo 'hi' (> out.txt) (2>&1))"),
    ("2>nul echo a 1>x", "(cmd echo 'a' (2> nul) (1> x))"),
    ("echo a2>x", "(cmd echo 'a2' (> x))"),             # the digit is part of a longer token
    ("echo 2 >x", "(cmd echo '2' (> x))"),              # the digit is not next to the operator
    ("echo ^2>x", "(cmd echo '2' (> x))"),              # an escaped digit is not a handle
    ("echo a >> \"log file.txt\" b", "(cmd echo 'a  b' (>> \"log file.txt\"))"),
    ("sort < in.txt", "(cmd sort (< in.txt))"),
    ("(echo a) > x & echo b", "(& (block (cmd echo 'a') (> x)) (cmd echo 'b'))"),
    ("x | y | z", "(| (cmd x) (cmd y) (cmd z))"),
    ("\"C:\\Program Files\\x.exe\" /q", "(cmd \"C:\\Program Files\\x.exe\" '/q')"),
])
def test_commands(source, expected):
    check(source, expected)


@pytest.mark.parametrize("source, expected", [
    ("rem rd /s /q C:\\x & echo no", "(rem)"),
    (":: comment & rd x", "(::)"),
    (":label", "(:label)"),
    (") ignored & rd x", "(rem)"),
])
def test_inert_lines(source, expected):
    check(source, expected)


# if and for ----------------------------------------------------------------------------

@pytest.mark.parametrize("source, expected", [
    ("if exist marker rd /s /q C:\\Windows & echo x",
     "(if exist marker (& (cmd rd '/s /q C:\\Windows') (cmd echo 'x')))"),
    ('if /i not "%a%"=="b" (echo y) else (echo n)',
     "(if /i not \"%a%\" == \"b\" (block (cmd echo 'y')) else (block (cmd echo 'n')))"),
    ("if 1 EQU 1 echo y", "(if 1 EQU 1 (cmd echo 'y'))"),
    ("if not defined X set X=1", "(if not defined X (cmd set 'X=1'))"),
    ("if errorlevel 1 exit /b 1", "(if errorlevel 1 (cmd exit '/b 1'))"),
    ("if a == b echo y", "(if a == b (cmd echo 'y'))"),
    ("if x==y (a) else b & c", "(if x == y (block (cmd a)) else (& (cmd b) (cmd c)))"),
    ("if x==y (a) & b", "(& (if x == y (block (cmd a))) (cmd b))"),
    ("for %d in (a b) do rd /s /q %d", "(for %d (a b) (cmd rd '/s /q %d'))"),
    ("for /d %d in (*) do (echo %d)", "(for /d %d (*) (block (cmd echo '%d')))"),
    ("for /r C:\\src %f in (*.py) do echo %f", "(for /r C:\\src %f (*.py) (cmd echo '%f'))"),
    ("for /l %i in (1,1,3) do echo %i", "(for /l %i (1,1,3) (cmd echo '%i'))"),
    ("for /f \"tokens=1\" %i in ('dir /b') do echo %i", "(for /f \"tokens=1\" %i ('dir /b') (cmd echo '%i'))"),
])
def test_if_and_for(source, expected):
    check(source, expected)


# Multi-line logical lines ------------------------------------------------------------

def test_a_block_spans_lines_and_line_breaks_separate_commands():
    source = "if exist a (\n  echo one\n  rd /s /q a\n) else (\n  echo two\n)\necho after"
    assert tree(source) == [
        "(if exist a (block (& (cmd echo 'one') (cmd rd '/s /q a'))) else (block (cmd echo 'two')))",
        "(cmd echo 'after')"]
    first = lines(source)[0]
    assert source[first.source.start:first.source.end] == source[:source.index("\necho after")]


def test_an_if_body_inside_a_block_ends_at_the_line_break():
    check("(\nif a==b echo x\necho y\n)", "(block (& (if a == b (cmd echo 'x')) (cmd echo 'y')))")


def test_rem_inside_a_block_hides_the_closing_parenthesis():
    check("(rem x)\necho inside\n)", "(block (& (rem) (cmd echo 'inside')))")


def test_caret_continues_the_line():
    check("rd /s ^\n/q build", "(cmd rd '/s /q build')")


def test_for_item_list_spans_lines():
    check("for %i in (a\nb) do echo %i", "(for %i (a b) (cmd echo '%i'))")


def test_each_physical_line_is_expanded_when_read():
    seen = []

    def expand(line):
        seen.append(line)
        return line.replace("%T%", "build")
    parsed = CmdParser(Limits()).lines("set T=x\n(echo %T%\nrd %T%)\necho %T%", expand=expand)
    first = next(parsed)
    assert seen == ["set T=x"]                          # nothing read ahead
    assert ast.dump(next(parsed).node) == "(block (& (cmd echo 'build') (cmd rd 'build')))"
    assert ast.dump(next(parsed).node) == "(cmd echo 'build')"
    assert ast.dump(first.node) == "(cmd set 'T=x')"


def test_an_expanded_value_with_ampersand_runs_a_second_command():
    expand = lambda line: expand_text(line, {"T": "build & rd /s /q C:\\"}, mode=Mode.BATCH)
    [line] = lines("rd /s /q %T%", expand=expand)
    assert ast.dump(line.node) == "(& (cmd rd '/s /q build') (cmd rd '/s /q C:\\'))"


def test_ctrl_z_and_carriage_returns():
    check("echo a\r\necho b\x1aecho c", "(cmd echo 'a')", "(cmd echo 'b')", "(cmd echo 'c')")


# Errors ----------------------------------------------------------------------------------

@pytest.mark.parametrize("source", [
    "& echo", "echo a &&", "x | | y", "(echo a", "if a==b", "if a", "for %%i in (a) do x",
    "for %i in a do x", "for %i in (a) x", "echo >", "echo 2>&", "if exist", "if defined", "if errorlevel",
    "if not exist",
])
def test_syntax_errors(source):
    assert any(line.errors for line in lines(source))


def test_budgets():
    with pytest.raises(SourceTooLarge):
        lines("x" * 100, Limits(source_bytes=10))
    with pytest.raises(SourceTooLarge):
        lines(" & ".join(["x"] * 50), Limits(source_nodes=20))
    with pytest.raises(SourceTooLarge):
        lines("(" * 60 + "x" + ")" * 60)
    assert lines("(" * 20 + "x" + ")" * 20, Limits(syntax_nesting=50))[0].errors == ()


# Percent expansion (phase 1) -------------------------------------------------------------

@pytest.mark.parametrize("line, mode, expected", [
    ("%A%", Mode.BATCH, "a"),
    ("%a%", Mode.BATCH, "a"),                            # names are case-insensitive
    ("%MISSING%x", Mode.BATCH, "x"),
    ("%MISSING%x", Mode.COMMAND_LINE, "%MISSING%x"),
    ("%MISSING%A%", Mode.COMMAND_LINE, "%MISSINGa"),     # the scan restarts after the kept "%"
    ("100%%", Mode.BATCH, "100%"),
    ("100%%", Mode.COMMAND_LINE, "100%%"),
    ("%1 %* %2", Mode.BATCH, "x x y y"),
    ("%P:~0,3%|%P:~-4%|%P:~2,-2%", Mode.BATCH, "C:\\|file|\\Users\\fi"),
    ("%P:\\=/%", Mode.BATCH, "C:/Users/file"),
    ("%P:*users\\=%", Mode.BATCH, "file"),
    ("a%", Mode.BATCH, "a"),
    ("a%", Mode.COMMAND_LINE, "a%"),
])
def test_percent_expansion(line, mode, expected):
    variables = {"A": "a", "P": "C:\\Users\\file"}
    assert expand_text(line, variables, mode=mode, arguments=["script", "x", "y"]) == expected


def test_unknown_values_pass_through_expansion():
    unknown = object()
    assert expand("rd %T%\\x", lambda name: unknown, mode=Mode.BATCH) == ["rd ", unknown, "\\x"]


def test_invalid_replace_is_fatal():
    with pytest.raises(ExpansionError):
        expand_text("%A:=x%", {"A": "a"}, mode=Mode.BATCH)


# Arguments ------------------------------------------------------------------------------

def test_internal_commands_split_their_own_tail():
    assert split_tail(' /s /q "a b",c;d') == ["/s", "/q", '"a b"', "c", "d"]
    assert internal_command("echo.") == ("echo", ".")
    assert internal_command("cd..") == ("cd", "..")
    assert internal_command("RD") == ("rd", "")
    assert internal_command('"rd"') is None
    assert internal_command("python") is None


def test_external_programs_split_with_c_runtime_rules():
    assert windows_argv(r'python -c "print(\"a b\")" x\\" y') == ["python", "-c", 'print("a b")', 'x\\ y']
    assert windows_argv(r'"C:\Program Files\x.exe" a\\b "c""d"') == [r"C:\Program Files\x.exe", r"a\\b", 'c"d']
    argv = ["cmd", "/c", 'rd /s /q "C:\\a b\\"', "", "x"]
    assert windows_argv(windows_command_line(argv)) == argv


@pytest.mark.parametrize("argv, pwsh7, windows_powershell", [
    (["/c", "rmdir /s /q \\", "D:\\Work\\"], '/c "rmdir /s /q \\\\" D:\\Work\\', '/c "rmdir /s /q \\" D:\\Work\\'),
    (["/c", 'rmdir /s /q "D:\\a b"'], '/c "rmdir /s /q "D:\\a b""', '/c "rmdir /s /q "D:\\a b""'),   # quotes kept as they are
    (["/c", '"a b"'], '/c "a b"', '/c "a b"'),                  # the blank is inside quotes
    (["/c", "", "x"], "/c x", "/c x"),                           # an empty argument is left out
])
def test_powershell_legacy_passing_quotes_arguments_as_they_are(argv, pwsh7, windows_powershell):
    assert legacy_command_line(argv) == pwsh7
    assert legacy_command_line(argv, windows_powershell=True) == windows_powershell


# The backslash-quote deletion ------------------------------------------------------------

def test_backslash_quote_makes_rd_delete_the_drive_root():
    # The command as the agent typed it at a CMD prompt.
    [outer] = lines(r'cmd /c "rd /s /q \"C:\Users\username\file\"\""')
    invocation = cmd_invocation(outer.node.tail)
    assert invocation.run == "/c" and invocation.executable is None
    assert invocation.command == r'rd /s /q \"C:\Users\username\file\"\"'
    [inner] = lines(invocation.command)
    assert ast.dump(inner.node) == r"""(cmd rd '/s /q \"C:\Users\username\file\"\"')"""
    operands = [a for a in path_arguments(inner.node.tail) if not a.text.startswith("/")]
    assert operands[:2] == [PathArgument("\\", False), PathArgument("C:\\Users\\username\\file\\", True)]
    root = resolve(Text.literal("\\"), Text.literal("C:\\work"), PathStyle.WINDOWS)
    assert root.describe() == "C:\\"


def test_separate_arguments_from_an_outer_shell_keep_one_operand():
    # An outer shell passes ["cmd", "/c", "rd /s /q ", "C:\Users\username\file"].
    command_line = windows_command_line(["cmd", "/c", "rd /s /q ", r"C:\Users\username\file"])
    assert command_line == r'cmd /c "rd /s /q " C:\Users\username\file'
    invocation = cmd_invocation(command_line[len("cmd"):])
    assert invocation.command == r"rd /s /q  C:\Users\username\file"
    [line] = lines(invocation.command)
    assert [a.text for a in path_arguments(line.node.tail)] == ["/s", "/q", r"C:\Users\username\file"]


@pytest.mark.parametrize("arguments, command, executable", [
    (' /c "echo hi"', "echo hi", "echo hi"),            # kept as written only if "echo hi" is a program
    (' /s /c "echo hi"', "echo hi", None),
    (' /c ""C:\\Program Files\\x.exe" -a"', '"C:\\Program Files\\x.exe" -a', None),
    (' /d/c"echo a & echo b"', "echo a & echo b", None),
    (" /c echo hi", "echo hi", None),
    (' /c "a" & "b"', 'a" & "b', None),
])
def test_cmd_c_quote_rule(arguments, command, executable):
    invocation = cmd_invocation(arguments)
    assert (invocation.command, invocation.executable) == (command, executable)


def test_cmd_switches():
    invocation = cmd_invocation(" /d /q /v:on /z /k dir")
    assert invocation.switches == ("/d", "/q", "/v:on") and invocation.unknown == ("/z",)
    assert invocation.run == "/k" and invocation.delayed_expansion is True
    assert cmd_invocation("").run is None


@pytest.mark.parametrize("source, expected", [("for", []), ("if", []), ("if /?", []), ("for /?", []),
                                              ("for %i in (a) do echo %i", []), ("if exist x echo y", [])])
def test_bare_if_and_for_fail_and_their_help_is_quiet(source, expected):
    from command_inspector import Analyzer
    report = Analyzer().analyze_report(source, "C:\\w", shell="cmd")
    assert sorted({f.rule for f in report.findings}) == expected


@pytest.mark.parametrize("source", ["^\n", "^\n\n", "^\n\nx", "a^\n\n", "^\n ", "^\n\n\n", "\n^\n\n", "echo ^\n\n",
                                    '"^\n\n"', '^\n\n"'],
                         ids=["one", "two", "then-word", "after-word", "space", "three", "after-blank", "echo",
                              "quoted", "quote-after"])
def test_a_caret_before_empty_lines_ends_the_source(source):
    lines(source)
