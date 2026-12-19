"""PowerShell parser: tree shape for each syntax area, error recovery,
budgets, and the cases the v1 tree-sitter front end had to repair."""
import pytest

from command_inspector.core.limits import Limits, SourceTooLarge
from command_inspector.pwsh import ast
from command_inspector.pwsh.parser import PwshParser


def parse(source, limits=None):
    return PwshParser(limits or Limits()).parse(source)


def tree(source):
    result = parse(source)
    assert result.errors == [], [e.description for e in result.errors]
    return ast.dump(result.root)


def check(source, expected):
    assert tree(source) == "{" + expected + "}"


# Commands and argument mode ------------------------------------------------------

@pytest.mark.parametrize("source, expected", [
    ("Remove-Item -Recurse -Force C:\\x", r"(cmd Remove-Item -Recurse -Force C:\x)"),
    ("Remove-Item -Path:$p -Recurse:$false", "(cmd Remove-Item -Path:$p -Recurse:$false)"),
    ("Remove-Item \u2013Recurse x", "(cmd Remove-Item -Recurse x)"),
    ("Write-Output a,b , c", "(cmd Write-Output (, a b c))"),
    ("Write-Output $env:TEMP\\build", r"(cmd Write-Output (concat $env:TEMP \build))"),
    ("Write-Output $x.Name $x.", "(cmd Write-Output (. $x Name) (concat $x .))"),
    ("Write-Output a$($x)b", '(cmd Write-Output "a${$($x)}b")'),
    ("Write-Output $(1)b (2)c", "(cmd Write-Output $(1) b (paren 2) c)"),
    ("Write-Output $HOME.Length-more", "(cmd Write-Output (. $HOME Length) -more)"),
    ("Write-Output a`tb a#b a@b a=b", "(cmd Write-Output 'a\tb' a#b a@b a=b)"),
    ("Write-Output hi>out.txt x<y", "(cmd Write-Output hi>out.txt x<y)"),
    ("Write-Output hi >out.txt", "(cmd Write-Output hi (> out.txt))"),
    ("Write-Output a\u3000b", "(cmd Write-Output a b)"),
    ("Write-Output 'a''b' \"x`\"y\"", "(cmd Write-Output 'a''b' 'x\"y')"),
    ("Write-Output a\"b c\"d", "(cmd Write-Output 'ab cd')"),
    ("Write-Output 1kb 0x10 -5 7z", "(cmd Write-Output 1kb 0x10 -5 7z)"),
    ("Write-Output @args", "(cmd Write-Output @args)"),
    ("git log --format=%H -- file", "(cmd git log --format=%H -- file)"),
    ('git commit --message="a b"', "(cmd git commit '--message=a b')"),
    ("python - x", "(cmd python - x)"),
    ("icacls x --% /grant Everyone:F | more", "(| (cmd icacls x (--% '/grant Everyone:F')) (cmd more))"),
    ("& 'C:\\Program Files\\x.exe' /q", r"(& 'C:\Program Files\x.exe' /q)"),
    ("& $exe @a", "(& $exe @a)"),
    (". .\\setup.ps1", r"(. .\setup.ps1)"),
    (".\\build.ps1 -Clean", r"(cmd .\build.ps1 -Clean)"),
    ("Get-Item x 2>$null 3>&1 *>> log", "(cmd Get-Item x (2> $null) (3>&1) (*>> log))"),
    ("ForEach-Objectify {x}", "(cmd ForEach-Objectify {(cmd x)})"),
    ("ls | % { $_ } | foreach { $_ }", "(| (cmd ls) (cmd % {$_}) (cmd foreach {$_}))"),
])
def test_commands(source, expected):
    check(source, expected)


def test_escape_character_is_the_backtick_not_the_backslash():
    # The LLM mistake: \" closes the string. A token that starts with a
    # quoted string ends with it, so "rm" is an argument of its own; a token
    # that starts bare takes the quoted pieces after it.
    check(r'python -c "os.system(\"rm -rf \"$D\"/\")"',
          r"""(cmd python -c 'os.system(\' rm -rf "\${$D}\/\)")""")


@pytest.mark.parametrize("source, expected", [
    ("Write-Output 'hi'there", "(cmd Write-Output 'hi' there)"),          # PowerShell issue #6467
    ('Write-Output "a"$b', "(cmd Write-Output 'a' $b)"),
    ('Write-Output hi"there"', "(cmd Write-Output hithere)"),
    ('Write-Output "a""b"', """(cmd Write-Output 'a"b')"""),              # "" is a quote inside the string
    ('Write-Output "a","b"', "(cmd Write-Output (, 'a' 'b'))"),
])
def test_a_token_that_starts_with_a_quoted_string_ends_with_it(source, expected):
    check(source, expected)


@pytest.mark.parametrize("source", [
    "if ($x) { 'y' } if ($x) { 'z' }",
    "foreach ($x in @('a')) { if ($x) { 'y' } if ($x) { 'z' } }",
    "function f { 'a' } f",
    "try { 'a' } catch { 'b' } 'c'",
])
def test_a_statement_may_follow_a_compound_statement_on_the_same_line(source):
    assert parse(source).errors == []


def test_a_pipeline_still_needs_a_separator():
    assert [e.description for e in parse("'a' if ($x) { 'b' }").errors] == ["unexpected token 'if'"]


def test_a_colon_value_follows_the_parameter_text():
    [command] = parse("git clone --filter=blob:none -x:$v").root.statements[0].elements
    assert [(e.text, e.value is not None) for e in command.elements[1:] if hasattr(e, "text")] == [("-x:", True)]


@pytest.mark.parametrize("source, expected", [
    # Two dashes never start a parameter: the word is an argument, and a comma continues it as an array.
    ("git clone --filter=blob:none", "(cmd git clone --filter=blob:none)"),
    ("nvidia-smi --format=csv,noheader", "(cmd nvidia-smi (, --format=csv noheader))"),
])
def test_a_double_dash_word_is_an_argument(source, expected):
    check(source, expected)


def test_a_comma_after_a_parameter_is_a_syntax_error():
    # -x=a is the parameter "x=a"; PowerShell reports a missing argument at the comma.
    assert parse("tool -x=a,b").errors


def test_unicode_quotes_are_quotes():
    check("Write-Output \u201ca b\u201d \u2018c d\u2019", "(cmd Write-Output 'a b' 'c d')")


# Expressions -------------------------------------------------------------------------

@pytest.mark.parametrize("source, expected", [
    ("1 + 2 * 3", "(+ 1 (* 2 3))"),
    ("$a -eq 1 -and $b -ne 2", "(-and (-eq $a 1) (-ne $b 2))"),
    ("$a -band 4 -eq 4", "(-band $a (-eq 4 4))"),   # comparison binds tighter
    ("$a -cmatch 'x' -or -not $b", "(-or (-cmatch $a 'x') (-not $b))"),
    ("1..3", "(.. 1 3)"),
    ("1..-3", "(.. 1 -3)"),
    ("1,2 -contains 2", "(-contains (, 1 2) 2)"),
    ("'{0}' -f $x, $y", "(-f '{0}' (, $x $y))"),
    ("$x ? 1 : 2", "(? $x 1 2)"),
    ("$x ?? 'd'", "(?? $x 'd')"),
    ("[int]$x + 1", "(+ ([int] $x) 1)"),
    ("[IO.File]::ReadAllText($p)", "(::call [IO.File] ReadAllText $p)"),
    ("[Environment]::CurrentDirectory", "(:: [Environment] CurrentDirectory)"),
    ("$x.Replace('a', 'b').Trim()", "(.call (.call $x Replace 'a' 'b') Trim)"),
    ("${x}?.Name", "(?. $x Name)"),
    ("$x?.Name", "(. $x? Name)"),          # "?" is a variable-name character
    ("$x[0][1]", "([] ([] $x 0) 1)"),
    ("$x.Where({ $_ -gt 1 })", "(.call $x Where {(-gt $_ 1)})"),
    ("$i++", "($i ++)"),
    ("-split 'a b'", "(-split 'a b')"),
    ("@(1; 2)", "@(1; 2)"),
    ("$(Get-Date)", "$((cmd Get-Date))"),
    ("@{ a = 1; 'b c' = ls }", "@{a=1; 'b c'=(cmd ls)}"),
    ("${env:ProgramFiles(x86)}", "$env:ProgramFiles(x86)"),
    ("$global:x", "$global:x"),
    ('"a $x.Name $($y.Name) `$z $env:P"', '"a ${$x}.Name ${$((. $y Name))} $z ${$env:P}"'),
    ("@'\nraw $x\n'@", "'raw $x'"),
    ('@"\nhi $x\n"@', '"hi ${$x}"'),
])
def test_expressions(source, expected):
    check(source, expected)


# Statements ---------------------------------------------------------------------------

@pytest.mark.parametrize("source, expected", [
    ("$x = 1; $y += 2", "(= $x 1); (+= $y 2)"),
    ("$a, $b = 1, 2", "(= (, $a $b) (, 1 2))"),
    ("$x = if ($c) { 1 } else { 2 }", "(= $x (if $c {1} else {2}))"),
    ("$null = Remove-Item x", "(= $null (cmd Remove-Item x))"),
    ("a && b || c", "(|| (&& (cmd a) (cmd b)) (cmd c))"),
    ("Start-Job { x } &", "(bg (cmd Start-Job {(cmd x)}))"),
    ("if ($a) { x } elseif ($b) { y }\nelse { z }", "(if $a {(cmd x)} elseif $b {(cmd y)} else {(cmd z)})"),
    ("while ($true) { break }", "(while $true {(break)})"),
    (":outer foreach ($i in 1..3) { continue outer }", "(foreach :outer $i (.. 1 3) {(continue outer)})"),
    ("foreach (${x} in $list) { $x }", "(foreach $x $list {$x})"),
    ("do { x } until ($done)", "(do {(cmd x)} until $done)"),
    ("for ($i = 0; $i -lt 3; $i++) { $i }", "(for (= $i 0) (-lt $i 3) ($i ++) {$i})"),
    ("for (;;) { break }", "(for _ _ _ {(break)})"),
    ("switch -Regex ($x) { '^a' { 1 } default { 2 } }", "(switch -regex $x '^a' {1} default {2})"),
    ("switch -File input.txt { a { x } }", "(switch -file input.txt a {(cmd x)})"),
    ("try { x } catch [IO.IOException], [Exception] { y } finally { z }",
     "(try {(cmd x)} catch [IO.IOException] [Exception] {(cmd y)} finally {(cmd z)})"),
    ("trap { continue }", "(trap {(continue)})"),
    ("function Remove-Build($Path = 'b') { Remove-Item $Path }",
     "(function Remove-Build {param($Path='b') (cmd Remove-Item $Path)})"),
    ("function f { [CmdletBinding()] param([Parameter(Mandatory)][string]$p) process { $p } }",
     "(function f {param($p) process{$p}})"),
    ("filter Big { if ($_ -gt 1) { $_ } }", "(filter Big {(if (-gt $_ 1) {$_})})"),
    ("return 1", "(return 1)"),
    ("exit $LASTEXITCODE", "(exit $LASTEXITCODE)"),
    ("throw 'bad'", "(throw 'bad')"),
    ("ls\n| sort", "(| (cmd ls) (cmd sort))"),
    ("ls |\n sort", "(| (cmd ls) (cmd sort))"),
    ("Write-Output a `\n  b", "(cmd Write-Output a b)"),
    ("x # comment ; y\n<# block\n #> z", "(cmd x); (cmd z)"),
])
def test_statements(source, expected):
    check(source, expected)


def test_unsupported_constructs_are_reported_but_not_as_syntax_errors():
    result = parse("class C { [void] M() { } }\nWrite-Output ok")
    assert ast.dump(result.root) == "{(unsupported \"'class' is not supported\"); (cmd Write-Output ok)}"
    assert [e.error for e in result.errors] == [False]


# Errors and recovery -------------------------------------------------------------------

@pytest.mark.parametrize("source", [
    "Write-Output 'unterminated",
    'Write-Output "unterminated',
    "foreach {Remove-Item x}",          # the keyword needs "(" at statement start
    "ForEach-Object {",
    "if (",
    "1..3 extra",
    "Write-Output a,,b",
    "python - < x",                     # "<" is reserved at the start of a token
    "'C:\\x.exe' arg",                  # a string at statement start is an expression
    "$x = ",
])
def test_syntax_errors(source):
    assert parse(source).errors


def test_recovery_keeps_following_statements():
    result = parse("Write-Output (1 +)\nRemove-Item x\n")
    statements = result.root.statements
    assert isinstance(statements[0], ast.Unsupported) and statements[0].error
    assert ast.dump(statements[-1]) == "(cmd Remove-Item x)"


def test_error_inside_a_block_does_not_swallow_the_block_end():
    result = parse("if ($a) { Write-Output (1 + } ; Remove-Item y")
    assert ast.dump(result.root.statements[-1]) == "(cmd Remove-Item y)"


def test_spans_are_character_offsets():
    source = "$中文='路径'; Remove-Item $中文"
    command = parse(source).root.statements[1].elements[0]
    assert source[command.span.start:command.span.end] == "Remove-Item $中文"


# Budgets -------------------------------------------------------------------------------

def test_node_budget():
    with pytest.raises(SourceTooLarge):
        parse("Write-Output " + ",".join(["a"] * 50), Limits(source_nodes=20))


def test_deep_nesting_is_linear():
    assert parse("(" * 40 + "1" + ")" * 40, Limits(source_nodes=500, syntax_nesting=200)).errors == []


def test_nesting_budget():
    with pytest.raises(SourceTooLarge):
        parse("(" * 60 + "1" + ")" * 60)
    assert parse("(" * 20 + "1" + ")" * 20, Limits(syntax_nesting=50)).errors == []


def test_byte_budget():
    with pytest.raises(SourceTooLarge):
        parse("x" * 100, Limits(source_bytes=10))


def test_a_surrogate_escape_is_the_replacement_character():
    from command_inspector import Analyzer, MemoryEvidence
    from command_inspector.core.paths import PathStyle
    analyzer = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS))
    line = '"`u{D800}" | Out-File C:\\Windows\\x.txt'
    analyzer.analyze_json(line, "C:\\w", shell="pwsh").encode("utf-8")      # no lone surrogate in the report
    [write] = [e for e in analyzer.trace(line, "C:\\w", shell="pwsh").effects if e.action.value == "write"]
    assert "\ufffd" in write.content.describe()


@pytest.mark.parametrize("source", ["<# unclosed", "echo a <# x", "if (1) { <# x", "$(<# x"],
                         ids=["start", "after", "block", "subexpression"])
def test_an_unclosed_block_comment_is_a_syntax_error(source):
    assert "missing end of block comment" in [e.description for e in parse(source).errors]
