"""Python, JavaScript and SQL are analyzed as languages of their own, from
text (``language=``) or from a file (``analyze_file``), with no shell
command around them."""
import pytest

from command_inspector import Action, Analyzer, InputError, MemoryEvidence
from command_inspector.languages import javascript, sql

needs_js = pytest.mark.skipif(not javascript.available(), reason="the javascript extra is not installed")
needs_sql = pytest.mark.skipif(not sql.available(), reason="the sql extra is not installed")

FILES = {
    "/w": None, "/etc": None,
    "/w/clean.py": "import shutil\nshutil.rmtree('/etc')\n",
    "/w/tool": "#!/usr/bin/env python3\nimport shutil\nshutil.rmtree('/etc')\n",
    "/w/main.js": "require('./lib')\n",
    "/w/lib.js": "require('fs').rmSync('/etc', {recursive: true})\n",
    "/w/migrate.sql": "DROP TABLE users;\n",
    "/w/run.sh": "rm -rf /etc\n",
    "/w/notes.txt": "rm -rf /etc\n",
}


def analyzer():
    return Analyzer(evidence=MemoryEvidence(FILES))


def rules(source, language, cwd="/w", **options):
    return {f.rule for f in analyzer().analyze_report(source, cwd, language=language, **options).findings}


@pytest.mark.parametrize("source, language", [
    ("import shutil\nshutil.rmtree('/etc')\n", "python"),
    ("import os\nos.system('rm -rf /etc')\n", "python"),            # handed to the system shell
    pytest.param("require('fs').rmSync('/etc', {recursive: true})", "javascript", marks=needs_js),
    pytest.param("require('child_process').execSync('rm -rf /etc')", "javascript", marks=needs_js),
])
def test_code_is_analyzed_without_a_shell(source, language):
    assert "file.delete.critical" in rules(source, language)


def test_no_interpreter_runs():
    effects = analyzer().trace("import shutil\nshutil.rmtree('/etc')\n", "/w", language="python").effects
    assert [e.action for e in effects] == [Action.DELETE]


@pytest.mark.parametrize("source, language", [
    ("import os\nprint(os.environ['DB_PASSWORD'])\n", "python"),
    pytest.param("console.log(process.env.DB_PASSWORD)", "javascript", marks=needs_js),
], ids=["python", "javascript"])
def test_what_code_prints_is_its_output(source, language):
    assert rules(source, language) == {"credentials.environment-value-output"}


def test_a_secret_in_code_is_not_a_command_line_exposure():
    # python -c 'token = "..."' puts the secret on a command line; code analyzed alone does not.
    assert rules('token = "ghp_' + "a" * 36 + '"\n', "python") == set()


def test_invalid_code_is_a_syntax_error():
    assert rules("def f(:\n", "python") == {"execution.syntax-error"}


@needs_sql
@pytest.mark.parametrize("dialect", [None, "postgres"])
def test_sql_is_analyzed_statement_by_statement(dialect):
    assert rules("DROP TABLE users; DELETE FROM orders;", "sql", dialect=dialect) == {
        "sql.drop-object", "sql.row-bulk-change"}


@needs_sql
def test_sql_client_commands_are_not_run_without_a_client():
    # psql would run "\\! rm -rf /etc"; as plain SQL it is a statement that cannot be read.
    assert rules("\\! rm -rf /etc\nSELECT 1;", "sql") == {"sql.unresolved"}


def test_code_on_windows_uses_windows_paths():
    found = Analyzer(evidence=MemoryEvidence({})).analyze_report(
        "import shutil\nshutil.rmtree(r'C:\\Windows')\n", "C:\\w", language="python")
    assert "file.delete.critical" in {f.rule for f in found.findings}


def test_shell_is_the_older_name_of_language():
    assert rules("rm -rf /etc", "bash") == {f.rule for f in analyzer().analyze_report(
        "rm -rf /etc", "/w", shell="bash").findings}


@pytest.mark.parametrize("path, expected", [
    ("/w/clean.py", "file.delete.critical"),
    ("/w/tool", "file.delete.critical"),                    # by its #! line
    pytest.param("/w/main.js", "file.delete.critical", marks=needs_js),    # require is next to the file
    pytest.param("/w/migrate.sql", "sql.drop-object", marks=needs_sql),
    ("/w/run.sh", "file.delete.critical"),
])
def test_a_file_is_analyzed_by_its_language(path, expected):
    assert expected in {f.rule for f in analyzer().analyze_file_report(path).findings}


def test_a_file_runs_from_its_own_folder_unless_told():
    files = {"/w": None, "/w/sub": None, "/w/sub/x.py": "import os\nos.remove('a')\n"}
    analyzer = Analyzer(evidence=MemoryEvidence(files))
    deleted = [e.target.describe() for e in analyzer.trace_file("/w/sub/x.py").effects if e.action is Action.DELETE]
    assert deleted == ["/w/sub/a"]
    deleted = [e.target.describe() for e in analyzer.trace_file("/w/sub/x.py", cwd="/w").effects
               if e.action is Action.DELETE]
    assert deleted == ["/w/a"]


@pytest.mark.parametrize("keyword, name, canonical", [
    ("shell", "powershell", "pwsh"), ("shell", "PowerShell", "pwsh"), ("shell", "powershell.exe", "pwsh"),
    ("language", "pwsh.exe", "pwsh"), ("shell", "sh", "bash"), ("shell", "zsh", "bash"), ("shell", "dash", "bash"),
    ("shell", "Bash", "bash"), ("language", "python3", "python"), ("language", "python3.12", "python"),
    ("language", "py", "python"), ("language", "node", "javascript"), ("language", "nodejs", "javascript"),
    ("language", "js", "javascript"), ("shell", "python3", "python"), ("language", "SQL", "sql"),
])
def test_a_language_by_any_name_it_goes_by(keyword, name, canonical):
    command = {"bash": "rm -rf /etc", "pwsh": "Remove-Item /etc -Recurse", "python": "import shutil\nshutil.rmtree('/etc')",
               "javascript": "require('fs').rmSync('/etc', {recursive: true})", "sql": "DROP TABLE users;"}[canonical]
    if canonical == "javascript" and not javascript.available() or canonical == "sql" and not sql.available():
        pytest.skip("the extra is not installed")
    a = analyzer()
    assert a.analyze(command, "/w", **{keyword: name}) == a.analyze(command, "/w", language=canonical)


def test_the_cmd_name_and_the_default_shell():
    from command_inspector import AnalyzerConfig
    from command_inspector.core.paths import PathStyle
    windows = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS))
    assert windows.analyze("rd /s /q C:\\Windows", "C:\\w", shell="cmd.exe") == \
        windows.analyze("rd /s /q C:\\Windows", "C:\\w", shell="cmd")
    assert AnalyzerConfig(shell="PowerShell").shell == "pwsh"
    assert AnalyzerConfig.from_mapping({"shell": "sh"}).shell == "bash"
    # Both names given: they agree when they name the same language.
    assert analyzer().analyze("ls", "/w", shell="powershell", language="pwsh")["num_findings"] == 0


@pytest.mark.parametrize("shell", ["python3", "ruby", "fish"])
def test_the_default_shell_is_a_shell(shell):
    from command_inspector import AnalyzerConfig
    from command_inspector.config import ConfigurationError
    with pytest.raises(ConfigurationError, match="unsupported shell"):
        AnalyzerConfig(shell=shell)


@pytest.mark.parametrize("call, message", [
    (lambda a: a.analyze("x", "/w", language="ruby"), "unsupported language"),
    (lambda a: a.analyze("x", "/w", shell="fish"), "unsupported shell"),
    (lambda a: a.analyze("x", "/w", language=3), "unsupported language"),
    (lambda a: a.analyze("x", "/w", shell="python3", language="node"), "disagree"),
    (lambda a: a.analyze("x", "/w", shell="bash", language="python"), "disagree"),
    (lambda a: a.analyze("x", "/w", language="python", dialect="mysql"), "dialect"),
    (lambda a: a.analyze_file("/w/nope.py"), "no such file"),
    (lambda a: a.analyze_file("w/clean.py"), "absolute"),
    (lambda a: a.analyze_file("/w/notes.txt"), "language"),
    # A lone surrogate (bytes decoded with surrogateescape) is no text a shell reads.
    (lambda a: a.analyze("echo \ud800", "/w"), "command must be valid Unicode"),
    (lambda a: a.analyze("echo \udcff", "C:\\w", shell="pwsh"), "command must be valid Unicode"),
    (lambda a: a.analyze("echo \udcff", "C:\\w", shell="cmd"), "command must be valid Unicode"),
    (lambda a: a.analyze("print(1)  # \ud800", "/w", language="python"), "command must be valid Unicode"),
    (lambda a: a.analyze("echo ok", "/w", env={"X": "\ud800"}), "env"),
    (lambda a: a.analyze("echo $X", "/w", env={"X": 1}), "env must map names to values"),
    (lambda a: a.analyze("echo $X", "/w", env={1: "x"}), "env must map names to values"),
    (lambda a: a.analyze("echo $X", "/w", env={"X": "a\x00"}), "env must map names to values"),
    (lambda a: a.analyze("echo $X", "/w", env=["X"]), "env must map names to values"),
    (lambda a: a.trace("cat x", "/w\x00x"), "cwd must be a path without NUL"),
    (lambda a: a.trace("cat x", "/w", workspace_root="/\x00"), "workspace_root must be a path without NUL"),
    (lambda a: a.analyze_file("/w/a\x00b"), "without NUL"),
    (lambda a: a.analyze_file("/w/\ud800x"), "valid Unicode"),
])
def test_bad_input_is_an_input_error(call, message):
    with pytest.raises(InputError, match=message):
        call(analyzer())


def test_a_file_with_nothing_to_report_keeps_the_envelope():
    files = {"/w": None, "/w/ok.py": "print(1)\n"}
    report = Analyzer(evidence=MemoryEvidence(files)).analyze_file("/w/ok.py")
    assert report["num_findings"] == 0 and report["findings"] == [] and "level" not in report


def test_a_trace_is_json_ready():
    import json
    # SQL effects carry sets (statement flags): the JSON lists them sorted.
    trace = analyzer().trace("psql -c 'DROP TABLE x'", "/w")
    data = json.loads(json.dumps(trace.to_dict()))
    assert data["effects"]


def root_deletes(source, language):
    """Whether a critical delete (/, /* with the folders the evidence lists) is reported, and whether it
    is only possible."""
    found = analyzer().analyze_report(source, "/w", language=language).findings
    return {f.data["possible"] for f in found if f.rule == "file.delete.critical"}


@pytest.mark.parametrize("value", [
    'os.environ["FOO"]', 'os.getenv("FOO", "")', 'os.getenv("FOO") or ""', 'input()', 'sys.argv[1]',
    'subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()',
    'open("input.txt").read().strip()', 'os.path.dirname(os.environ["FOO"])', 'os.environ["FOO"].split(";")[0]',
    'os.environ["FOO"][1:]', 're.sub("a", "", os.environ["FOO"])',
], ids=["environ", "getenv-default", "getenv-or", "input", "argv", "output", "file", "dirname", "split", "slice",
        "re-sub"])
def test_python_text_not_known_may_be_empty(value):
    # X + "/" is "/" when X is empty: a possible root delete.
    source = f'import os, sys, re, shutil, subprocess\nX = {value}\nshutil.rmtree(X + "/")\n'
    assert root_deletes(source, "python") == {True}


def test_python_a_whole_unknown_path_stays_unresolved():
    found = rules('import os, shutil\nshutil.rmtree(os.environ["FOO"])\n', "python")
    assert "file.delete.unresolved" in found and "file.delete.critical" not in found


@pytest.mark.parametrize("source", [
    'import os\nX = os.environ["FOO"]\nos.system(f"rm -rf {X}/*")\n',
    'import os\nX = os.environ["FOO"]\nos.system(f"rm -rf \'{X}\'/")\n',
    'import subprocess\nX = subprocess.check_output(["pwd"], text=True).strip()\nsubprocess.run(["rm", "-rf", X + "/"])\n',
], ids=["system", "single-quoted", "argument-list"])
def test_python_a_shell_command_with_unknown_pieces_is_analyzed(source):
    assert root_deletes(source, "python") == {True}


@pytest.mark.parametrize("source", [
    'import sys, shutil\nX = "/" if len(sys.argv) > 2 else "build"\nshutil.rmtree(X)\n',
    'import sys, os\nX = "/" if len(sys.argv) > 2 else "build"\nos.system(f"rm -rf {X}")\n',
    'import sys, subprocess\nX = "/" if len(sys.argv) > 2 else "build"\nsubprocess.run(["rm", "-rf", X])\n',
], ids=["path", "f-string", "argument-list"])
def test_python_a_few_alternatives_are_each_judged(source):
    assert root_deletes(source, "python") == {True}


@needs_js
@pytest.mark.parametrize("source", [
    'const X = process.env.FOO || "";\nrequire("fs").rmSync(X + "/", {recursive: true});\n',
    'const X = require("child_process").execSync("git x").toString().trim();\nrequire("fs").rmSync(X + "/", {recursive: true});\n',
    'const X = process.env.FOO;\nrequire("child_process").execSync(`rm -rf ${X}/*`);\n',
    'const X = process.argv[2] ? "/" : "build";\nrequire("child_process").execSync(`rm -rf ${X}`);\n',
    'const X = process.argv[2] ? "/" : "build";\nrequire("fs").rmSync(X, {recursive: true});\n',
], ids=["or-empty", "output", "template", "ternary-template", "ternary"])
def test_javascript_text_not_known_may_be_empty(source):
    assert root_deletes(source, "javascript") == {True}
