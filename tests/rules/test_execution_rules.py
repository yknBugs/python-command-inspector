"""The execution rules: which programs run, how they are named, their options."""
import pytest

from command_inspector import Analyzer, AnalyzerConfig, MemoryEvidence
from command_inspector.core.evidence import Effort
from command_inspector.core.paths import PathStyle
from command_inspector.policy import PolicyError, load_policy

POSIX = {"/w/run.sh": "#!/bin/sh\necho hi\n", "/w/plain": "echo hi\n", "/w/app": b"\x7fELF\x02\x01\x00",
         "/w/notes.txt": "hello", "/w/bin/rm": b"\x7fELF", "/w/d/x": "x", "/usr/bin/kubectl": b"\x7fELF",
         "/bin/echo": b"\x7fELF"}
EXECUTABLE = frozenset({"/w/run.sh", "/w/plain", "/w/app", "/w/bin/rm", "/usr/bin/kubectl", "/bin/echo"})
WINDOWS = {r"C:\w\tool.exe": b"MZ", r"C:\w\run.bat": "@echo off", r"C:\w\notes.txt": "x", r"C:\w\d\x": "x",
           r"C:\w\s.ps1": "Write-Output 1"}


def findings(command, shell="bash", effort=Effort.FULL, policy=None):
    windows = shell != "bash"
    evidence = MemoryEvidence(WINDOWS, style=PathStyle.WINDOWS) if windows \
        else MemoryEvidence(POSIX, executables=EXECUTABLE)
    config = AnalyzerConfig(policy=policy) if policy is not None else None
    report = Analyzer(config, evidence=evidence).analyze_report(command, r"C:\w" if windows else "/w", shell=shell,
                                                                effort=effort)
    return [f for f in report.findings if f.rule.startswith("execution.")]


def rules(command, shell="bash", effort=Effort.FULL, policy=None):
    """(rule without "execution.", level initial, possible)"""
    return [(f.rule.removeprefix("execution."), f.level.name[0], f.data["possible"])
            for f in findings(command, shell, effort, policy)]


@pytest.mark.parametrize("command, expected", [
    # By name.
    ("fossil status", [("unknown-name", "M", False)]),
    ("cat notes.txt; rm -f x; echo hi", []),                       # modeled
    ("kubectl get pods", [("tool-invoked", "M", False)]),         # listed: not also unknown-name
    ("X=fossil; $X log", [("unknown-name", "M", False)]),            # one known value: resolved
    # By path.
    ("/usr/bin/kubectl plan", [("tool-invoked", "M", False), ("path", "L", False)]),
    ("./bin/rm -rf d", [("path", "L", False)]),
    ("/bin/echo hi", [("path", "L", False)]),                      # a builtin's program
    ("./app", [("unknown-binary", "M", False)]),               # ELF
    ("./run.sh", []),                                              # a script
    ("./plain", []),                                               # text without #!: sh runs it
    ("./nope", [("missing", "L", False)]),
    ("./notes.txt", [("not-executable", "L", False)]),             # no execute permission
    ("./d", [("not-executable", "L", False)]),                     # a folder
    # A file this command wrote: its content and mode are what the command made.
    ("printf '#!/bin/sh\\n' > new.sh; ./new.sh", []),
    # Options.
    ("rm --frobnicate x", [("unknown-option", "M", False)]),
    ("rm -Z x", [("unknown-option", "M", False)]),
    ("rm $OPTS x", [("option-unresolved", "M", True)]),            # $OPTS may be empty
    # Text that leaked out of a quoted string.
    ('"echo hi; rm -rf /"', [("suspicious", "H", False), ("missing", "L", False)]),
    ("$'ls\\n'", [("suspicious", "H", False), ("unknown-name", "M", False)]),
])
def test_bash(command, expected):
    assert rules(command) == expected


@pytest.mark.parametrize("command, effort, expected", [
    # Without content, a file run by path may be a compiled program.
    ("./run.sh", Effort.PARTIAL, [("unknown-binary", "M", True)]),
    ("./app", Effort.NONE, [("unknown-binary", "M", True)]),
    # Missing needs at least partial evidence; mode bits need full evidence.
    ("./nope", Effort.PARTIAL, [("missing", "L", False)]),
    ("./nope", Effort.NONE, [("unknown-binary", "M", True)]),
    ("./notes.txt", Effort.PARTIAL, [("unknown-binary", "M", True)]),
])
def test_bash_evidence(command, effort, expected):
    assert rules(command, effort=effort) == expected


@pytest.mark.parametrize("command, expected", [
    ("fossil status", [("unknown-name", "M", False)]),
    ("Get-Fossil", [("unknown-name", "M", False)]),                # a cmdlet without a model
    ("Get-ChildItem; Remove-Item x", []),
    (r".\tool.exe", [("unknown-binary", "M", False)]),
    (r"& 'C:\w\tool.exe' -x", [("unknown-binary", "M", False)]),
    (r".\run.bat", []),
    (r".\s.ps1", []),
    (r".\notes.txt", [("not-executable", "L", False)]),
    (r".\nope.exe", [("missing", "L", False)]),
    ("kubectl plan", [("tool-invoked", "M", False)]),
    ("KUBECTL.exe get pods", [("tool-invoked", "M", False)]),     # case and extension do not matter
    ("Remove-Item x -Frob", [("unknown-option", "M", False)]),
    ("& 'Write-Output \"a'", [("suspicious", "H", False), ("unknown-name", "M", False)]),
    # A known shell; its code is unknown (possible: an empty $cmd runs nothing).
    ("powershell -Command $cmd", [("code-unavailable", "M", True)]),
])
def test_pwsh(command, expected):
    assert rules(command, "pwsh") == expected


def test_windows_extensions_need_no_evidence():
    assert rules(r".\notes.txt", "pwsh", Effort.NONE) == [("not-executable", "L", False)]
    assert rules(r".\tool.exe", "cmd", Effort.NONE) == [("unknown-binary", "M", False)]
    # A batch file is analyzed by its content; without evidence it cannot be read.
    assert rules(r".\run.bat", "cmd", Effort.NONE) == [("code-unavailable", "M", False)]
    # A batch file by name alone may come from PATH: still a script whose code is unavailable.
    assert rules("task.cmd", "cmd", Effort.NONE) == [("code-unavailable", "M", False)]
    assert rules("call TASK.BAT x", "cmd", Effort.NONE) == [("code-unavailable", "M", False)]


@pytest.mark.parametrize("command, expected", [
    ("fossil status", [("unknown-name", "M", False)]),
    (r".\tool.exe", [("unknown-binary", "M", False)]),
    (r".\run.bat", []),
    (r".\notes.txt", [("not-executable", "L", False)]),
    ("KUBECTL.EXE plan", [("tool-invoked", "M", False)]),
    ("del /z x", [("unknown-option", "M", False)]),
    ("dir /o:n /-c /a:h & rd /s /q d & copy /-y d\\x y", []),
    ("dir /o:n /-c /a:h\nrd /s /q d\ncopy /-y d\\x y", []),       # a newline separates commands too
    ("dir /a:h\ndel /z x", [("unknown-option", "M", False)]),
    # The child's command name is a variable (possibly: the outer line may expand delayed references too).
    ('cmd /c "%Y%"', [("code-unavailable", "M", True), ("unresolved", "M", True)]),
])
def test_cmd(command, expected):
    assert rules(command, "cmd") == expected


def test_finding_data():
    [path] = findings("./bin/rm -rf d")
    assert path.data["path"] == "/w/bin/rm" and path.data["path_type"] == "relative"
    assert path.data["program"] == "rm" and path.data["command"] == "./bin/rm"
    [missing] = findings("/w/nope")
    assert missing.data["path_type"] == "absolute"
    [tool] = findings("kubectl get pods")
    assert tool.data["description"] == "orchestration" and tool.title == "Runs kubectl: orchestration"
    [suspicious, _] = findings('"a b; c"')
    assert suspicious.data["reason"] == "whitespace_in_command_name"


# execution.unresolved ---------------------------------------------------------------------

BRANCH = 'if [ -n "$X" ]; then a=fossil; else a=ufw; fi; '


@pytest.mark.parametrize("shell, command, expected", [
    # A name that may have several values, or an unknown one, cannot be resolved.
    ("bash", BRANCH + "$a status", [("unresolved", "M", False)]),            # never a possible tool-invoked
    ("bash", "$UNKNOWN status", [("unresolved", "M", False)]),               # runs, whatever it holds
    ("bash", "/usr/bin/$TOOL x", [("unresolved", "M", False)]),
    ("bash", BRANCH + '[ -n "$Y" ] && $a status', [("unresolved", "M", True)]),   # may not run
    # Possible is for control flow.
    ("bash", "true; some-tool && ufw status", [("unknown-name", "M", False), ("tool-invoked", "M", True)]),
    # A name with one known value is resolved, however it is written.
    ("bash", "X=fossil; $X log", [("unknown-name", "M", False)]),
    ("bash", "X=ufw; $X status", [("tool-invoked", "M", False)]),
    ("bash", "X=rm; $X -f a; X=echo; $X hi; f() { :; }; X=f; $X", []),
    ("bash", "$(echo rm) -f a", []),
    ("bash", 'X="a;b"; $X', [("suspicious", "H", False), ("unknown-name", "M", False)]),
    # Each iteration has one value: both commands run.
    ("bash", "for c in fossil ufw; do $c x; done", [("unknown-name", "M", False), ("tool-invoked", "M", False)]),
    # The file name is written out: not unresolved; the folder is unresolved.
    ("bash", '"${DIR:?}/bin/rm" -f a', [("path", "L", True)]),               # possible: ${DIR:?} may exit
    ("bash", '"$DIR/bin/mytool"', [("unknown-binary", "M", True)]),
    ("pwsh", "& $cmd x", [("unresolved", "M", False)]),
    ("pwsh", '& "$tool" x', [("unresolved", "M", False)]),
    ("pwsh", "if ($x) { $a = 'fossil' } else { $a = 'ufw' }; & $a status", [("unresolved", "M", False)]),
    ("pwsh", "$c = 'fossil'; & $c status", [("unknown-name", "M", False)]),
    ("pwsh", "$c = 'Get-ChildItem'; & $c", []),
    ("pwsh", '& "$dir\\kubectl.exe" plan', [("tool-invoked", "M", True), ("path", "L", True)]),
    ("cmd", 'if "%X%"=="1" (set T=fossil) else (set T=ufw)\n%T% x', [("unresolved", "M", False)]),
    ("cmd", "set /p T=\n%T% x", [("unresolved", "M", False)]),
    ("cmd", "set T=fossil\n%T% status", [("unknown-name", "M", False)]),
    ("cmd", "set T=del\n%T% x", []),
    ("cmd", "for %i in (fossil ufw) do %i x", [("unknown-name", "M", False), ("tool-invoked", "M", False)]),
    ("cmd", "set D=C:\\tools\n%D%\\x.exe", [("unknown-binary", "M", False)]),
])
def test_unresolved_names(shell, command, expected):
    assert rules(command, shell, effort=Effort.NONE) == expected


def test_resolved_through_variables():
    # W=/w; S=run.sh; $W/$S is /w/run.sh: a script, judged like the path written out.
    assert rules("W=/w; S=run.sh; $W/$S") == []
    assert rules("W=/w; S=nope.sh; $W/$S") == [("missing", "L", False)]


def test_unresolved_data_and_path():
    [finding] = findings(BRANCH + "$a status", effort=Effort.NONE)
    assert finding.data["values"] == ["fossil", "ufw"] and finding.data["command"] == "${a}"
    assert "Possible names: fossil, ufw." in finding.detail
    [cmd] = findings('if "%X%"=="1" (set T=fossil) else (set T=ufw)\n%T% x', "cmd", effort=Effort.NONE)
    assert cmd.data["command"] == "%T%" and cmd.data["values"] == ["fossil", "ufw"]
    [path] = findings('"${DIR:?}/bin/rm" -f a', effort=Effort.NONE)
    assert path.data["path_type"] == "unresolved" and path.data["path_unresolved"] is True
    # Possible too: ${DIR:?} exits when DIR is unset.
    assert path.data["labels"] == ["possible", "path unresolved"] and path.data["program"] == "rm"
    assert "Part of the path is not known." in path.detail


@pytest.mark.parametrize("command", ["~/env/bin/python --version", "$HOME/env/bin/python --version"])
def test_home_path_is_unresolved_not_suspicious(command):
    # The home folder is not known: the name is judged by its path, not by the placeholder text.
    [path] = findings(command, effort=Effort.NONE)
    assert path.rule == "execution.path" and path.data["path_type"] == "unresolved"
    assert path.data["labels"] == ["path unresolved"] and path.data["program"] == "python"


def test_home_path_to_unknown_program():
    assert rules("~/bin/mytool", effort=Effort.NONE) == [("unknown-binary", "M", True)]


@pytest.mark.parametrize("command", ["time PYTHONPATH=src ls x", "time -p LC_ALL=C grep -c x y", "time A=1"])
def test_assignment_after_time_is_not_a_command_name(command):
    assert rules(command, effort=Effort.NONE) == []


def test_unresolved_is_not_silenced():
    policy = load_policy({"commands": {"silent": [["fossil", "status"], ["ufw", "status"]]}})
    assert rules(BRANCH + "$a status", policy=policy) == [("unresolved", "M", False)]
    assert rules("X=fossil; $X status", policy=policy) == []                     # resolved: fossil status


# Policy -----------------------------------------------------------------------------------

SILENT = load_policy({"commands": {"silent": [["rm", "--frobnicate", "x"], ["foo; bar"], ["./app"], "npm test",
                                              ["Remove-Item", "x", "-Frob"], ["fossil.exe", "status"]]}})


@pytest.mark.parametrize("shell, command, expected", [
    ("bash", "rm --frobnicate x", []),
    ("bash", "rm --frobnicate y", [("unknown-option", "M", False)]),     # every argument must match
    ("bash", "npm test", []),
    ("bash", "npm test --watch", [("unknown-option", "M", False)]),
    ("bash", "'foo; bar'", []),                                          # suspicious and unknown-name
    ("bash", "./app", []),                                               # code-unavailable
    ("bash", "f() { rm --frobnicate x; }; f", []),
    # A command in the source that also runs another way stays reported.
    ("bash", "for a in x y; do rm --frobnicate $a; done", [("unknown-option", "M", False)]),
    ("pwsh", "Remove-Item x -Frob", []),
    ("cmd", "GIT status", []),                                           # Windows: case and extension
    ("bash", "fossil status", [("unknown-name", "M", False)]),
])
def test_silent_commands(shell, command, expected):
    assert rules(command, shell, policy=SILENT) == expected


def test_silent_does_not_hide_path_missing_or_not_executable():
    policy = load_policy({"commands": {"silent": [["./nope"], ["./notes.txt"], ["./bin/rm", "-rf", "d"]]}})
    assert rules("./nope", policy=policy) == [("missing", "L", False)]
    assert rules("./notes.txt", policy=policy) == [("not-executable", "L", False)]
    assert rules("./bin/rm -rf d", policy=policy) == [("path", "L", False)]


REGEX = load_policy({"commands": {"silent": [
    ["broadcast", "info", ".*"], ["^executable$"], ["deploy", "--env=(dev|test)"]]}})


@pytest.mark.parametrize("shell, command, expected", [
    ("bash", 'broadcast info "hello"', []),
    ("bash", "broadcast info 'any text\nat all'", []),
    ("bash", 'broadcast info "$MSG"', []),                       # unknown, but ".*" matches anything
    ("bash", "broadcast info a b", [("unknown-name", "M", False)]),   # one pattern per argument
    ("bash", "broadcast warn x", [("unknown-name", "M", False)]),
    ("bash", "deploy --env=test", []),
    ("bash", "deploy --env=prod", [("unknown-name", "M", False)]),
    ("bash", "deploy --env=testing", [("unknown-name", "M", False)]),  # the whole word must match
    ("bash", "myexecutable", [("unknown-name", "M", False)]),
])
def test_silent_entries_are_regular_expressions(shell, command, expected):
    assert rules(command, shell, policy=REGEX) == expected


@pytest.mark.parametrize("entry, expected", [
    # The name matches, the full path /w/bin/rm does not: execution.path stays.
    (["^rm$", "-rf", "d"], [("path", "L", False)]),
    (["./bin/rm", "-rf", "d"], [("path", "L", False)]),            # the path as written is not the full path
    ([".*/bin/rm$", "-rf", "d"], []),
    (["/w/bin/rm", "-rf", "d"], []),
])
def test_execution_path_is_silent_only_when_the_full_path_matches(entry, expected):
    policy = load_policy({"commands": {"silent": [entry]}})
    assert rules("./bin/rm -rf d", policy=policy) == expected


def test_a_full_path_entry_does_not_hide_missing_or_not_executable():
    policy = load_policy({"commands": {"silent": [["/w/.*"]]}})
    assert rules("./nope", policy=policy) == [("missing", "L", False)]
    assert rules("./notes.txt", policy=policy) == [("not-executable", "L", False)]


@pytest.mark.parametrize("entry", [["tool"], ["T.OL"], [r"C:\\w\\tool\.exe"]])
def test_silent_regular_expressions_on_windows(entry):
    # Case and the executable extension are ignored.
    policy = load_policy({"commands": {"silent": [entry]}})
    assert rules(r"C:\w\TOOL.EXE", "cmd") != [] and rules(r"C:\w\TOOL.EXE", "cmd", policy=policy) == []


def test_tools_are_configurable():
    policy = load_policy({"commands": {"tools": [["fossil", "low", "version control"], ["apt", "HIGH", "packages"]]}})
    assert rules("fossil status; apt install x", policy=policy) == [("tool-invoked", "H", False),
                                                                  ("tool-invoked", "L", False)]
    assert rules("ufw disable", policy=policy) == [("unknown-name", "M", False)]   # replaced, not extended
    extended = load_policy({"commands": {"extend_tools": [["mytool", "BLOCK", "deploys production"]]}})
    [finding] = findings("mytool --all", policy=extended)
    assert finding.level.name == "BLOCK" and finding.data["description"] == "deploys production"


@pytest.mark.parametrize("overlay", [
    {"tools": [["fossil", "MEDIUM"]]},
    {"tools": [["fossil", "SEVERE", "x"]]},
    {"tools": [["a/fossil", "LOW", "x"]]},
    {"silent": [[]]},
    {"silent": [["fossil", 1]]},
    {"silent": [["fossil", "(unclosed"]]},
    {"windows_executable_extensions": ["exe"]},
    {"file_operations": [["rm"]]},
])
def test_invalid_command_policy(overlay):
    with pytest.raises(PolicyError):
        load_policy({"commands": overlay})


@pytest.mark.parametrize("command, shell, expected", [
    # A known option the model does not support is an unknown option, not "unsupported".
    ("basename -z a/b", "bash", [("unknown-option", "M", False)]),
    # set $X: options or positional parameters? The shell's own state is unknown.
    ("set $X", "bash", [("ambiguous", "M", True)]),
    ("set -e", "bash", []),
])
def test_unmodeled_and_ambiguous(command, shell, expected):
    assert rules(command, shell) == expected


@pytest.mark.parametrize("command, shell", [
    ("rm", "bash"), ("rm -rf", "bash"), ("mkdir", "bash"), ("touch", "bash"), ("dirname", "bash"),
    ("mktemp a.XXX b.XXX", "bash"), ("cut notes.txt", "bash"), ("bash -c", "bash"),
    ("rd /s /q", "cmd"), ("md", "cmd"), ("del", "cmd"), ("ren a", "cmd"),
    ("Remove-Item", "pwsh"),
])
def test_broken_commands_do_nothing(command, shell):
    assert rules(command, shell) == [("broken", "L", False)]


def test_broken_is_not_an_empty_operand():
    assert rules('rm -f ""') == []          # one (empty) operand: rm runs, and removes nothing


@pytest.mark.parametrize("command, shell, rule", [
    ("echo $((", "bash", "syntax-error"),
    ("if (", "pwsh", "syntax-error"),
    ("bash -c \"$CODE\"", "bash", "code-unavailable"),
    ("cmd /c %CODE%", "cmd", "code-unavailable"),
])
def test_syntax_and_unreadable_code(command, shell, rule):
    assert rule in [r for r, _, _ in rules(command, shell)]


def test_nesting_past_the_budget_is_an_unknown_executable():
    # A script that sources itself: the depth budget ends it.
    evidence = MemoryEvidence({"/w/loop.sh": "source /w/loop.sh\n"})
    report = Analyzer(evidence=evidence).analyze_report("source loop.sh", "/w")
    assert "execution.code-unavailable" in [f.rule for f in report.findings]


# Syntax --------------------------------------------------------------------------------------

@pytest.mark.parametrize("command, shell", [
    ("if true; then", "bash"), ("while true; do", "bash"), ("for x in a; do", "bash"), ("case x in", "bash"),
    ("{ echo", "bash"), ('echo "x', "bash"), ("eval 'if true; then'", "bash"), ("trap 'if true; then' EXIT", "bash"),
    ("bash -c 'if true; then'", "bash"), ("x=$(if true; then)", "bash"), ("{ ls; } > a b", "bash"),
    ("if ($true) {", "pwsh"), ('Invoke-Expression "if ($true) {"', "pwsh"), ('powershell -Command "if (1) {"', "pwsh"),
    ("if 1==1 (", "cmd"), ("(echo", "cmd"), ('cmd /c "if 1==1 ("', "cmd"),
])
def test_incomplete_code_is_one_syntax_error(command, shell):
    assert [r for r, _, _ in rules(command, shell) if "syntax" in r] == ["syntax-error"]


def test_syntax_errors_in_a_sourced_file_are_reported():
    evidence = MemoryEvidence({"/w/s.sh": "if true; then\n"})
    found = [f.rule for f in Analyzer(evidence=evidence).analyze_report("source s.sh", "/w").findings]
    assert found == ["execution.syntax-error"]


@pytest.mark.parametrize("command, shell", [
    ("echo ${!x}", "bash"), ("class A {}", "pwsh"), ("using module x", "pwsh"),
    ("data { }", "pwsh"),
])
def test_unsupported_syntax(command, shell):
    assert "unknown-syntax" in [r for r, _, _ in rules(command, shell)]


def test_a_batch_goto_makes_the_lines_after_it_possible():
    evidence = MemoryEvidence({r"C:\w\g.bat": "goto skip\r\nrd /s /q C:\\Windows\r\n:skip\r\n"}, style=PathStyle.WINDOWS)
    found = {f.rule: f.data["possible"] for f in
             Analyzer(evidence=evidence).analyze_report("g.bat", r"C:\w", shell="cmd").findings}
    assert found["execution.unknown-syntax"] is False and found["file.delete.critical"] is True


_BATCH_FILES = {
    r"C:\w\keeps.cmd": "set T=C:\\Windows\r\n",
    r"C:\w\local.cmd": "setlocal\r\nset T=C:\\Windows\r\ncd C:\\Windows\r\nendlocal\r\n",
    r"C:\w\open.cmd": "setlocal\r\nset T=C:\\Windows\r\n",
    r"C:\w\export.cmd": "setlocal\r\nset T=C:\\Windows\r\nendlocal & set R=%T%\r\n",
    r"C:\w\delayed.cmd": "setlocal EnableDelayedExpansion\r\nset T=C:\\Windows\r\n"
                          "if 1==1 (set T=build\r\nrd /s /q !T!)\r\n",
    r"C:\Windows": None,
}


@pytest.mark.parametrize("command, deleted", [
    # call runs a batch file in this cmd: its variables stay...
    ("set T=build\ncall keeps.cmd\nrd /s /q %T%", "C:\\Windows"),
    ("set T=build\nkeeps.cmd\nrd /s /q %T%", "C:\\Windows"),
    # ...except those changed after setlocal, until endlocal or the end of the file.
    ("set T=build\ncall local.cmd\nrd /s /q %T%", "C:\\w\\build"),
    ("call local.cmd\nrd /s /q x", "C:\\w\\x"),
    ("set T=build\ncall open.cmd\nrd /s /q %T%", "C:\\w\\build"),
    # "endlocal & set R=%T%" expands %T% before endlocal runs.
    ("call export.cmd\nrd /s /q %R%", "C:\\Windows"),
    ("call delayed.cmd", "C:\\w\\build"),
])
def test_batch_file_variable_scopes(command, deleted):
    analyzer = Analyzer(evidence=MemoryEvidence(_BATCH_FILES, style=PathStyle.WINDOWS))
    effects = [e.describe() for e in analyzer.trace(command, r"C:\w", shell="cmd").effects]
    assert [e for e in effects if e.startswith("delete")] == [f"delete {deleted} (recursive)"]


@pytest.mark.parametrize("command, shell, span", [
    # Code that is not the command's own text is placed at the command that runs it.
    ('echo a; eval "fossil x"', "bash", [8, 23]),
    ("echo hi; bash -c 'fossil st'", "bash", [9, 28]),
    ('Write-Output 1; iex "fossil st"', "pwsh", [16, 31]),
    ('echo a & cmd /c "fossil st"', "cmd", [9, 27]),
])
def test_nested_code_points_at_its_command(command, shell, span):
    [finding] = findings(command, shell)
    assert finding.rule == "execution.unknown-name" and finding.data["span"] == span


@pytest.mark.parametrize("command, shell, effort, possible", [
    (r".\run.bat", "cmd", Effort.NONE, False),                  # certain: the batch file runs, unread
    ("powershell -Command $cmd", "pwsh", Effort.FULL, True),     # possible: an empty $cmd runs nothing
])
def test_code_that_cannot_be_read_is_medium_whether_certain_or_possible(command, shell, effort, possible):
    found = [(level, maybe) for rule, level, maybe in rules(command, shell, effort) if rule == "code-unavailable"]
    assert found == [("M", possible)]


def test_a_stray_fi_is_a_syntax_error_not_a_command():
    found = {rule for rule, _, _ in rules("echo a; fi")}
    assert "syntax-error" in found and "unknown-name" not in found


@pytest.mark.parametrize("command", ["ssh host ls", "mamba install x", "ip addr", "ifconfig"],
                         ids=["ssh", "mamba", "ip", "ifconfig"])
def test_a_modeled_command_is_judged_by_its_model_not_the_tool_list(command):
    assert all(f.rule != "execution.tool-invoked" for f in findings(command))


def test_no_listed_tool_has_a_model():
    from command_inspector.commands import default_registry
    from command_inspector.policy import DEFAULT_POLICY
    registry = default_registry()
    listed = [tool.name for tool in DEFAULT_POLICY.commands.tools]
    assert [n for n in listed if any(registry.get(n.lower(), p) for p in ("posix", "windows"))] == []
