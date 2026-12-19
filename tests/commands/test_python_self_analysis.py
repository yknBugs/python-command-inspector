"""The default policy describes command_inspector itself: it computes, and
reads files only through LocalEvidence (an Analyzer's default evidence) and
the configuration and policy files it is given. Code that uses it is quiet
except for those reads, and the analyzer analyzes its own source without
crashing."""
from pathlib import Path

import pytest

import command_inspector
from command_inspector import Analyzer, MemoryEvidence

PACKAGE = Path(command_inspector.__file__).parent


def findings(code):
    analyzer = Analyzer(evidence=MemoryEvidence({"/w": None, "/etc": None}))
    return [(f.rule, sorted(f.data.get("targets") or f.data.get("commands") or []))
            for f in analyzer.analyze_report(code, "/w", language="python").findings]


@pytest.mark.parametrize("code", [
    "from command_inspector import Analyzer, MemoryEvidence\n"
    "analyzer = Analyzer(evidence=MemoryEvidence({'/w': None}))\n"
    "report = analyzer.analyze_report('rm -rf /', '/w')\n"
    "print([f.rule for f in report.findings], report.level, report.to_json())",
    "import command_inspector\nprint(command_inspector.catalog(), command_inspector.Limits(steps=10))",
    "from command_inspector.core.paths import PathStyle\nprint(PathStyle.WINDOWS)",
    "from command_inspector.policy import load_policy\nload_policy({'code': {}})",
], ids=["memory", "catalog", "submodule", "policy-table"])
def test_code_using_the_analyzer_without_host_files_is_quiet(code):
    assert findings(code) == []


@pytest.mark.parametrize("code, target", [
    ("from command_inspector import Analyzer\nAnalyzer().analyze('ls', '/etc')", "/etc"),
    ("from command_inspector import Analyzer\nAnalyzer().trace('ls', cwd='/etc')", "/etc"),
    ("import command_inspector\ncommand_inspector.Analyzer().analyze_file('/etc/passwd')", "/etc/passwd"),
    ("from command_inspector import load_config\nload_config('/etc/ci.toml')", "/etc/ci.toml"),
    ("from command_inspector.policy import load_policy\nload_policy('/etc/p.toml')", "/etc/p.toml"),
    ("from command_inspector import LocalEvidence\nLocalEvidence().read('/etc/shadow', None, 10)", "/etc/shadow"),
    ("from command_inspector.policy import load_policy\nload_policy({}, {}, {}, '/etc/p.toml')", "/etc/p.toml"),
    ("from command_inspector import Analyzer\nAnalyzer().analyze_file_report('/w/x.py', cwd='/etc')", "/etc"),
    ("from command_inspector import Analyzer\nAnalyzer().evidence.read('/etc/shadow', None, 10)", "/etc/shadow"),
    ("from command_inspector import LocalEvidence\nLocalEvidence()._read('/etc/passwd', None, 100, whole=True)",
     "/etc/passwd"),
], ids=["analyze", "trace", "file", "config", "policy", "evidence", "fourth-overlay", "file-cwd",
        "evidence-attribute", "private-read"])
def test_what_reads_host_files_reads_them(code, target):
    assert findings(code) == [("file.read.outside-workspace", [target])]


def test_a_configuration_table_naming_policy_files_is_reported():
    code = "from command_inspector import AnalyzerConfig\nAnalyzerConfig.from_mapping({'policy': 'p.toml'})"
    assert findings(code) == [("execution.unknown-name", ["python: command_inspector.AnalyzerConfig.from_mapping"])]


#: What the analyzer's own source uses that the policy does not describe: third-party
#: parsers (no defaults for other packages) and package data it reads.
OWN_UNDESCRIBED = {"python: module tree_sitter", "python: module tree_sitter_bash",
                   "python: importlib.resources.files"}
#: Its own hooks, which Python calls (run as possible, with unknown arguments):
#: __getattribute__ with any name, and __post_init__ reading each field by name.
OWN_DYNAMIC = {"/r/command_inspector/commands/base.py: __getattribute__, which reaches code and namespaces at run time",
               "/r/command_inspector/core/limits.py: getattr with a computed name"}


def test_the_analyzer_analyzes_its_own_package():
    files = {f"/r/{path.relative_to(PACKAGE.parent).as_posix()}": path.read_text(encoding="utf-8")
             for path in sorted(PACKAGE.rglob("*.py"))}
    analyzer = Analyzer(evidence=MemoryEvidence({"/r": None, **files}))
    undescribed, dynamic = set(), set()
    for path in files:
        for finding in analyzer.analyze_file_report(path, cwd="/r").findings:
            assert finding.rule in ("execution.unknown-name", "file.read.unresolved", "execution.unresolved"), \
                (path, finding.rule)
            if finding.rule == "execution.unresolved":
                assert finding.data["possible"]
                dynamic.update(finding.data["commands"])
            else:
                undescribed.update(finding.data.get("commands", []))
    assert undescribed == OWN_UNDESCRIBED
    assert dynamic == OWN_DYNAMIC


def test_the_analyzer_analyzes_its_own_files_as_loose_code():
    analyzer = Analyzer(evidence=MemoryEvidence({"/w": None}))
    for path in sorted(PACKAGE.rglob("*.py")):
        analyzer.analyze_report(path.read_text(encoding="utf-8"), "/w", language="python")


SCRIPT = 'open(__file__, "r").read()\n'


@pytest.mark.parametrize("how, reads, resolved", [
    (lambda a: a.trace(SCRIPT, "/w", language="python"), set(), False),
    (lambda a: a.trace(f"python3 -c '{SCRIPT}'", "/w"), set(), False),
    (lambda a: a.trace_file("/w/s.py"), {"/w/s.py"}, True),
    (lambda a: a.trace("python3 s.py", "/w"), {"/w/s.py"}, True),
    (lambda a: a.trace("cd / && python3 w/s.py", "/w"), {"/", "/w/s.py"}, True),
], ids=["code", "dash-c", "file", "script", "relative"])
def test_a_script_reading_its_own_file(how, reads, resolved):
    """__file__ is the script's path; code from -c or the input has none."""
    analyzer = Analyzer(evidence=MemoryEvidence({"/w": None, "/w/s.py": SCRIPT}))
    effects = [e for e in how(analyzer).effects if e.action.value == "read"]
    paths = [getattr(e.target, "path", None) for e in effects]
    assert {p.known for p in paths if getattr(p, "known", None)} == reads
    assert all(getattr(p, "known", None) for p in paths) is resolved


def test_without_a_file_the_script_name_is_unknown():
    analyzer = Analyzer(evidence=MemoryEvidence({"/w": None}))
    rules = {f.rule for f in analyzer.analyze_report(SCRIPT, "/w", language="python").findings}
    assert rules == {"file.read.unresolved"}
