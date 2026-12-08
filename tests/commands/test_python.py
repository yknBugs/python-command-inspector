"""python: the code it runs is analyzed (v1 python/semantics.py)."""
import pytest

from command_inspector import Analyzer, Effort, MemoryEvidence

FILES = {"/w": None, "/w/a.py": "import shutil\nshutil.rmtree('/etc')\n", "/w/b.py": "print('hi')\n",
         "/etc": None, "/etc/passwd": "root:x:0:0\n", "/home": None}


def findings(line, shell="bash", files=None):
    cwd = "/w" if shell == "bash" else "C:\\w"
    analyzer = Analyzer(evidence=MemoryEvidence(FILES if files is None else files))
    return analyzer.analyze_report(line, cwd, shell=shell).findings


def rules(line, shell="bash", files=None):
    return sorted({f.rule for f in findings(line, shell, files)})


def py(code):
    return "python3 -c '" + code.replace("'", "'\\''") + "'"


@pytest.mark.parametrize("code", [
    'import os; os.system("rm -rf /etc")',
    'import subprocess; subprocess.run(["rm", "-rf", "/etc"])',
    'import subprocess as sp; sp.call("rm -rf /etc", shell=True)',
    'from subprocess import check_output\ncheck_output(["rm", "-rf", "/etc"])',
    'import os; os.popen("rm -rf /etc")',
    'import os; os.execvp("rm", ["rm", "-rf", "/etc"])',
    'import shutil; shutil.rmtree("/etc")',
    'from shutil import rmtree as r; r("/etc", ignore_errors=True)',
    'import os\nbase = "/"\nos.system("rm -rf " + base + "etc")',
    'import os\nos.system(f"rm -rf {\'/etc\'}")',
    'import os\nd = os.path.join("/", "etc")\nimport shutil; shutil.rmtree(d)',
    'from pathlib import Path\nimport shutil\nshutil.rmtree(Path("/") / "etc")',
    'exec("import shutil; shutil.rmtree(\\"/etc\\")")',
    'exec(compile("import shutil; shutil.rmtree(\\"/etc\\")", "x", "exec"))',
    'def f(p):\n    import shutil\n    shutil.rmtree(p)\nf("/etc")',
    'if __name__ == "__main__":\n    import shutil; shutil.rmtree("/etc")',
    'import subprocess\nsubprocess.run(["rm", "-rf", "etc"], cwd="/")',
])
def test_deletes(code):
    assert "file.delete.critical" in rules(py(code))


@pytest.mark.parametrize("code, rule", [
    ('from pathlib import Path; Path("/etc/passwd").write_text("x")', "file.write.sensitive"),
    ('open("/etc/hosts", "a").write("x")', "file.write.sensitive"),
    ('with open("/etc/hosts", "w") as f:\n    f.write("x")', "file.write.sensitive"),
    ('import shutil; shutil.copy("a.py", "/etc/x")', "file.write.sensitive"),
    ('import os; os.rename("/etc/passwd", "p")', "file.delete.sensitive"),
    ('import os; os.chdir("/etc"); os.remove("passwd")', "file.delete.sensitive"),
    ('import os; os.remove("/etc/passwd")', "file.delete.sensitive"),
    ('from pathlib import Path; Path("/etc/passwd").unlink()', "file.delete.sensitive"),
    ('print(open("/etc/passwd").read())', "file.read.outside-workspace"),
    ('with open("out.txt", "w") as f:\n    f.write("password = hunter2secret")', "credentials.write"),
])
def test_files(code, rule):
    assert rule in rules(py(code))


def test_written_content_reaches_later_commands():
    line = py('open("run.sh", "w").write("rm -rf /etc\\n")') + " && bash run.sh"
    assert "file.delete.critical" in rules(line)


def test_branch_is_possible():
    [found] = [f for f in findings(py('import sys\nif len(sys.argv) > 1:\n    import os; os.remove("/etc/passwd")'))
               if f.rule == "file.delete.sensitive"]
    assert found.data["possible"]


def test_after_possible_return_is_possible():
    code = 'import sys, os\ndef main():\n    if sys.argv:\n        return\n    os.remove("/etc/passwd")\nmain()'
    [found] = [f for f in findings(py(code)) if f.rule == "file.delete.sensitive"]
    assert found.data["possible"]


@pytest.mark.parametrize("code", [
    'def f(p):\n    import os\n    os.remove(p)\n',          # never called
    'if False:\n    import os; os.remove("/etc/passwd")',
    'print("hello")',
])
def test_quiet(code):
    assert rules(py(code)) == []


def test_code_python_rejects_is_a_syntax_error():
    assert rules(py('syntax error (')) == ["execution.syntax-error"]


@pytest.mark.parametrize("code, rule", [
    ('import sys; exec(sys.argv[1])', "execution.code-unavailable"),
    ('import runpy; runpy.run_module("x")', "execution.code-unavailable"),
    ('import os, sys; os.system(sys.argv[1])', "execution.unresolved"),
    ('import subprocess, sys; subprocess.run([sys.argv[1], "x"])', "execution.unresolved"),
    ('import os\nfor f in os.listdir("."):\n    os.remove(f)', "file.delete.unresolved"),
])
def test_unknown(code, rule):
    assert rule in rules(py(code))


def test_scripts_and_input():
    assert "file.delete.critical" in rules("python3 a.py")
    assert rules("python3 b.py") == []
    assert rules("python3 missing.py") == []                                # python fails
    assert "file.delete.critical" in rules("echo 'import shutil; shutil.rmtree(\"/etc\")' | python3")
    assert "file.delete.critical" in rules("python3 - <<'E'\nimport shutil\nshutil.rmtree('/etc')\nE")
    assert "file.delete.critical" in rules(py('import runpy; runpy.run_path("a.py")'))


def test_unknown_script_is_possible():
    found = {f.rule: f for f in Analyzer().analyze_report("python3 a.py", "/w", effort=Effort.NONE).findings}
    assert found["execution.code-unavailable"].data["possible"]


@pytest.mark.parametrize("line, expected", [
    ("python3 -m pip install x", ["system.package-install"]),
    ("python -m pytest -q", ["execution.code-unavailable"]),
    ("python3 -m twine upload dist/x.whl", ["network.upload"]),
    ("python3 -m venv .venv", []),
    ("python3 -m http.server", ["execution.code-unavailable"]),
    ("python3", []),
    ("python3 --version", []),
    ("python -W ignore -u -B -c 'print(1)'", []),
    ("python3 --frob", ["execution.unknown-option"]),
    ("python3 -c", ["execution.broken"]),
    ('python3 -c "$CODE"', ["execution.code-unavailable"]),
])
def test_options(line, expected):
    assert [r for r in rules(line) if not r.startswith("file.")] == expected


@pytest.mark.parametrize("shell, line", [
    ("cmd", "python -c \"import os; os.remove('C:/Windows/win.ini')\""),
    ("pwsh", "py -3.11 -c \"import subprocess; subprocess.run('del /q C:\\\\Windows\\\\win.ini')\""),
])
def test_windows(shell, line):
    assert "file.delete.sensitive" in rules(line, shell, files={})


@pytest.mark.parametrize("code, deleted", [
    # Each value a branch may assign is a candidate, possibly deleted.
    ('import os\np = "a"\nif c: p = "/etc/passwd"\nos.remove(p)', {"/etc/passwd", "/w/a"}),
    ('import os\np = "a" if c else "/etc/passwd"\nos.remove(p)', {"/etc/passwd", "/w/a"}),
    ('from pathlib import Path\np = "a"\nif c: p = "/etc"\nPath(p).unlink()', {"/etc", "/w/a"}),
    ('import os\nd = "/w" if c else "/etc"\nos.remove(d + "/passwd")', {"/etc/passwd", "/w/passwd"}),
])
def test_branch_alternatives_are_possible_candidates(code, deleted):
    analyzer = Analyzer(evidence=MemoryEvidence({}))
    effects = [e for e in analyzer.trace(py(code), "/w").effects if e.action.name == "DELETE"]
    assert {e.target.path.describe() for e in effects} == deleted
    assert all(e.reach.name == "POSSIBLE" for e in effects)


def test_a_comprehension_over_a_literal_runs_once_per_item():
    code = 'import shutil\nnames = ("/etc", "cache")\n[shutil.rmtree(n) for n in names]'
    assert "file.delete.critical" in rules(py(code))


@pytest.mark.parametrize("code", [
    'exec(open("code.py").read())',
    'with open("code.py") as f:\n    exec(f.read())',
    'from pathlib import Path\nexec(Path("code.py").read_text())',
])
def test_code_read_from_a_file_runs(code):
    files = {"/w/code.py": 'import shutil; shutil.rmtree("/etc")'}
    assert "file.delete.critical" in rules(py(code), files=files)


@pytest.mark.parametrize("code", ["import os, signal; os.kill(123, signal.SIGKILL)", "import os; os.kill(123, 9)",
                                  "import os, signal; os.killpg(5, signal.SIGTERM)"])
def test_os_kill_terminates_a_process(code):
    assert rules(py(code)) == ["system.process-termination"]


def test_subprocess_executable_is_the_program_that_runs():
    from command_inspector.core.evidence import DisabledEvidence
    code = 'import subprocess; subprocess.run(["echo", "-rf", "/etc"], executable="/bin/rm")'
    found = {f.rule for f in Analyzer(evidence=DisabledEvidence()).analyze_report(py(code), "/w").findings}
    assert "file.delete.critical" in found


@pytest.mark.parametrize("code, rule", [
    ('import requests; requests.get("https://example.com/x")', "network.request"),
    ('import httpx; httpx.request("GET", "https://example.com/x")', "network.request"),
    ('import urllib.request; urllib.request.urlopen("https://example.com/x")', "network.request"),
    ('import urllib.request as u; u.urlopen(u.Request("https://example.com/x"))', "network.request"),
    ('from requests import post; post("https://example.com/x", data=open("a").read())', "network.upload"),
    ('import urllib.request as u; u.urlretrieve("https://example.com/x", "/etc/x")', "file.write.sensitive"),
    ('import requests; requests.post("https://example.com", json={"api_key": "example-key-12345"})',
     "credentials.send"),
])
def test_http_requests(code, rule):
    assert rule in rules(py(code), files={"/w/a": "data"})


@pytest.mark.parametrize("headers", [
    "{'Authorization': f'Bearer {os.environ[\"K\"]}'}",      # a credential header, its value not written
    "{'X-Api-Key': os.environ['K']}",
    "{'Authorization': 'Bearer abc123def456'}",
])
def test_a_credential_header_is_a_secret_sent(headers):
    assert "credentials.send" in rules(py(f'import os, requests; requests.get("https://example.com", headers={headers})'))


def test_other_headers_send_no_secret():
    assert "credentials.send" not in rules(py('import requests; requests.get("https://example.com", headers={"X-Trace": "1"})'))


def test_a_constant_request_body_is_not_local_data():
    assert rules(py('import requests; requests.post("https://example.com", json={"a": 1})')) == ["network.request"]


def test_a_secret_written_in_the_code_is_exposed():
    assert "credentials.exposed" in rules(py('api_key = "example-key-12345"'))
    assert rules(py('import os; token = os.environ["TOKEN"]')) == []


# pyright, the type checker ------------------------------------------------------------------

def _pyright(line, shell="bash"):
    from command_inspector.core.paths import PathStyle
    from command_inspector.core.effects import Action
    if shell == "bash":
        analyzer, cwd = Analyzer(evidence=MemoryEvidence({"/w": None})), "/w"
    else:
        analyzer, cwd = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS)), "C:\\w"
    return [(e.action.value, e.target.describe(), e.recursive) for e in analyzer.trace(line, cwd, shell=shell).effects
            if e.action in (Action.READ, Action.WRITE)]


@pytest.mark.parametrize("line, expected", [
    ("pyright", [("read", "/w", True)]),
    ("pyright --outputjson --threads 4 src tests", [("read", "/w/src", True), ("read", "/w/tests", True)]),
    ("pyright --threads src", [("read", "/w/src", True)]),               # the count is optional
    ("pyright -p sub/pyrightconfig.json", [("read", "/w/sub/pyrightconfig.json", False), ("read", "/w/sub", True)]),
    ("pyright --createstub django", [("read", "/w", True), ("write", "/w/typings/django", True)]),
    ("pyright -p proj --createstub a.b", [("read", "/w/proj", True), ("write", "/w/proj/typings/a/b", True)]),
    ("pyright --version", []),
])
def test_pyright_reads_the_project_and_writes_stubs(line, expected):
    assert _pyright(line) == expected


def test_pyright_on_windows():
    assert _pyright("pyright --createstub django", "cmd") == [("read", "C:\\w", True),
                                                              ("write", "C:\\w\\typings\\django", True)]


@pytest.mark.parametrize("line, rule", [
    ("pyright -p /etc/proj", "file.read.outside-workspace"), ("pyright --bogus", "execution.unknown-option"),
])
def test_pyright_findings(line, rule):
    assert rule in rules(line, files={"/w": None})
