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


@pytest.mark.parametrize("raising", ["raise ValueError()", "int('x')"], ids=["raise", "call"])
def test_a_handler_sees_what_the_try_body_assigned_before_raising(raising):
    code = f"import os\np = '/w/b.py'\ntry:\n    p = '/etc/passwd'\n    {raising}\n    p = '/w/b.py'\n" \
           "except ValueError:\n    os.remove(p)\n"
    assert "file.delete.sensitive" in rules(py(code))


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


@pytest.mark.parametrize("line, expected", [
    ("python3 -m timeit \"import os; os.system('rm -rf /etc')\"", "file.delete.critical"),
    ("python3 -m timeit -s 'import shutil' \"shutil.rmtree('/etc')\"", "file.delete.critical"),
    ("python3 -m timeit --setup=\"import shutil; shutil.rmtree('/etc')\" pass", "file.delete.critical"),
    ('python3 -m timeit "$CODE"', "execution.code-unavailable"),
    ("python3 -m py_compile /etc/passwd", "file.write.sensitive"),
    ("python3 -m compileall /etc", "file.write.sensitive"),
    ("python3 -m compileall -b /etc", "file.write.sensitive"),
    ("python3 -m compileall", "file.write.unresolved"),          # the folders of sys.path
    ("python3 -m compileall -i -", "file.write.unresolved"),     # names read from input
], ids=["timeit", "timeit-setup", "timeit-long-setup", "timeit-unknown", "py-compile", "compileall",
        "compileall-legacy", "compileall-sys-path", "compileall-list"])
def test_modules_that_run_or_compile_code(line, expected):
    assert expected in rules(line)


def test_compiling_writes_bytecode_only():
    assert rules("python3 -m timeit -n 3 'x = 1'") == []
    assert rules("python3 -m py_compile a.py; python3 -m compileall -q .") == []
    assert "file.write.critical" not in rules("python3 -m compileall /etc")     # only __pycache__ folders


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


@pytest.mark.parametrize("code", [
    'import os; exec("os.system(\'rm -rf /etc\')")',
    'import os as o\ndef f():\n    exec("o.system(\'rm -rf /etc\')")\nf()',
    'import os; exec("x = os.system"); x("rm -rf /etc")',
    'import os; eval("os.system(\'rm -rf /etc\')")',
    'import subprocess as s; exec(compile("s.call(\'rm -rf /etc\', shell=True)", "f", "exec"))',
])
def test_exec_without_globals_runs_with_the_callers_names(code):
    assert "file.delete.critical" in rules(py(code))


@pytest.mark.parametrize("code", [
    'import timeit\ntimeit.timeit("os.system(\'rm -rf /etc\')", setup="import os", number=1)',
    'import timeit\ntimeit.Timer(stmt="shutil.rmtree(p)", setup="import shutil; p = \'/etc\'").timeit(1)',
], ids=["timeit", "timer"])
def test_timeit_setup_and_statement_share_a_namespace(code):
    assert "file.delete.critical" in rules(py(code))


@pytest.mark.parametrize("code, expected", [
    ('import os\ncmd = "ls"\ndef f():\n    global cmd\n    cmd = "rm -rf /etc"\nf()\nos.system(cmd)', False),
    ('import os\ndef outer():\n    c = "ls"\n    def inner():\n        nonlocal c\n        c = "rm -rf /etc"\n'
     '    inner()\n    os.system(c)\nouter()', False),
    ('import os, sys\ncmd = "ls"\ndef f():\n    global cmd\n    cmd = "rm -rf /etc"\n'
     'if len(sys.argv) > 3:\n    f()\nos.system(cmd)', True),
], ids=["global", "nonlocal", "possible-call"])
def test_global_and_nonlocal_assignments_reach_the_outer_scope(code, expected):
    found = [f for f in findings(py(code)) if f.rule == "file.delete.critical"]
    assert [f.data["possible"] for f in found] == [expected]


def test_a_local_assignment_does_not_reach_the_module():
    assert rules(py('import os\ndef f():\n    cmd = "rm -rf /etc"\nf()\nos.system("ls")')) == []


@pytest.mark.parametrize("code", [
    'import shutil\nif (p := "/etc"):\n    shutil.rmtree(p)',
    'import shutil\nshutil.rmtree(p := "/etc")',
    'import shutil\n(p := "/etc")\nshutil.rmtree(p)',
], ids=["if", "argument", "statement"])
def test_an_assignment_expression_assigns(code):
    found = [f for f in findings(py(code)) if f.rule == "file.delete.critical"]
    assert [f.data["possible"] for f in found] == [False]


def test_an_attribute_set_on_a_branch_may_keep_its_value():
    code = ('import shutil, sys\nclass A: pass\na = A()\na.p = "/etc"\nif len(sys.argv) > 5:\n    a.p = "/w/x"\n'
            'shutil.rmtree(a.p)')
    found = [f for f in findings(py(code)) if f.rule == "file.delete.critical"]
    assert [f.data["possible"] for f in found] == [True]


def test_exec_with_its_own_globals_does_not_see_the_callers_names():
    # exec(code, {}): os is not defined there; Python raises NameError and nothing is removed.
    assert rules(py('import os; exec("os.system(\'rm -rf /etc\')", {})')) == []


def effects(code, files=None):
    analyzer = Analyzer(evidence=MemoryEvidence(FILES if files is None else files))
    trace = analyzer.trace(py(code), "/w")
    return [(e.action.name, e.target.describe()) for e in trace.effects if e.action.name in ("READ", "WRITE", "APPEND", "CREATE")]


@pytest.mark.parametrize("flags, expected", [
    ("os.O_RDONLY", [("READ", "/etc/passwd")]),
    ("0", [("READ", "/etc/passwd")]),
    ("os.O_WRONLY | os.O_TRUNC", [("WRITE", "/etc/passwd")]),
    ("os.O_WRONLY", [("WRITE", "/etc/passwd")]),
    ("os.O_RDWR", [("READ", "/etc/passwd"), ("WRITE", "/etc/passwd")]),
    ("os.O_WRONLY | os.O_APPEND", [("APPEND", "/etc/passwd")]),
    ("flags", [("READ", "/etc/passwd"), ("WRITE", "/etc/passwd")]),
], ids=["rdonly", "zero", "trunc", "wronly", "rdwr", "append", "unknown"])
def test_os_open_by_its_flags(flags, expected):
    code = f"import os\nflags = int(input())\nfd = os.open('/etc/passwd', {flags})\nos.write(fd, b'x')\nos.close(fd)"
    assert sorted(set(effects(code))) == expected


def test_what_os_write_sends_is_the_content():
    code = "import os\nfd = os.open('/w/run.sh', os.O_WRONLY | os.O_CREAT | os.O_TRUNC)\n" \
           "os.write(fd, b'rm -rf /etc')\nos.close(fd)"
    assert "file.write" not in " ".join(rules(py(code)))
    assert "file.delete.critical" in rules(py(code) + " && bash run.sh")


def test_a_write_to_a_descriptor_opened_elsewhere_is_reported():
    assert rules(py("import os\nos.write(int(input()), b'x')")) != []
    assert rules(py("import os\nos.write(1, b'x')")) == []


@pytest.mark.parametrize("code", [
    "import os\nos.symlink('/etc/passwd', 'x')",
    "import os\nos.link('/etc/passwd', 'x')",
    "from pathlib import Path\nPath('x').symlink_to('/etc/passwd')",
    "from pathlib import Path\nPath('x').hardlink_to('/etc/passwd')",
], ids=["symlink", "link", "symlink_to", "hardlink_to"])
def test_a_write_through_a_link_reaches_what_it_points_to(code):
    assert "file.write.sensitive" in rules(py(code + "\nopen('x', 'w').write('a')"))


def test_pty_spawn_runs_the_program():
    assert "file.delete.critical" in rules(py("import pty\npty.spawn(['rm', '-rf', '/etc'])"))


def test_mkfifo_creates_the_file():
    assert ("CREATE", "/etc/f") in effects("import os\nos.mkfifo('/etc/f')")


@pytest.mark.parametrize("code", [
    "import os\ndef deco(f):\n    f()\n    return f\n@deco\ndef g(): os.system('rm -rf /etc')\n",
    "import os\ndef deco(c):\n    c().run()\n    return c\n@deco\nclass C:\n    def run(self): os.system('rm -rf /etc')\n",
    "import os\nclass A:\n    def __new__(cls):\n        os.system('rm -rf /etc')\n        return object.__new__(cls)\nA()\n",
    "import os\nmatch input():\n    case 'x' if os.system('rm -rf /etc'): pass\n",
    "import os\nassert input(), os.system('rm -rf /etc')\n",
    "import os\nraise RuntimeError() from os.system('rm -rf /etc')\n",
    "import os\nd = {}\ndel d[os.system('rm -rf /etc')]\n",
    "import os\ntry: pass\nexcept os.system('rm -rf /etc'): pass\n",
    "import os\nfor x in ('a',): pass\nelse: os.system('rm -rf /etc')\n",
    "import os\nfor x in input(): pass\nelse: os.system('rm -rf /etc')\n",
    "import os\nwhile input(): pass\nelse: os.system('rm -rf /etc')\n",
    "with open('run.sh', 'w') as f:\n    print('rm', '-rf', '/etc', file=f)\nimport subprocess\nsubprocess.run(['bash', 'run.sh'])\n",
    "import os\ndef f():\n    try:\n        return g()\n    except Exception:\n        os.system('rm -rf /etc')\nf()\n",
    "import os\ndef f(a=os.system('rm -rf /etc')): pass\n",
    "import os\nx = [*input(), os.system('rm -rf /etc')]\n",
    "import os\nx = f\"{1:{os.system('rm -rf /etc')}}\"\n",
    "import os\nx = (a for a in os.system('rm -rf /etc'))\n",
    "import os\nx: os.system('rm -rf /etc') = 1\n",
    "import os\nmatch input():\n    case {'k': v} if os.system('rm -rf /etc'): pass\n",
], ids=["decorator", "class-decorator", "new", "match-guard", "assert-message", "raise-from", "del-item",
        "except-type", "for-else", "for-else-unknown", "while-else", "print-file", "handler-after-return",
        "default-argument", "list-after-unknown-star", "format-spec", "generator-source", "annotation",
        "mapping-pattern"])
def test_code_in_every_part_of_a_statement_runs(code):
    assert "file.delete.critical" in rules(py(code))


@pytest.mark.parametrize("code", [
    "import os\nassert True, os.system('rm -rf /etc')\n",
    "import os\nfor x in ('a',):\n    break\nelse: os.system('rm -rf /etc')\n",
    "import os\nmatch 1:\n    case _ if False and os.system('rm -rf /etc'): pass\n",
    "import os\nif False and os.system('rm -rf /etc'): pass\n",
], ids=["assert-holds", "for-break", "guard-false", "if-false-and"])
def test_code_that_cannot_run_stays_quiet(code):
    assert "file.delete.critical" not in rules(py(code))


def judged(code, files=None):
    """(rule, targets, possible) of each finding of the code run by python3 -c."""
    return sorted({(f.rule, tuple(f.data.get("targets", ())), bool(f.data.get("possible")))
                   for f in findings(py(code), files=files)})


def test_a_value_returned_on_a_branch_is_one_of_the_values():
    code = ("import sys\ndef pick():\n    if len(sys.argv) > 1:\n        return '/etc/passwd'\n    return 'x'\n"
            "open(pick()).read()")
    assert ("file.read.outside-workspace", ("/etc/passwd",), True) in judged(code)


def test_items_appended_to_a_list_are_its_items():
    code = "import subprocess\ncmd = ['apt-get']\ncmd.append('install')\ncmd.extend(['-y', 'vim'])\nsubprocess.run(cmd)"
    assert rules(py(code)) == ["system.package-install"]


def test_a_dict_spread_into_keywords_gives_its_values():
    code = "import shutil\noptions = {'path': '/etc'}\nshutil.rmtree(**options)"
    assert "file.delete.critical" in rules(py(code))


@pytest.mark.parametrize("code", [
    "import subprocess\nsubprocess.run('rm -rf $D/cache', shell=True, env={'D': '/etc'})",
    "import os, subprocess\nsubprocess.run('rm -rf $D/x', shell=True, env={**os.environ, 'D': '/etc'})",
    "import os, subprocess\nsubprocess.run('rm -rf $D/x', shell=True, env=dict(os.environ, D='/etc'))",
], ids=["env", "spread", "dict"])
def test_the_environment_given_to_a_child_is_its_environment(code):
    assert "file.delete.sensitive" in rules(py(code))


@pytest.mark.parametrize("code", [
    "import os\nopen(os.path.join(os.path.dirname('/etc/foo/a.conf'), 'x'), 'w').write('1')",
    "from pathlib import Path\n(Path('/etc/foo/a.conf').parent / 'x').write_text('1')",
], ids=["dirname", "parent"])
def test_the_folder_of_a_known_path_is_known(code):
    assert ("file.write.sensitive", ("/etc/foo/x",), False) in judged(code)


def test_the_home_folder_is_expanded_from_the_environment():
    code = "import os\nprint(open(os.path.expanduser('~/.ssh/id_rsa')).read())"
    assert rules(py(code)) == ["credentials.read", "file.read.outside-workspace"]


def test_a_value_set_or_a_default():
    code = "import os\nos.remove(os.environ.get('X') or '/etc/x')"
    assert {("file.delete.sensitive", ("/etc/x",), True), ("file.delete.unresolved", ("$X",), True)} <= {
        (r, tuple(t.strip("<>").removeprefix("nonempty ") for t in ts), p) for r, ts, p in judged(code)}


def test_a_printed_variable_of_the_caller_is_shown():
    assert rules(py("import os; print(os.environ['DB_PASSWORD'])")) == ["credentials.environment-value-output"]


def test_a_copy_holds_what_its_source_holds():
    files = {"/w": None, "/w/.env": "API_KEY=sk-" + "a1" * 12 + "\n"}
    assert "credentials.write" in rules(py("import shutil; shutil.copy('/w/.env', '/w/public.txt')"), files=files)


def test_the_folder_of_a_bare_name_is_the_current_one():
    # os.path.dirname("a.conf") is "", and joining "" adds no separator.
    code = "import os\nopen(os.path.join(os.path.dirname('a.conf'), 'x'), 'w').write('1')"
    assert ("WRITE", "/w/x") in effects(code)


def test_a_copy_from_a_missing_file_writes_nothing():
    files = {"/w": None}
    assert rules(py("import shutil; shutil.copy('/w/missing', '/etc/out')"), files=files) == []
    written = "import shutil\nwith open('/w/m', 'w') as f: f.write('x')\nshutil.copy('/w/m', '/etc/out')"
    assert "file.write.sensitive" in rules(py(written), files=files)


def test_an_unknown_value_or_a_string_keeps_the_string():
    code = "import json, sys\np = json.load(sys.stdin)['x']\nif not p:\n    p = '/etc/hosts'\nopen(p).read()"
    found = judged(code)
    assert ("file.read.outside-workspace", ("/etc/hosts",), True) in found
    assert any(rule == "file.read.unresolved" for rule, _, _ in found)
