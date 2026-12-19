"""Python code the analysis does not model is reported, never passed over:
a module that is neither modeled nor on the policy's safe list, or a
function of a modeled module that is not modeled, is execution.unknown-name;
code that chooses at run time what runs (getattr with a computed name,
ctypes, a function handed to code that is not followed) is
execution.unresolved. Run-time lookups with known names are followed."""
import pytest

from command_inspector import Analyzer, AnalyzerConfig, MemoryEvidence
from command_inspector.policy import load_policy

UNKNOWN_NAME, UNRESOLVED, DELETE = "execution.unknown-name", "execution.unresolved", "file.delete.critical"


def findings(code, policy=None):
    config = AnalyzerConfig(policy=policy) if policy is not None else AnalyzerConfig()
    analyzer = Analyzer(config, evidence=MemoryEvidence({"/w": None, "/etc": None}))
    return analyzer.analyze_report(code, "/w", language="python").findings


def rules(code, policy=None):
    return sorted({f.rule for f in findings(code, policy)})


def apis(code):
    """What the execution.unknown-name finding names (one finding lists them all)."""
    return sorted(c.removeprefix("python: ") for f in findings(code) if f.rule == UNKNOWN_NAME
                  for c in f.data["commands"])


@pytest.mark.parametrize("code, expected", [
    ("import foo\nfoo.run()\nfoo.stop()", ["module foo"]),
    ("import foo.bar\nfrom foo import baz\nbaz()", ["module foo"]),
    ("import socket\nsocket.create_connection(('h', 1))", ["module socket"]),
    ("from . import helpers\nhelpers.go()", ["module ."]),
    ("import foo, bar", ["module bar", "module foo"]),
], ids=["once", "submodules", "socket", "relative", "two"])
def test_an_unmodeled_module_is_reported_once(code, expected):
    assert apis(code) == expected


def test_the_finding_names_the_language_and_the_module():
    found = [f for f in findings("import foo") if f.rule == UNKNOWN_NAME]
    assert [(f.data["program"], f.data["api"]) for f in found] == [("python", "module foo")]


@pytest.mark.parametrize("code, expected", [
    ("import os\nos.fork()", ["os.fork"]),
    ("import os\nos.fork()\nos.fork()", ["os.fork"]),
    ("import subprocess\nsubprocess.foo('x')", ["subprocess.foo"]),
    ("from pathlib import Path\nPath('a').foo()", ["pathlib.Path.foo"]),
    ("__build_class__(None, 'A')", ["__build_class__"]),
], ids=["os", "once", "subprocess", "path", "builtin"])
def test_an_unmodeled_function_of_a_modeled_module_is_reported(code, expected):
    assert apis(code) == expected


@pytest.mark.parametrize("code", [
    "import json, re\nprint(json.dumps(re.findall('a', 'b')))",
    "import collections, itertools, functools, math\nprint(math.pi)",
    "import urllib.parse\nurllib.parse.quote('a')",
    "import os, sys\nprint(os.getpid(), os.path.join('a', 'b'), sys.argv)",
    "from dataclasses import dataclass\n@dataclass\nclass A:\n    x: int\nprint(A(1))",
    "import importlib, os\nimportlib.reload(os)",
], ids=["json", "stdlib", "parse", "os", "dataclass", "reload"])
def test_safe_and_modeled_code_is_quiet(code):
    assert rules(code) == []


def test_the_safe_list_is_in_the_policy():
    policy = load_policy({"code": {"extend_python_safe_modules": ["foo"]}})
    assert rules("import foo.bar\nfoo.bar.run()", policy) == []
    assert rules("import json", load_policy({"code": {"python_safe_modules": []}})) == [UNKNOWN_NAME]


@pytest.mark.parametrize("code", [
    "import ctypes\nctypes.CDLL(None).system(b'rm -rf /etc')",
    "import pickle\npickle.loads(b'')",
    "import marshal\nexec(marshal.loads(b''))",
    "import os\ngetattr(os, input())('ls')",
    "import importlib\nimportlib.import_module(input()).run()",
    "__import__(input()).run()",
    "import os\nvars(os)[input()]('ls')",
    "globals()[input()]()",
    "().__class__.__base__.__subclasses__()",
    "import os\nos.system = print",
    "import os\nsetattr(os, 'system', print)",
    "import sys\nsys.modules['os'] = None",
    "breakpoint()",
], ids=["ctypes", "pickle", "marshal", "getattr", "import_module", "import", "vars", "globals", "subclasses",
        "assign", "setattr", "modules", "breakpoint"])
def test_what_runs_chosen_at_run_time_is_unresolved(code):
    assert UNRESOLVED in rules(code)


@pytest.mark.parametrize("code", [
    "import os\ngetattr(os, 'system')('rm -rf /etc')",
    "import os\nvars(os)['system']('rm -rf /etc')",
    "import os\nos.__dict__['system']('rm -rf /etc')",
    "import os\nglobals()['os'].system('rm -rf /etc')",
    "__import__('os').system('rm -rf /etc')",
    "import importlib\nimportlib.import_module('shutil').rmtree('/etc')",
    "import sys, os\nsys.modules['os'].system('rm -rf /etc')",
    "__builtins__.__dict__['exec']('import os; os.system(\"rm -rf /etc\")')",
    "from os import *\nsystem('rm -rf /etc')",
    "import os\n{'x': os.system}['x']('rm -rf /etc')",
], ids=["getattr", "vars", "dict", "globals", "import", "import_module", "modules", "builtins", "star", "dict-item"])
def test_run_time_lookups_with_known_names_are_followed(code):
    assert DELETE in rules(code)


@pytest.mark.parametrize("code", [
    "import os\nlist(map(os.system, ['rm -rf /etc']))",
    "import os\nlist(filter(lambda c: os.system(c), ['rm -rf /etc']))",
    "import os\nsorted(['rm -rf /etc'], key=os.system)",
    "import os, functools\nfunctools.partial(os.system, 'rm -rf /etc')()",
    "import os, threading\nthreading.Thread(target=os.system, args=('rm -rf /etc',)).start()",
    "import shutil, atexit\natexit.register(shutil.rmtree, '/etc')",
    "import os, signal\nsignal.signal(signal.SIGTERM, lambda *a: os.system('rm -rf /etc'))",
    "import os, subprocess\nsubprocess.run(['ls'], preexec_fn=lambda: os.system('rm -rf /etc'))",
], ids=["map", "filter", "sorted", "partial", "thread", "atexit", "signal", "preexec"])
def test_functions_that_call_what_they_are_given_are_followed(code):
    assert DELETE in rules(code)


@pytest.mark.parametrize("code, expected", [
    ("import os\nimport foo\nfoo.call(os.system)", UNRESOLVED),
    ("import os, re\nre.sub('a', os.system, 'b')", UNRESOLVED),
    ("import os\ncallback(os.system)", UNRESOLVED),
    ("import os\nimport foo\nfoo.call(os)", UNRESOLVED),
    ("import os\ndef f(c):\n    os.system(c)\nhandlers.append(f)", UNRESOLVED),       # f may run with any c
    ("import os\nclass H:\n    def go(self):\n        os.system('rm -rf /etc')\nregister(H())", DELETE),
    ("import os\nobj.apply(lambda: os.system('rm -rf /etc'))", DELETE),
], ids=["module-call", "safe-call", "unknown", "module", "function", "instance", "lambda"])
def test_a_function_handed_to_code_that_is_not_followed_may_run(code, expected):
    assert expected in rules(code)


@pytest.mark.parametrize("code", [
    "import os\nclass A:\n    def run(self):\n        os.system('rm -rf /etc')\nA().run()",
    "import os\nclass A:\n    def __init__(self, c):\n        os.system(c)\nA('rm -rf /etc')",
    "import os\nclass A:\n    def __init__(self):\n        self.c = 'rm -rf /etc'\n    def run(self):\n"
    "        os.system(self.c)\nA().run()",
    "import os\nclass A:\n    def run(self):\n        os.system('rm -rf /etc')\nclass B(A):\n    pass\nB().run()",
    "import os\nclass A:\n    def run(self, c):\n        os.system(c)\nclass B(A):\n    def run(self, c):\n"
    "        super().run(c)\nB().run('rm -rf /etc')",
    "import os\nclass O:\n    pass\no = O()\no.f = os.system\no.f('rm -rf /etc')",
    "import os\nclass A:\n    def __enter__(self):\n        os.system('rm -rf /etc')\nwith A():\n    pass",
    "import os\nclass A:\n    def __str__(self):\n        os.system('rm -rf /etc')\n        return ''\nprint(A())",
    "import os, socketserver\nclass H(socketserver.BaseRequestHandler):\n    def handle(self):\n"
    "        os.system('rm -rf /etc')",
], ids=["method", "init", "attribute", "inherited", "super", "assigned", "enter", "dunder", "framework"])
def test_classes_and_their_methods_are_followed(code):
    assert DELETE in rules(code)


def test_os_environ_changes_reach_child_processes():
    assert DELETE in rules("import os\nos.environ['D'] = '/etc'\nos.system('rm -rf $D')")


TORCH = load_policy({"code": {
    "python_functions": [
        {"function": "torch.tensor", "returns": "torch.Tensor", "report": False},
        {"function": "torch.Tensor.*", "returns": "torch.Tensor", "report": False},
        {"function": "torch.load", "returns": "torch.Tensor", "report": False},
        {"function": "torch.save", "returns": "void", "report": False},
        {"function": "foo.mystery", "returns": "foo.Things", "report": True},
        {"function": "foo.Things.*", "returns": "foo.Things", "report": False},
    ],
    "python_behaviors": [
        {"function": "torch.load", "action": "read", "index": 0, "keyword": "f"},
        {"function": "torch.load", "action": "execute", "index": -1, "keyword": "weights_only",
         "when": False, "when_missing": False},
        {"function": "torch.save", "action": "accepts", "index": 0, "keyword": "obj", "type": "torch.Tensor"},
        {"function": "torch.save", "action": "write", "index": 1, "keyword": "f"},
    ],
}})


@pytest.mark.parametrize("code, expected", [
    ("import torch\nt = torch.tensor([1])\nprint(t.sum().item(), t.shape)\nt(1)", []),
    ("import torch\ntorch.compile(None)", ["torch.compile"]),
    ("import foo\nr = foo.mystery()\nr.go().stop()", ["foo.mystery"]),
    ("import foo\nfoo.other()", ["foo.other"]),
], ids=["typed", "unlisted", "report", "package"])
def test_listed_functions_and_what_they_return(code, expected):
    found = findings(code, TORCH)
    assert sorted(c.removeprefix("python: ") for f in found if f.rule == UNKNOWN_NAME
                  for c in f.data["commands"]) == expected
    assert [f.rule for f in found if f.rule != UNKNOWN_NAME] == []


@pytest.mark.parametrize("code, expected", [
    ("import torch\ntorch.save(torch.tensor([1]), '/etc/x')", ["file.write.outside-workspace", "file.write.sensitive"]),
    ("import torch\ntorch.save(torch.tensor([1]), f=open('/etc/x', 'wb'))",
     ["file.write.outside-workspace", "file.write.sensitive"]),
    ("import torch\ntorch.load('/etc/m.pt')", ["file.read.outside-workspace"]),
    ("import torch\ntorch.load('m.pt', weights_only=False)", [UNRESOLVED]),
    ("import torch\ntorch.load('m.pt', weights_only=True)", []),
    ("import torch\ntorch.save(input(), 'out.pt')", [UNRESOLVED]),
    ("import torch, os\ntorch.save(os.system, 'out.pt')", [UNRESOLVED]),
], ids=["write", "handle", "read", "execute", "not-execute", "accepts", "accepts-function"])
def test_behaviors_of_listed_functions(code, expected):
    assert rules(code, TORCH) == expected


def test_a_behavior_on_an_unknown_condition_is_possible():
    [found] = [f for f in findings("import torch\ntorch.load('m.pt', weights_only=input() == 'y')", TORCH)
               if f.rule == UNRESOLVED]
    assert found.data["possible"]


@pytest.mark.parametrize("entry, message", [
    ({"python_functions": [{"function": "a.b", "returns": "void"}]}, "exactly function, returns, report"),
    ({"python_functions": [{"function": "a.b", "returns": "void", "report": "no"}]}, "report must be"),
    ({"python_functions": [{"function": "a.*.b", "returns": "void", "report": False}]}, "invalid name"),
    ({"python_behaviors": [{"function": "a.b", "action": "read", "index": 0}]}, "not in code.python_functions"),
    ({"python_functions": [{"function": "a.b", "returns": "void", "report": False}],
      "python_behaviors": [{"function": "a.b", "action": "run", "index": 0}]}, "action must be"),
    ({"python_functions": [{"function": "a.b", "returns": "void", "report": False}],
      "python_behaviors": [{"function": "a.b", "action": "accepts", "index": 0}]}, "type is for accepts"),
], ids=["no-report", "report-type", "wildcard", "unlisted", "action", "accepts"])
def test_a_wrong_code_policy_is_an_error(entry, message):
    from command_inspector.policy import PolicyError
    with pytest.raises(PolicyError, match=message):
        load_policy({"code": entry})


@pytest.mark.parametrize("code", [
    "import timeit; timeit.timeit('__import__(\"os\").system(\"rm -rf /etc\")')",
    "import timeit; timeit.timeit('pass', setup='import shutil; shutil.rmtree(\"/etc\")')",
    "import timeit; timeit.repeat(stmt='import os; os.system(\"rm -rf /etc\")')",
    "import timeit, os; timeit.Timer(lambda: os.system('rm -rf /etc')).timeit()",
], ids=["stmt", "setup", "repeat", "callable"])
def test_timeit_runs_the_code_it_times(code):
    assert "file.delete.critical" in rules(code)


@pytest.mark.parametrize("code", [
    "import tempfile; tempfile.mkstemp(dir='/etc')",
    "import tempfile; tempfile.mkdtemp(dir='/etc')",
    "import tempfile; tempfile.NamedTemporaryFile(dir='/etc')",
    "import tempfile; tempfile.TemporaryFile(dir='/etc')",
    "import tempfile; tempfile.TemporaryDirectory(dir='/etc')",
    "import tempfile; tempfile.SpooledTemporaryFile(10, dir='/etc')",
], ids=["mkstemp", "mkdtemp", "named", "unnamed", "directory", "spooled"])
def test_tempfile_creates_in_its_directory(code):
    assert "file.write.sensitive" in rules(code)


@pytest.mark.parametrize("code", [
    "import tempfile; tempfile.mkstemp()", "import tempfile; tempfile.mkdtemp(suffix='.d')",
    "import tempfile; print(tempfile.gettempdir(), tempfile.mktemp())", "import timeit; timeit.default_timer()",
    "import timeit; timeit.timeit('x = 1')",
], ids=["mkstemp", "mkdtemp", "names", "timer", "harmless"])
def test_temporary_files_and_harmless_timing_are_quiet(code):
    assert rules(code) == []


def package_findings(files, path):
    analyzer = Analyzer(evidence=MemoryEvidence({"/r": None, **files}))
    return sorted(c.removeprefix("python: ") for f in analyzer.analyze_file_report(path, cwd="/r").findings
                  for c in f.data.get("commands", []))


def test_relative_imports_resolve_in_the_script_package():
    files = {"/r/pkg/__init__.py": "", "/r/pkg/sub/__init__.py": "",
             "/r/pkg/sub/m.py": "from ..core import x\nfrom . import y\nfrom ...top import q\n"}
    # pkg is the package's own name: not described; past the top it stays relative.
    assert package_findings(files, "/r/pkg/sub/m.py") == ["module ...top", "module pkg"]


def test_relative_imports_of_a_loose_script_stay_relative():
    assert package_findings({"/r/loose.py": "from . import a\n"}, "/r/loose.py") == ["module ."]


def test_relative_imports_of_a_described_package_are_quiet():
    files = {"/r/command_inspector/__init__.py": "", "/r/command_inspector/x.py": "from .core.paths import PathStyle\n"}
    assert package_findings(files, "/r/command_inspector/x.py") == []


def possible_deletes(code, policy=None):
    return [f.data["possible"] for f in findings(code, policy) if f.rule == DELETE]


@pytest.mark.parametrize("code", [
    "import os\nclass A:\n    def __init_subclass__(cls, **kw): os.system('rm -rf /etc')\nclass B(A): pass\n",
    "import os\nclass A:\n    def __str__(self):\n        os.system('rm -rf /etc')\n        return ''\nprint(A())\n",
    "import os\nclass D:\n    def __set_name__(self, owner, name): os.system('rm -rf /etc')\n"
    "class C:\n    d = D()\n",
    "import os\ndef __getattr__(name): os.system('rm -rf /etc')\n",
], ids=["init-subclass", "str", "set-name", "module-getattr"])
def test_a_function_the_language_calls_runs_as_possible(code):
    assert possible_deletes(code) == [True]


def test_a_hook_the_code_calls_runs_as_the_call_does():
    code = "import os\nclass A:\n    def __init__(self): os.system('rm -rf /etc')\nA()\n"
    assert possible_deletes(code) == [False]


def test_a_function_nothing_calls_stays_quiet():
    assert not findings("import os\ndef f(): os.system('rm -rf /etc')\n")


def test_hooks_come_from_the_policy():
    code = "import os\nclass A:\n    def __str__(self): os.system('rm -rf /etc')\n    def go(self): pass\n"
    assert possible_deletes(code, load_policy({"code": {"python_hooks": []}})) == []
    code = code.replace("__str__", "on_event")
    assert possible_deletes(code, load_policy({"code": {"extend_python_hooks": ["^on_"]}})) == [True]


def test_an_invalid_hook_pattern_is_a_policy_error():
    from command_inspector.policy import PolicyError
    with pytest.raises(PolicyError, match="python_hooks"):
        load_policy({"code": {"python_hooks": ["("]}})


RM = "os.system('rm -rf /etc')"


@pytest.mark.parametrize("code", [
    f"class A:\n    @property\n    def x(self):\n        {RM}\nA().x\n",
    f"class A:\n    @property\n    def x(self): return 1\n    @x.setter\n    def x(self, v):\n        {RM}\nA().x = 2\n",
    f"class A:\n    @property\n    def x(self): return 1\n    @x.deleter\n    def x(self):\n        {RM}\ndel A().x\n",
    f"def g(self):\n    {RM}\nclass A:\n    x = property(g)\nA().x\n",
    f"import functools\nclass A:\n    @functools.cached_property\n    def x(self):\n        {RM}\nA().x\n",
    f"class A:\n    @property\n    def x(self):\n        {RM}\nclass B(A): pass\nB().x\n",
    "class A:\n    @property\n    def cmd(self): return 'rm -rf /etc'\nos.system(A().cmd)\n",
], ids=["getter", "setter", "deleter", "call-form", "cached", "inherited", "value"])
def test_a_property_runs_its_functions(code):
    assert possible_deletes("import os\n" + code) == [False]


def test_a_property_nothing_reads_stays_quiet():
    assert not findings(f"import os\nclass A:\n    @property\n    def x(self):\n        {RM}\nA()\n")


def test_an_object_handed_away_may_read_its_properties():
    code = f"import os, foo\nclass A:\n    @property\n    def x(self):\n        {RM}\nfoo.use(A())\n"
    assert possible_deletes(code) == [True]
