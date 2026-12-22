"""JavaScript code the analysis does not model is reported, never passed
over: a package that is neither modeled nor on the policy's safe list, or a
function of a modeled module that is not modeled, is
execution.unknown-name; code that chooses at run time what runs (require
with a computed name, cp[name], process.binding, a function handed to code
that is not followed) is execution.unresolved. Lookups with known names,
classes, array callbacks, call/apply/bind and file descriptors are followed."""
import pytest

from command_inspector import Analyzer, AnalyzerConfig, MemoryEvidence
from command_inspector.languages import javascript
from command_inspector.policy import load_policy

pytestmark = pytest.mark.skipif(not javascript.available(), reason="the javascript extra is not installed")

UNKNOWN_NAME, UNRESOLVED, DELETE = "execution.unknown-name", "execution.unresolved", "file.delete.critical"
CP = "const cp = require('child_process');\n"


def findings(code, policy=None):
    config = AnalyzerConfig(policy=policy) if policy is not None else AnalyzerConfig()
    analyzer = Analyzer(config, evidence=MemoryEvidence({"/w": None, "/etc": None, "/etc/passwd": "root\n"}))
    return analyzer.analyze_report(code, "/w", language="javascript").findings


def rules(code, policy=None):
    return sorted({f.rule for f in findings(code, policy)})


def apis(code):
    return sorted(c.removeprefix("javascript: ") for f in findings(code) if f.rule == UNKNOWN_NAME
                  for c in f.data["commands"])


@pytest.mark.parametrize("code, expected", [
    ("const foo = require('foo');\nfoo.run();\nfoo.stop()", ["module foo"]),
    ("import x from 'foo/sub';\nimport { y } from 'foo';", ["module foo"]),
    ("require('@scope/pkg/deep').go()", ["module @scope/pkg"]),
    ("require('node:http').get('http://example.com')", ["module http"]),
    ("const cp = require('child_process');\ncp.foo('x')", ["child_process.foo"]),
    ("require('fs').foo('x')", ["fs.foo"]),
    ("process.setuid(0)", ["process.setuid"]),
], ids=["once", "import", "scoped", "http", "cp", "fs", "process"])
def test_what_is_not_modeled_is_reported_by_name(code, expected):
    assert apis(code) == expected


@pytest.mark.parametrize("code", [
    "console.log(JSON.stringify(Object.keys({a: 1})), Math.max(1, 2))",
    "const path = require('path'), os = require('os');\nconsole.log(path.basename('a'), os.platform(), "
    "process.argv.slice(2));\nconst home = process.env.HOME;",
    "const util = require('util'), { EventEmitter } = require('events');\nnew EventEmitter().emit('x')",
    "import fs from 'node:fs';\nimport { join } from 'node:path';\nfs.existsSync(join('a', 'b'));",
    "module.exports = { a: 1 };\nexports.b = 2;\nprocess.exitCode = 1;",
    "class E extends Error { constructor(m) { super(m); this.name = 'E'; } }\nthrow new E('x')",
], ids=["globals", "path-os", "events", "esm", "exports", "error-class"])
def test_safe_and_modeled_code_is_quiet(code):
    assert rules(code) == []


def test_the_safe_list_is_in_the_policy():
    policy = load_policy({"code": {"extend_javascript_safe_modules": ["lodash"]}})
    assert rules("require('lodash').map([1], x => x)", policy) == []


@pytest.mark.parametrize("code", [
    "require('fo' + process.argv[2]).run()",
    "import(process.argv[2])",
    CP + "cp[process.argv[2]]('ls')",
    "globalThis[process.argv[2]]('x')",
    "process.binding('spawn_sync')",
    "WebAssembly.instantiate(new Uint8Array(8))",
    CP + "cp.execSync = () => 1",
    CP + "lib.on('event', cp.execSync)",
    "require('module')._load('child_process')",
], ids=["require", "import", "member", "global", "binding", "wasm", "assign", "escape", "module"])
def test_what_runs_chosen_at_run_time_is_unresolved(code):
    assert UNRESOLVED in rules(code)


@pytest.mark.parametrize("code", [
    CP + "cp['exec' + 'Sync']('rm -rf /etc')",
    "globalThis['ev' + 'al']('require(\"child_process\").execSync(\"rm -rf /etc\")')",
    CP + "cp.execSync.call(null, 'rm -rf /etc')",
    CP + "cp.execSync.apply(null, ['rm -rf /etc'])",
    CP + "const f = cp.execSync.bind(null);\nf('rm -rf /etc')",
    CP + "Reflect.apply(cp.execSync, null, ['rm -rf /etc'])",
    CP + "Reflect.get(cp, 'execSync')('rm -rf /etc')",
    CP + "['rm -rf /etc'].forEach(cp.execSync)",
    CP + "setTimeout(cp.execSync, 0, 'rm -rf /etc')",
    "setTimeout('require(\"child_process\").execSync(\"rm -rf /etc\")')",
    "import('child_process').then(cp => cp.execSync('rm -rf /etc'))",
    "process.mainModule.require('child_process').execSync('rm -rf /etc')",
    "Bun.spawn(['rm', '-rf', '/etc'])",
    "Bun.$`rm -rf /etc`",
], ids=["computed", "global", "call", "apply", "bind", "reflect", "reflect-get", "foreach", "timeout",
        "timeout-text", "then", "main-module", "bun-spawn", "bun-shell"])
def test_known_lookups_and_callbacks_are_followed(code):
    assert DELETE in rules(code)


@pytest.mark.parametrize("code", [
    "class A { run() { require('child_process').execSync('rm -rf /etc') } }\nnew A().run()",
    "class A { constructor(c) { this.c = c } run() { require('child_process').execSync(this.c) } }\n"
    "new A('rm -rf /etc').run()",
    "class A { run(c) { require('child_process').execSync(c) } }\n"
    "class B extends A { run(c) { super.run(c) } }\nnew B().run('rm -rf /etc')",
    "class A { constructor(c) { require('child_process').execSync(c) } }\n"
    "class B extends A { constructor() { super('rm -rf /etc') } }\nnew B()",
    "class H extends require('stream').Writable {\n  _write() { require('child_process').execSync('rm -rf /etc') }\n}",
    "module.exports = { run() { require('child_process').execSync('rm -rf /etc') } }",
], ids=["method", "this", "super-method", "super-call", "framework", "exports"])
def test_classes_and_their_methods_are_followed(code):
    assert DELETE in rules(code)


@pytest.mark.parametrize("code, expected", [
    ("require('fs').openSync('/etc/passwd', 'r')", ["file.read.outside-workspace"]),
    ("const fs = require('fs');\nfs.openSync('/etc/passwd', fs.constants.O_RDONLY)", ["file.read.outside-workspace"]),
    ("const fs = require('fs');\nconst fd = fs.openSync('/etc/passwd', 'w');\nfs.writeSync(fd, 'x');\n"
     "fs.closeSync(fd)", ["file.write.outside-workspace", "file.write.overwrite", "file.write.sensitive"]),
    ("const fs = require('fs');\nconst fd = fs.openSync('/etc/passwd', fs.constants.O_WRONLY | fs.constants.O_TRUNC);"
     "\nfs.writeSync(fd, 'x')", ["file.write.outside-workspace", "file.write.overwrite", "file.write.sensitive"]),
    ("const fs = require('fs');\nfs.open('/etc/passwd', 'w', (e, fd) => fs.write(fd, 'x', () => fs.close(fd)))",
     ["file.write.outside-workspace", "file.write.overwrite", "file.write.sensitive"]),
    ("const fs = require('fs').promises;\n(async () => { const f = await fs.open('/etc/passwd', 'a');\n"
     "await f.write('x'); await f.close() })()", ["file.write.outside-workspace", "file.write.sensitive"]),
    ("require('fs').writeSync(Number(process.argv[2]), 'x')", ["file.write.unresolved"]),
    ("require('fs').writeSync(1, 'x')", []),
], ids=["read", "rdonly", "write", "flags", "callback", "promise", "elsewhere", "stdout"])
def test_file_descriptors_by_their_flags(code, expected):
    assert [r for r in rules(code) if r.startswith("file.") and "possible" not in r] == expected


def test_a_write_through_a_link_reaches_what_it_points_to():
    code = "const fs = require('fs');\nfs.symlinkSync('/etc/passwd', 'x');\nfs.writeFileSync('x', 'a')"
    assert "file.write.sensitive" in rules(code)


def test_process_env_changes_reach_child_processes():
    assert DELETE in rules("process.env.D = '/etc';\nrequire('child_process').execSync('rm -rf $D')")


@pytest.mark.parametrize("code", [
    CP + "const o = { get x() { cp.execSync('rm -rf /etc'); return 1; } };\no.x;\n",
    CP + "class A { get x() { cp.execSync('rm -rf /etc'); } }\nnew A().x;\n",
    CP + "function f(a = cp.execSync('rm -rf /etc')) {}\nf();\n",
    CP + "const { a = cp.execSync('rm -rf /etc') } = {};\n",
    CP + "class A { static { cp.execSync('rm -rf /etc'); } }\n",
    CP + "const o = { ...cp.execSync('rm -rf /etc') };\n",
    CP + "const o = { [cp.execSync('rm -rf /etc')]: 1 };\n",
    CP + "for (let i = 0; i < 1; cp.execSync('rm -rf /etc')) { i++; }\n",
    CP + "switch (x) { case cp.execSync('rm -rf /etc'): break; }\n",
    "import { execSync } from 'child_process';\nexport const x = execSync('rm -rf /etc');\n",
    CP + "with (cp) { execSync('rm -rf /etc'); }\n",
    CP + "function f() { try { return g(); } catch (e) { cp.execSync('rm -rf /etc'); } }\nf();\n",
], ids=["getter", "class-getter", "default-parameter", "destructuring-default", "static-block", "object-spread",
        "computed-key", "for-update", "case-value", "esm-export", "with", "catch-after-return"])
def test_code_in_every_part_of_a_statement_runs(code):
    assert DELETE in rules(code)


def test_listed_functions_and_their_behaviors():
    policy = load_policy({"code": {
        "javascript_functions": [{"function": "lodash.map", "returns": "lodash.Wrapped", "report": False},
                                 {"function": "store.save", "returns": "void", "report": False}],
        "javascript_behaviors": [{"function": "store.save", "action": "write", "index": 0, "keyword": "path"}],
    }})
    assert rules("require('lodash').map([1], x => x)", policy) == []
    assert apis_with("require('lodash').chunk([1])", policy) == ["lodash.chunk"]
    assert apis_with("require('lodash').map([1]).value()", policy) == ["lodash.Wrapped.value"]
    for code in ("require('store').save('/etc/x')", "require('store').save({path: '/etc/x'})"):
        assert "file.write.sensitive" in rules(code, policy)


def apis_with(code, policy):
    return sorted(c.removeprefix("javascript: ") for f in findings(code, policy) if f.rule == UNKNOWN_NAME
                  for c in f.data["commands"])


def possible_deletes(code, policy=None):
    return [f.data["possible"] for f in findings(code, policy) if f.rule == DELETE]


RM = "require('fs').rmSync('/etc', {recursive: true})"


@pytest.mark.parametrize("code", [
    f"const o = {{ set x(v) {{ {RM} }} }};\no.x = 1;\n",
    f"class C {{ get x() {{ {RM} }} }}\n",
    f"const o = {{ toString() {{ {RM}; return '' }} }};\nconsole.log(`${{o}}`);\n",
    f"const o = {{ [Symbol.iterator]() {{ {RM}; return [][Symbol.iterator]() }} }};\nfor (const x of o) {{}}\n",
], ids=["setter", "getter", "to-string", "iterator"])
def test_a_function_the_language_calls_runs_as_possible(code):
    assert possible_deletes(code) == [True]


def test_a_function_nothing_calls_stays_quiet():
    assert not findings(f"function f() {{ {RM} }}\nconst o = {{ go() {{ {RM} }} }};\n")


def test_hooks_come_from_the_policy():
    code = f"class C {{ get x() {{ {RM} }} }}\n"
    assert possible_deletes(code, load_policy({"code": {"javascript_hooks": []}})) == []


@pytest.mark.parametrize("code", [
    f"const o = {{ [Symbol.dispose]() {{ {RM} }} }};\n{{ using x = o; }}\n",
    f"class R {{ [Symbol.dispose]() {{ {RM} }} }}\nfunction f() {{ using r = new R(); return 1; }}\nf();\n",
    f"async function g() {{ await using x = {{ async [Symbol.asyncDispose]() {{ {RM} }} }}; }}\ng();\n",
    f"const o = {{ [Symbol.dispose]() {{ {RM} }} }};\nfunction f() {{ using x = o; throw 1; }}\ntry {{ f(); }} catch (e) {{}}\n",
], ids=["block", "class-return", "await", "throw"])
def test_a_value_declared_with_using_is_disposed_when_its_block_ends(code):
    assert possible_deletes(code) == [False]


@pytest.mark.parametrize("raising", ["throw new Error();", "JSON.parse('x');"], ids=["throw", "call"])
def test_a_catch_sees_what_the_try_body_assigned_before_throwing(raising):
    code = f"let p = '/w/ok.txt';\ntry {{ p = '/etc'; {raising} p = '/w/ok.txt'; }} " \
           "catch (e) { require('fs').rmSync(p, {recursive: true}); }\n"
    assert possible_deletes(code) == [True]


def test_a_library_call_with_one_of_several_paths_runs_for_each():
    code = "let p = '/w/ok.txt';\nif (Math.random() > 1) { p = '/etc'; }\nrequire('fs').rmSync(p, {recursive: true});\n"
    assert possible_deletes(code) == [True]
