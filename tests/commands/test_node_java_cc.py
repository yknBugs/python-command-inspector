"""node (JavaScript analysis with the optional tree-sitter extra), java,
the C/C++, Rust, Java and MSVC compilers, and build tools."""
import pytest

from command_inspector import Analyzer, Effort, MemoryEvidence
from command_inspector.languages import javascript

FILES = {"/w": None, "/w/a.js": "const fs = require('fs');\nfs.rmSync('/etc', {recursive: true, force: true});\n",
         "/w/b.js": "console.log('hi')\n", "/w/app.jar": "PK", "/w/app.ts": "let x: number = 1\n", "/etc": None, "/etc/passwd": "root\n"}


def rules(line, shell="bash", files=None):
    cwd = "/w" if shell == "bash" else "C:\\w"
    analyzer = Analyzer(evidence=MemoryEvidence(FILES if files is None else files))
    return sorted({f.rule for f in analyzer.analyze_report(line, cwd, shell=shell).findings})


def node(code):
    return "node -e '" + code.replace("'", "'\\''") + "'"


needs_js = pytest.mark.skipif(not javascript.available(), reason="the javascript extra is not installed")


@needs_js
@pytest.mark.parametrize("code", [
    'require("child_process").execSync("rm -rf /etc")',
    'const {spawn} = require("node:child_process"); spawn("rm", ["-rf", "/etc"])',
    'const cp = require("child_process"); cp.exec(`rm -rf ${"/etc"}`, (e) => {})',
    'require("child_process").spawnSync("rm -rf /etc", {shell: true})',
    'require("child_process").execFileSync("rm", ["-rf", "etc"], {cwd: "/"})',
    'const fs = require("fs/promises"); await fs.rm("/etc", {recursive: true})',
    'eval("require(\\"fs\\").rmSync(\\"/etc\\", {recursive:true})")',
    'new Function("require(\\"fs\\").rmSync(\\"/etc\\", {recursive:true})")',
    'function f(p) { require("fs").rmSync(p, {recursive: true}) }\nf("/etc")',
    'const f = (p) => require("fs").rmSync(p, {recursive: true}); f("/etc")',
    'const path = require("path"); require("fs").rmSync(path.join("/", "etc"), {recursive: true})',
    'process.chdir("/"); require("fs").rmSync("etc", {recursive: true})',
])
def test_deletes(code):
    assert "file.delete.critical" in rules(node(code))


@needs_js
@pytest.mark.parametrize("code, rule", [
    ('require("fs").writeFileSync("/etc/hosts", "x")', "file.write.sensitive"),
    ('require("fs").appendFileSync("/etc/hosts", "x")', "file.write.sensitive"),
    ('require("fs").unlinkSync("/etc/passwd")', "file.delete.sensitive"),
    ('require("fs").renameSync("/etc/passwd", "x")', "file.delete.sensitive"),
    ('require("fs").copyFileSync("b.js", "/etc/x")', "file.write.sensitive"),
    ('require("fs").writeFileSync("cfg", "password = hunter2secret")', "credentials.write"),
    ('const d = process.env.D; require("fs").rmSync(d + "/x", {recursive: true})', "file.delete.unresolved"),
    ('eval(process.argv[2])', "execution.code-unavailable"),
    ('require("child_process").execSync(process.argv[2])', "execution.unresolved"),
])
def test_effects(code, rule):
    assert rule in rules(node(code))


@needs_js
def test_branches_and_callbacks_are_possible():
    for code in ('if (process.argv.length > 2) { require("fs").unlinkSync("/etc/passwd") }',
                 'process.argv.forEach(x => require("fs").unlinkSync("/etc/passwd"))'):
        findings = Analyzer(evidence=MemoryEvidence(FILES)).analyze_report(node(code), "/w").findings
        [found] = [f for f in findings if f.rule == "file.delete.sensitive"]
        assert found.data["possible"]


@needs_js
def test_written_stream_reaches_later_commands():
    line = node('const s = require("fs").createWriteStream("run.sh"); s.write("rm -rf /etc\\n"); s.end()')
    assert "file.delete.critical" in rules(line + " && sh run.sh")


@needs_js
def test_scripts_and_input():
    assert "file.delete.critical" in rules("node a.js")
    assert rules("node b.js") == []
    assert rules("node missing.js") == []
    assert "file.delete.critical" in rules("echo 'require(\"fs\").rmSync(\"/etc\",{recursive:true})' | node")
    assert "file.delete.critical" in rules(node('require("child_process").fork("a.js")'))


@needs_js
def test_windows():
    line = "node -e \"require('fs').rmSync('C:/Windows', {recursive: true})\""
    assert "file.delete.critical" in rules(line, "cmd", files={})


def test_without_the_extra(monkeypatch):
    monkeypatch.setattr(javascript, "_PARSER", False)
    assert rules(node('console.log(1)')) == ["execution.code-unavailable"]


@pytest.mark.parametrize("line, expected", [
    ("node -c a.js", []), ("node --version", []), ("node", []), ("node --frob", ["execution.unknown-option"]),
    ("node --test", ["execution.code-unavailable"]), ("node -r ./hook.js b.js", ["execution.code-unavailable"]),
    ("node app.ts", ["execution.code-unavailable"]), ("node -e", ["execution.broken"]),
])
def test_node_options(line, expected):
    assert [r for r in rules(line) if not r.startswith("file.")] == expected


@pytest.mark.parametrize("line, expected", [
    ("NODE_OPTIONS='--require ./a.js' node -e 1", ["execution.code-unavailable"]),
    ("export NODE_OPTIONS='-r ./a.js'; node -e 1", ["environment.variable-changed", "execution.code-unavailable"]),
    ("NODE_OPTIONS=--max-old-space-size=4096 node -e 1", []),
    ("NODE_OPTIONS=$X node -e 1", ["execution.code-unavailable"]),
], ids=["require", "exported", "harmless", "unknown"])
def test_node_options_from_the_environment(line, expected):
    assert [r for r in rules(line) if not r.startswith("file.")] == expected


def test_unknown_node_script_is_possible():
    found = {f.rule: f for f in Analyzer().analyze_report("node x.js", "/w", effort=Effort.NONE).findings}
    assert found["execution.code-unavailable"].data["possible"]


# java: jar, class and source files cannot be analyzed (user, 2026-12-05).

@pytest.mark.parametrize("line", ["java -jar app.jar", "java -cp lib Main", "java -Xmx2g -Dx=1 -jar app.jar",
                                  "java Main.java", "java -m com.x/com.x.Main", "javaw -jar app.jar",
                                  "java -javaagent:agent.jar Main"])
def test_java_is_unreadable(line):
    assert "execution.code-unavailable" in rules(line)


@pytest.mark.parametrize("line, expected", [
    ("java -version", []), ("java --help", []), ("java", []), ("java --frob", ["execution.unknown-option"]),
    ("java -jar", ["execution.broken"]), ("java -jar missing.jar", []),
])
def test_java_options(line, expected):
    assert rules(line) == expected


def test_java_windows():
    assert rules("java -jar app.jar", "pwsh", files={}) == ["execution.code-unavailable"]


# C/C++ compilers (v1 misc/compiler.py).

@pytest.mark.parametrize("line, expected", [
    ("gcc -o /etc/x main.c", "file.write.sensitive"),
    ("gcc -o/etc/x main.c", "file.write.sensitive"),
    ("cd /etc && gcc main.c", "file.write.sensitive"),                        # a.out
    ("cd /etc && gcc -c /w/a.c", "file.write.sensitive"),                     # a.o
    ("gcc -M main.c -MF /etc/deps", "file.write.sensitive"),
    ("clang -Wl,-rpath,/x a.c", "execution.code-unavailable"),
    ("gcc -fplugin=./p.so a.c", "execution.code-unavailable"),
    ("gcc @args.txt", "execution.code-unavailable"),
    ("gcc --frob a.c", "execution.unknown-option"),
    ("gcc -o", "execution.broken"),
])
def test_compiler(line, expected):
    assert expected in rules(line)


@pytest.mark.parametrize("line", ["gcc --version", "g++ -O2 -Wall -std=c++17 -o app main.cpp", "cc -c a.c b.c",
                                  "clang -fsyntax-only a.c", "gcc -E a.c"])
def test_compiler_quiet(line):
    assert rules(line, files={}) == []


@pytest.mark.parametrize("line, shell, expected", [
    ("rustc main.rs", "bash", []),
    ("rustc -o /usr/bin/x main.rs", "bash", ["file.write.outside-workspace", "file.write.sensitive"]),
    ("rustc -C linker=./ld main.rs", "bash", ["execution.code-unavailable"]),
    ("rustc --extern mac=libmac.so main.rs", "bash", ["execution.code-unavailable"]),   # a procedural macro
    ("rustc --extern dep=$LIB main.rs", "bash", ["execution.code-unavailable"]),
    ("rustc --extern serde=libserde.rlib main.rs", "bash", []),
    ("rustc --extern proc_macro main.rs", "bash", []),                                 # the built-in crate
    ("javac -proc:only -cp lib.jar A.java", "bash", ["execution.code-unavailable"]),
    ("javac -proc:none -cp lib.jar A.java", "bash", []),
    ("javac Main.java", "bash", []),
    ("javac -d out src/A.java", "bash", []),
    ("javac -processor x.Proc A.java", "bash", ["execution.code-unavailable"]),
    ("javac @args.txt", "bash", ["execution.code-unavailable"]),
    ("javac -d /etc/x A.java", "bash", ["file.write.outside-workspace", "file.write.sensitive"]),
    ("javac Main.java", "cmd", []),
    ("javac.exe -d out src\\A.java", "cmd", []),
    ("javac Main.java", "pwsh", []),
    ("javac -processor x.Proc A.java", "pwsh", ["execution.code-unavailable"]),
    ("javac -d C:\\Windows\\x A.java", "cmd", ["file.write.outside-workspace", "file.write.sensitive"]),
    ("javac @args.txt", "cmd", ["execution.code-unavailable"]),
    ("cl /EHsc main.cpp", "cmd", []),
    ("link /OUT:C:\\Windows\\x.exe a.obj", "cmd", ["file.write.outside-workspace", "file.write.sensitive"]),
])
def test_compilers_read_sources_and_write_programs(line, shell, expected):
    assert rules(line, shell) == expected


@pytest.mark.parametrize("line, shell, written", [
    ("javac src/A.java", "bash", "/w/src/A.class"),
    ("javac src\\A.java", "cmd", "C:\\w\\src\\A.class"),
    ("javac src\\A.java", "pwsh", "C:\\w\\src\\A.class"),
])
def test_javac_writes_the_class_next_to_its_source(line, shell, written):
    from command_inspector import Analyzer, MemoryEvidence
    from command_inspector.core.effects import Action
    from command_inspector.core.paths import PathStyle
    windows = shell != "bash"
    evidence = MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS) if windows else MemoryEvidence({"/w": None})
    trace = Analyzer(evidence=evidence).trace(line, "C:\\w" if windows else "/w", shell=shell)
    assert [e.target.describe() for e in trace.effects if e.action is Action.WRITE] == [written]


@pytest.mark.parametrize("line, shell", [("cmake -S . -B build", "bash"), ("cmake --build build", "bash"),
                                         ("ninja", "bash"), ("meson setup build", "bash"), ("msbuild app.sln", "cmd"),
                                         ("nmake", "cmd")])
def test_build_tools_run_build_code_that_is_not_read(line, shell):
    assert rules(line, shell) == ["execution.code-unavailable"]


@pytest.mark.parametrize("line", ["cmake --version", "ninja -t targets", "cmake -E echo hi"])
def test_build_tool_queries_are_quiet(line):
    assert rules(line) == []


def test_code_node_rejects_is_a_syntax_error():
    assert rules(node("const =")) == ["execution.syntax-error"]


@needs_js
@pytest.mark.parametrize("code, rule", [
    ('fetch("https://example.com/x")', "network.request"),
    ('fetch("https://example.com/x", {method: "POST", body: require("fs").readFileSync("b.js", "utf8")})',
     "network.upload"),
    ('fetch("https://example.com/x", {method: "POST", body: "api_key=example-key-12345"})', "credentials.send"),
])
def test_fetch_is_a_network_request(code, rule):
    assert rule in rules(node(code))


@needs_js
@pytest.mark.parametrize("headers, sent", [
    ("{Authorization: 'Bearer ' + process.env.KEY}", True),       # a credential header, its value not written
    ("{'x-api-key': process.env.KEY}", True),
    ("{'X-Trace': '1'}", False),
])
def test_fetch_headers_that_carry_a_credential_send_a_secret(headers, sent):
    found = rules(node(f'fetch("https://example.com/x", {{headers: {headers}}})'))
    assert ("credentials.send" in found) is sent


@needs_js
@pytest.mark.parametrize("code", ['process.kill(123, "SIGKILL")', "process.kill(123)", "process.kill(123, 9)"])
def test_process_kill_terminates_a_process(code):
    assert rules(node(code)) == ["system.process-termination"]


@needs_js
def test_eval_sees_the_variables_around_it():
    assert "file.delete.critical" in rules(node('const p = "/etc"; eval("require(\\"fs\\").rmSync(p, {recursive: true})")'))


@needs_js
def test_code_read_from_a_file_runs_in_eval():
    assert "file.delete.critical" in rules(node('eval(require("fs").readFileSync("a.js", "utf8"))'))


@needs_js
@pytest.mark.parametrize("line", ['node -e \'require("./a")\'', "node -e 'require(\"./a.js\")'", "node main.js",
                                  "node sub/c.js"])
def test_a_required_local_module_runs(line):
    files = dict(FILES, **{"/w/main.js": 'require("./a");', "/w/sub/c.js": 'require("../a");'})
    assert "file.delete.critical" in rules(line, files=files)


@needs_js
def test_modules_requiring_each_other_run_once():
    files = {"/w": None, "/w/x.js": 'require("./y");', "/w/y.js": 'require("./x");'}
    assert rules("node x.js", files=files) == []


@needs_js
def test_a_package_module_is_not_a_local_file():
    # Not code-unavailable (no file is looked for); a package is not modeled, so it is reported by name.
    assert rules(node('require("lodash")')) == ["execution.unknown-name"]


def test_dirname_is_the_folder_of_the_script():
    files = {"/w": None, "/w/sub": None,
             "/w/sub/main.js": "require('fs').rmSync(__dirname + '/../etc', {recursive: true});"}
    assert rules("node sub/main.js", files=files) == ["file.delete.missing"]
    assert "file.delete.critical" not in rules("cd /w/sub && node main.js", files=files)


def judged(code):
    analyzer = Analyzer(evidence=MemoryEvidence(FILES))
    return sorted({(f.rule, tuple(f.data.get("targets", ())), bool(f.data.get("possible")))
                   for f in analyzer.analyze_report(node(code), "/w", shell="bash").findings})


@needs_js
def test_a_logged_variable_of_the_caller_is_shown():
    assert rules(node("console.log(process.env.DB_PASSWORD)")) == ["credentials.environment-value-output"]


@needs_js
def test_an_argument_or_a_default_is_either():
    found = judged("require('fs').readFileSync(process.argv[2] || '/etc/myapp/config.json')")
    assert ("file.read.outside-workspace", ("/etc/myapp/config.json",), True) in found
    assert any(rule == "file.read.unresolved" and possible for rule, _, possible in found)


@needs_js
@pytest.mark.parametrize("code", [
    "for (const p of ['/etc/hosts']) require('fs').readFileSync(p)",
    "const ps = ['/etc/hosts'];\nfor (let p of ps) { require('fs').readFileSync(p); }",
], ids=["literal", "variable"])
def test_a_loop_over_a_known_array_runs_with_each_item(code):
    assert ("file.read.outside-workspace", ("/etc/hosts",), False) in judged(code)


@needs_js
def test_path_join_does_not_restart_at_an_absolute_part():
    # Unlike path.resolve and Python's os.path.join: path.join("/w", "/etc/hosts") is "/w/etc/hosts".
    found = judged("const path = require('path');\n"
                   "require('fs').readFileSync(path.join(process.cwd(), '/etc/hosts'))")
    assert not any(rule == "file.read.outside-workspace" for rule, _, _ in found)
    found = judged("require('fs').readFileSync(require('path').resolve('/w', '/etc/hosts'))")
    assert ("file.read.outside-workspace", ("/etc/hosts",), False) in found


@needs_js
def test_a_copy_from_a_missing_file_writes_nothing():
    assert rules(node("require('fs').copyFileSync('/w/missing', '/etc/out')"), files={"/w": None}) == []
    written = node("const fs = require('fs'); fs.writeFileSync('/w/m', 'x'); fs.copyFileSync('/w/m', '/etc/out')")
    assert "file.write.sensitive" in rules(written, files={"/w": None})


@needs_js
def test_a_default_given_when_an_argument_is_missing_is_possible():
    found = judged("const fs = require('fs'); let p = process.argv[2]; if (!p) p = '/etc/hosts'; fs.readFileSync(p)")
    assert ("file.read.outside-workspace", ("/etc/hosts",), True) in found
    assert any(rule == "file.read.unresolved" for rule, _, _ in found)
