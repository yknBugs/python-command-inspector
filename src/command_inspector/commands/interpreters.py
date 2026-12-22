"""Language interpreters and compilers: python, node, java, C/C++ compilers
(v1 ``python/``, ``javascript/``, ``misc/compiler.py`` and the interpreter
options of ``shared/commands.py``).

``python -c CODE``, ``python FILE`` (when its content is known) and Python on
standard input are analyzed (``languages.python``); a script whose content is
not known is execution.code-unavailable, possible. ``-m pip``, ``-m pytest``,
``-m twine`` are the pip, pytest and twine models; ``-m venv DIR`` creates
DIR; other modules run code that is not read.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import replace

from ..core.effects import Action, Effect, Reach
from ..core.evidence import FileKind, Stat
from ..core.paths import FsPath
from ..core.state import Status
from ..core.targets import CredentialTarget, UnknownReason, UnknownTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value, concat
from .base import CommandResult, Invocation, broken, information, unmodeled_options
from .packages import Pip, Pytest, Twine

_PY_FLAGS = set("bBdEhiIOPqsSuvVxR")
_PY_VALUED = {"-W", "-X", "--check-hash-based-pycs"}


def _unavailable(call: Invocation, what: str, *, possible: bool = False) -> Effect:
    return Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE, f"{call.name}: {what}"),
                  reach=Reach.POSSIBLE if possible else Reach.CERTAIN)


def _output(call: Invocation, effects: list[Effect], runs=(), status: Status = Status.UNKNOWN,
            printed: tuple[Text, ...] = ()) -> CommandResult:
    """``printed``: what the code is known to show (print, console.log), in
    order. The rest of its output is not known."""
    rest = Text.opaque(TextKind.ANY, f"output of {call.name}")
    stdout = Value.of(concat([*printed, rest], call.limits.value_bytes, f"output of {call.name}")) if printed \
        else Value.of(rest)
    shown = Value.of(concat(list(printed), call.limits.value_bytes, f"output of {call.name}")) if printed else None
    return CommandResult(effects=effects, runs=list(runs), stdout=stdout,
                         stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=status, shown=shown)


def _python_options(call: Invocation) -> tuple[str, Arg | None, list[Arg], list[str]] | CommandResult:
    """(mode, operand, rest, unknown): mode is "code", "module", "script",
    "stdin" or "interactive"."""
    args = list(call.args)
    index = 0
    while index < len(args):
        word = args[index].known
        if word is None:
            return "script", args[index], args[index + 1:], []
        if word == "-":
            return "stdin", None, args[index + 1:], []
        if word == "--":
            index += 1
            break
        if not word.startswith("-"):
            break
        if word in ("--help", "--version", "--help-env", "--help-xoptions", "--help-all"):
            return information(call)
        if word in _PY_VALUED:
            index += 2
            continue
        if word.startswith("--"):
            if word.split("=")[0] in _PY_VALUED:
                index += 1
                continue
            return "unknown", None, [], [word]
        if call.name.casefold() == "py" and len(word) > 1 and (word[1].isdigit()):
            index += 1                              # the Windows launcher's -3.11
            continue
        letters = word[1:]
        for position, letter in enumerate(letters):
            if letter in ("c", "m"):
                attached = letters[position + 1:]
                if attached:
                    operand: Arg | None = Arg(Text.literal(attached))
                    rest = args[index + 1:]
                elif index + 1 < len(args):
                    operand, rest = args[index + 1], args[index + 2:]
                else:
                    return broken(call, f"Argument expected for the -{letter} option")
                return ("code" if letter == "c" else "module"), operand, rest, []
            if letter in ("W", "X"):
                if not letters[position + 1:]:
                    index += 1
                break
            if letter in ("h", "V") and position == 0 and len(letters) == 1:
                return information(call)
            if letter not in _PY_FLAGS:
                return "unknown", None, [], [word]
        index += 1
    if index < len(args):
        return "script", args[index], args[index + 1:], []
    return ("stdin" if call.piped else "interactive"), None, [], []


class Python:
    """python, python3, python3.X, pypy: the code it runs is analyzed."""
    names = frozenset({"python", "python2", "python3", "python2.7", "pypy", "pypy3",
                       *(f"python3.{minor}" for minor in range(0, 21))})

    def run(self, call: Invocation) -> CommandResult:
        from ..languages.python import read_source
        parsed = _python_options(call)
        if isinstance(parsed, CommandResult):
            return parsed
        mode, operand, rest, unknown = parsed
        if unknown:
            return unmodeled_options(call, unknown)
        if mode == "interactive":
            return _output(call, [])
        if mode == "module":
            return self.module(call, operand, rest)
        effects: list[Effect] = []
        script: Text | None = None
        if mode == "code":
            source, origin = operand.known, f"{call.name} -c"
            if source is None:
                return _output(call, [_unavailable(call, f"-c {operand.describe()}")])
        elif mode == "stdin":
            single = call.stdin.single
            source, origin = (single.known if single is not None else None), f"{call.name} reading its input"
            if source is None:
                return _output(call, [_unavailable(call, "Python code on its input")])
        else:
            target = call.paths.target(operand.text)
            effects.append(Effect(Action.READ, target))
            path = getattr(target, "path", None)
            info = call.fs.stat(path) if isinstance(path, FsPath) else None
            if isinstance(info, Stat) and info.kind in (FileKind.MISSING, FileKind.DIRECTORY) and not (
                    info.kind is FileKind.DIRECTORY):
                return CommandResult(effects=effects, stderr=Value.literal(
                    f"{call.name}: can't open file {operand.describe()}\n"), status=Status.FAILURE)
            source, origin = read_source(call, target), f"{call.name} {operand.describe()}"
            if source is None:
                effects.append(_unavailable(call, f"the script {operand.describe()}", possible=True))
                return _output(call, effects)
            # __file__ of the main script is its absolute path.
            script = path.as_text() if isinstance(path, FsPath) else operand.text
        if origin == f"{call.name} -c":
            effects += _written_secret(call, source)
        result = python_code(call, source, origin, script)
        result.effects[:0] = effects
        return result

    def module(self, call: Invocation, operand: Arg, rest: list[Arg]) -> CommandResult:
        name = operand.known
        inner = replace(call, args=tuple(rest))
        if name in ("pip", "pip3"):
            return Pip().run(replace(inner, name="pip"))
        if name == "pytest":
            return Pytest().run(replace(inner, name="pytest"))
        if name == "twine":
            return Twine().run(replace(inner, name="twine"))
        if name in ("venv", "virtualenv"):
            folders = [a for a in rest if a.known is None or not a.known.startswith("-")]
            if not folders:
                return broken(call, "the following arguments are required: ENV_DIR")
            return _output(call, [Effect(Action.CREATE, call.paths.target(a.text), created=FileKind.DIRECTORY)
                                  for a in folders])
        if name == "json.tool":
            files = [a for a in rest if a.known is None or not a.known.startswith("-")]
            effects = [Effect(Action.READ, call.paths.target(files[0].text))] if files else []
            if len(files) > 1:
                effects.append(Effect(Action.WRITE, call.paths.target(files[1].text),
                                      Value.opaque(TextKind.ANY, "formatted JSON")))
            return _output(call, effects)
        if name == "timeit":
            return _timeit(call, rest)
        if name in ("py_compile", "compileall"):
            return _compile(call, name, rest)
        if name in ("ensurepip", "site", "this", "platform", "sysconfig"):
            return _output(call, [])
        shown = operand.describe()
        return _output(call, [_unavailable(call, f"the module {shown}")])


_TIMEIT_VALUED = {"-n": "number", "-r": "repeat", "-s": "setup", "-u": "unit"}
_TIMEIT_LONG = {"--number", "--repeat", "--setup", "--unit"}
_COMPILEALL_VALUED = {"-r", "-d", "-s", "-p", "-x", "-i", "-j", "-o", "-e", "--invalidation-mode"}


def _timeit(call: Invocation, rest: list[Arg]) -> CommandResult:
    """``python -m timeit [-s SETUP] STATEMENT...``: the setup and the
    statements run as Python code."""
    setup: list[Arg] = []
    statements: list[Arg] = []
    index = 0
    while index < len(rest):
        word = rest[index].known
        if statements or word is None or not word.startswith("-") or word == "-":
            statements.append(rest[index])
        elif word == "--":
            statements.extend(rest[index + 1:])
            break
        elif word in _TIMEIT_VALUED or word in _TIMEIT_LONG:
            if index + 1 < len(rest):
                (setup if word in ("-s", "--setup") else []).append(rest[index + 1])
            index += 1
        elif "=" in word and word.split("=", 1)[0] in _TIMEIT_LONG:
            if word.startswith("--setup="):
                setup.append(Arg(Text.literal(word.split("=", 1)[1])))
        elif len(word) > 2 and word[:2] in _TIMEIT_VALUED and not word.startswith("--"):
            if word.startswith("-s"):
                setup.append(Arg(Text.literal(word[2:])))
        index += 1
    parts = setup + statements
    if any(a.known is None or a.spread for a in parts):
        return _output(call, [_unavailable(call, "the code given to timeit")])
    source = "\n".join(a.known for a in parts if a.known is not None) or "pass"
    return python_code(call, source, f"{call.name} -m timeit")


def _compile(call: Invocation, name: str, rest: list[Arg]) -> CommandResult:
    """``python -m py_compile FILE...`` and ``python -m compileall PATH...``:
    the sources are read and their bytecode written to ``__pycache__`` next
    to them (``-b``: next to each source); a folder is compiled with all
    below it. No path (compileall: the folders of sys.path; a
    ``-`` or ``-i LIST``: names read from input) writes where is not known."""
    operands: list[Arg] = []
    effects: list[Effect] = []
    legacy = False
    lists = False
    index = 0
    while index < len(rest):
        word = rest[index].known
        if word is not None and word.startswith("-") and word != "-":
            legacy = legacy or word == "-b"
            if name == "compileall" and word in _COMPILEALL_VALUED:
                if word == "-i" and index + 1 < len(rest):
                    lists = True
                    if rest[index + 1].known != "-":
                        effects.append(Effect(Action.READ, call.paths.target(rest[index + 1].text)))
                index += 1
        else:
            operands.append(rest[index])
        index += 1
    windows = call.paths.style.name == "WINDOWS"
    join = (lambda *p: "\\".join(p)) if windows else posixpath.join
    bytecode = Value.opaque(TextKind.ANY, "Python bytecode")
    for operand in operands:
        text = operand.known
        if text == "-" or operand.spread:
            lists = True
            continue
        folder = name == "compileall" and not (text or "").lower().endswith((".py", ".pyw"))
        if folder:
            # Only its .py files are read, and only __pycache__ folders written (the one at the top stands
            # for those below; -b writes .pyc files beside the sources instead).
            if text is None:
                effects.append(Effect(Action.WRITE, call.paths.target(operand.text), bytecode, recursive=True))
            elif legacy:
                effects.append(Effect(Action.WRITE, call.paths.target(Text.literal(join(text, "*.pyc"))), bytecode))
            else:
                effects.append(Effect(Action.WRITE, call.paths.target(Text.literal(join(text, "__pycache__"))),
                                      bytecode, recursive=True))
            continue
        effects.append(Effect(Action.READ, call.paths.target(operand.text)))
        if text is None:
            written = Text.opaque(TextKind.ANY, f"the bytecode of {operand.describe()}")
        elif legacy:
            written = Text.literal(text + "c")
        else:
            head, _, tail = text.replace("\\", "/").rpartition("/") if windows else text.rpartition("/")
            stem = tail.rsplit(".", 1)[0]
            written = Text.literal(join(head, "__pycache__", f"{stem}.*.pyc") if head else
                                   join("__pycache__", f"{stem}.*.pyc"))
        effects.append(Effect(Action.WRITE, call.paths.target(written), bytecode))
    if lists or (name == "compileall" and not operands):
        effects.append(Effect(Action.WRITE, call.paths.target(Text.opaque(TextKind.ANY, "Python bytecode files")),
                              bytecode))
    return _output(call, effects)


class WindowsPython(Python):
    names = frozenset({"python", "python3", "py", "pythonw", "pypy", "pypy3",
                       *(f"python3.{minor}" for minor in range(0, 21))})
    platform = "windows"


# node -------------------------------------------------------------------------------------------

_NODE_VALUED = {"-r", "--require", "--import", "--loader", "--experimental-loader", "--input-type", "--env-file",
                "--env-file-if-exists", "--conditions", "-C", "--title", "--stack-size", "--test-reporter",
                "--test-reporter-destination", "--test-name-pattern", "--watch-path", "--disable-warning",
                "--redirect-warnings", "--diagnostic-dir", "--report-dir", "--icu-data-dir", "--openssl-config",
                "--max-http-header-size", "--unhandled-rejections", "--dns-result-order", "--cpu-prof-dir",
                "--heap-prof-dir"}
_NODE_FLAG_FAMILIES = ("--experimental-", "--no-", "--trace-", "--max-", "--inspect", "--stack-", "--harmony",
                       "--enable-", "--expose-", "--frozen-", "--heapsnapshot", "--heap-prof", "--cpu-prof",
                       "--report-", "--use-", "--zero-fill", "--abort-on", "--preserve-symlinks", "--pending-",
                       "--throw-deprecation", "--trace", "--watch", "--warnings", "--deprecation", "--insecure-http",
                       "--jitless", "--force-", "--disallow-", "--allow-", "--permission", "--secure-heap",
                       "--snapshot", "--build-snapshot", "--openssl-", "--tls-", "--title=", "--security-revert",
                       "--v8-", "--perf-", "--interpreted-frames", "--interactive", "--verify-base-objects",
                       "--prof", "--completion-bash", "--node-memory-debug", "--strip-types")


_NODE_PRELOAD = ("-r", "--require", "--import", "--loader", "--experimental-loader")


def _node_options(call: Invocation) -> list[Effect]:
    """``NODE_OPTIONS`` in node's environment: options read before the
    command line's. A module it preloads (``--require ./a.js``) runs, not
    read. A value the command set that is not known may preload one; one
    the caller gave and the command never changed is the caller's choice."""
    value = call.env.get("NODE_OPTIONS")
    if value is None:
        return []
    known = value.known
    if known is None:
        inherited = all(getattr(segment, "variable", None) == "NODE_OPTIONS"
                        for text in value for segment in text.segments if not isinstance(segment, str))
        return [] if inherited else [_unavailable(call, "modules NODE_OPTIONS may preload", possible=True)]
    effects = []
    for options in set(known):
        words = options.split()
        for position, word in enumerate(words):
            name, sep, given = word.partition("=")
            if name not in _NODE_PRELOAD:
                continue
            module = given if sep else (words[position + 1] if position + 1 < len(words) else None)
            if module is None or module.strip("'\"").removeprefix("node:") not in ("fs", "path", "os", "util"):
                effects.append(_unavailable(call, f"the module NODE_OPTIONS preloads ({module or 'none given'})"))
    return effects


class Node:
    """node: ``-e``/``-p`` code, a script (``.js``, ``.mjs``, ``.cjs``) and
    code on standard input are analyzed when the ``javascript`` extra is
    installed; ``-c`` only checks syntax; ``-r``/``--import``/``--loader``
    preload a module (code that is not read unless built in); ``--test``
    runs the test files (not read)."""
    names = frozenset({"node", "nodejs"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        index, effects = 0, _node_options(call)
        code: Arg | None = None
        check = test = False
        while index < len(args):
            word = args[index].known
            if word is None or not word.startswith("-") or word == "-":
                break
            if word == "--":
                index += 1
                break
            name, sep, value = word.partition("=")
            if name in ("-v", "--version", "-h", "--help", "--v8-options"):
                return information(call)
            if name in ("-e", "--eval", "-p", "--print"):
                if sep:
                    code = Arg(Text.literal(value))
                elif index + 1 < len(args):
                    code = args[index + 1]
                    index += 1
                else:
                    return broken(call, f"{name} requires an argument")
                index += 1
                break
            if name in ("-c", "--check"):
                check = True
            elif name == "--test":
                test = True
            elif name in ("-i", "--interactive"):
                pass
            elif name in _NODE_VALUED:
                given = Arg(Text.literal(value)) if sep else (args[index + 1] if index + 1 < len(args) else None)
                if given is None:
                    return broken(call, f"{name} requires an argument")
                if not sep:
                    index += 1
                if name in ("-r", "--require", "--import", "--loader", "--experimental-loader"):
                    module = given.known
                    if module is None or not module.removeprefix("node:") in ("fs", "path", "os", "util"):
                        effects.append(_unavailable(call, f"the preloaded module {given.describe()}"))
                elif name in ("--env-file", "--env-file-if-exists"):
                    effects.append(Effect(Action.READ, call.paths.target(given.text)))
            elif not name.startswith(_NODE_FLAG_FAMILIES):
                return unmodeled_options(call, [name])
            index += 1
        operand = args[index] if code is None and index < len(args) else None
        if check:
            if operand is not None:
                effects.append(Effect(Action.READ, call.paths.target(operand.text)))
            return _output(call, effects)
        if test:
            where = " ".join(a.describe() for a in args[index:]) or "the test files"
            return _output(call, effects + [_unavailable(call, f"the tests in {where}")])
        return self.analyze(call, effects, code, operand)

    def analyze(self, call: Invocation, effects: list[Effect], code: Arg | None, operand: Arg | None) \
            -> CommandResult:
        from ..languages.javascript import _folder, available
        from ..languages.python import read_source
        script: object = None
        if code is not None:
            source, origin = code.known, f"{call.name} -e"
            if source is None:
                return _output(call, effects + [_unavailable(call, f"-e {code.describe()}")])
        elif operand is None or operand.known == "-":
            if not call.piped and operand is None:
                return _output(call, effects)
            single = call.stdin.single
            source, origin = (single.known if single is not None else None), f"{call.name} reading its input"
            if source is None:
                return _output(call, effects + [_unavailable(call, "JavaScript on its input")])
        else:
            target = call.paths.target(operand.text)
            effects.append(Effect(Action.READ, target))
            path = getattr(target, "path", None)
            info = call.fs.stat(path) if isinstance(path, FsPath) else None
            if isinstance(info, Stat) and info.kind is FileKind.MISSING:
                return CommandResult(effects=effects, stderr=Value.literal(
                    f"{call.name}: Cannot find module {operand.describe()}\n"), status=Status.FAILURE)
            source, origin = read_source(call, target), f"{call.name} {operand.describe()}"
            script = target
            known = operand.known or ""
            if known.endswith((".ts", ".mts", ".cts", ".node", ".wasm")):
                return _output(call, effects + [_unavailable(call, f"the program {operand.describe()}")])
            if source is None:
                return _output(call, effects + [_unavailable(call, f"the script {operand.describe()}",
                                                             possible=True)])
        if origin == f"{call.name} -e" and available():
            effects += _written_secret(call, source)
        result = javascript_code(call, source, origin, _folder(script) if script is not None else None)
        result.effects[:0] = effects
        return result


def _too_large(call: Invocation, source: str) -> bool:
    return len(source.encode("utf-8", "surrogatepass")) > call.limits.source_bytes


def _budget(call: Invocation, origin: str) -> Effect:
    """Code past ``source_bytes`` is not read, as a shell's own source is not."""
    return Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.BUDGET_EXCEEDED,
                                                f"{origin}: source exceeds {call.limits.source_bytes} bytes"))


def python_code(call: Invocation, source: str, origin: str, file: Text | None = None) -> CommandResult:
    """What Python ``source`` does when ``call`` runs it; ``origin`` names
    the code in diagnostics (``python -c``, a file); ``file`` is the script's
    path (``__file__``). Invalid Python runs nothing (execution.syntax-error)."""
    from ..languages.python import PythonAnalysis
    if _too_large(call, source):
        return _output(call, [_budget(call, origin)])
    analysis = PythonAnalysis(call, origin=origin)
    if not analysis.run(source, file=file):
        effect = Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.SYNTAX_ERROR, f"{origin}: not valid Python"))
        return CommandResult(effects=[effect], stderr=Value.literal(f"{call.name}: SyntaxError\n"),
                             status=Status.FAILURE)
    return _output(call, list(analysis.effects), analysis.runs, printed=tuple(analysis.printed))


def javascript_code(call: Invocation, source: str, origin: str, base: Text | None = None) -> CommandResult:
    """What JavaScript ``source`` does when ``call`` runs it; ``base`` is the
    folder ``require("./x")`` starts from (the script's own; else the working
    directory). Without the javascript extra the code is not read."""
    from ..languages.javascript import JavaScriptAnalysis, available
    if not available():
        return _output(call, [_unavailable(call, "JavaScript (install the javascript extra to analyze it)")])
    if _too_large(call, source):
        return _output(call, [_budget(call, origin)])
    analysis = JavaScriptAnalysis(call, origin=origin)
    if base is not None:
        analysis.base = base
    if not analysis.run(source):
        effect = Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.SYNTAX_ERROR, f"{origin}: not valid JavaScript"))
        return CommandResult(effects=[effect], stderr=Value.literal(f"{call.name}: SyntaxError\n"),
                             status=Status.FAILURE)
    return _output(call, list(analysis.effects), analysis.runs, printed=tuple(analysis.printed))


def _written_secret(call: Invocation, source: str) -> list[Effect]:
    """Code written in the command (python -c, node -e) that holds a secret
    (api_key = "..."): the secret is in the command line (credentials.exposed)."""
    if call.paths.secret(Text.literal(source)):        # type: ignore[attr-defined]
        return [Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "code", True))]
    return []


class WindowsNode(Node):
    names = frozenset({"node"})
    platform = "windows"


# java -------------------------------------------------------------------------------------------

_JAVA_VALUED = {"-cp", "-classpath", "--class-path", "-p", "--module-path", "--upgrade-module-path",
                "--add-modules", "--add-opens", "--add-exports", "--add-reads", "--patch-module",
                "--enable-native-access", "--limit-modules", "--source"}


class Java:
    """java: ``-jar FILE``, a class, a module (``-m``) or a source file run
    compiled or Java code, which is not analyzed (execution.code-unavailable);
    a jar or source named by path is read. ``-javaagent:JAR`` loads one more."""
    names = frozenset({"java", "javaw"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        index, effects = 0, []
        while index < len(args):
            word = args[index].known
            if word is None or not word.startswith("-"):
                break
            name = word.split("=", 1)[0]
            if name in ("-version", "--version", "-showversion", "--show-version", "-help", "--help", "-h", "-?",
                        "-X", "--help-extra", "--list-modules", "--dry-run") and word == name:
                if name in ("-showversion", "--show-version"):
                    index += 1
                    continue
                return information(call)
            if name == "-jar":
                if index + 1 >= len(args):
                    return broken(call, "-jar requires jar file specification")
                jar = args[index + 1]
                target = call.paths.target(jar.text)
                effects.append(Effect(Action.READ, target))
                path = getattr(target, "path", None)
                info = call.fs.stat(path) if isinstance(path, FsPath) else None
                if isinstance(info, Stat) and info.kind is FileKind.MISSING:
                    return CommandResult(effects=effects, stderr=Value.literal(
                        f"Error: Unable to access jarfile {jar.describe()}\n"), status=Status.FAILURE)
                effects.append(_unavailable(call, f"the jar {jar.describe()}"))
                return _output(call, effects)
            if name in ("-m", "--module"):
                module = args[index + 1] if index + 1 < len(args) else None
                if module is None:
                    return broken(call, "-m requires module name")
                return _output(call, effects + [_unavailable(call, f"the module {module.describe()}")])
            if word.startswith(("-javaagent:", "-agentpath:", "-agentlib:")):
                agent = word.split(":", 1)[1].split("=", 1)[0]
                if word.startswith(("-javaagent:", "-agentpath:")):
                    effects.append(Effect(Action.READ, call.paths.target(Text.literal(agent))))
                effects.append(_unavailable(call, f"the agent {agent}"))
            elif name in _JAVA_VALUED and "=" not in word:
                index += 1
            elif not word.startswith(("-D", "-X", "-ea", "-da", "-enableassertions", "-disableassertions",
                                      "-esa", "-dsa", "-server", "-client", "-verbose", "-splash:", "--enable-preview",
                                      "--illegal-access", "--add-", "--enable-native-access", "--source",
                                      "--module-path", "--class-path", "--limit-modules", "--patch-module",
                                      "--upgrade-module-path", "-d32", "-d64")):
                return unmodeled_options(call, [name])
            index += 1
        if index >= len(args):
            return information(call)
        main = args[index]
        known = main.known or ""
        if known.endswith(".java") or "/" in known or "\\" in known:
            effects.append(Effect(Action.READ, call.paths.target(main.text)))
        effects.append(_unavailable(call, f"the {'source file' if known.endswith('.java') else 'class'} "
                                          f"{main.describe()}"))
        return _output(call, effects)


class WindowsJava(Java):
    platform = "windows"


# C and C++ compilers ----------------------------------------------------------------------------

_CC_VALUED = {"-o", "--output", "-I", "-L", "-l", "-D", "-U", "-x", "--language", "-include", "-imacros",
              "-isystem", "-iquote", "-idirafter", "-isysroot", "--sysroot", "-target", "--target",
              "-arch", "-B", "-MF", "-MT", "-MQ", "-MJ", "-fplugin", "-specs", "--config",
              "-Xclang", "-Xpreprocessor", "-Xassembler", "-Xlinker", "-wrapper"}
_CC_FLAGS = {"-c", "--compile", "-S", "--assemble", "-E", "--preprocess", "-fsyntax-only",
             "-shared", "-static", "-pie", "-no-pie", "-pthread", "-pipe", "-v", "-w", "-ansi", "-pedantic",
             "-pedantic-errors", "-fPIC", "-fpic", "-fPIE", "-fpie", "-fno-pic", "-fno-pie", "-fno-PIE",
             "-fno-omit-frame-pointer", "-fomit-frame-pointer", "-fno-exceptions", "-fexceptions",
             "-fno-rtti", "-frtti", "-ffreestanding", "-fno-builtin", "-fvisibility=hidden",
             "-fvisibility=default", "-m32", "-m64", "-nostdinc", "-nostdinc++", "-nostdlib", "-nodefaultlibs",
             "-nostartfiles", "-emit-llvm", "-M", "-MM", "-MD", "-MMD", "-MP", "-MG",
             "--help", "--version", "-dumpversion", "-dumpfullversion", "-dumpmachine", "-print-search-dirs",
             "-print-libgcc-file-name", "-###"}
_CC_QUERY = {"--help", "--version", "-dumpversion", "-dumpfullversion", "-dumpmachine", "-print-search-dirs",
             "-print-libgcc-file-name", "-###"}
_CC_PATTERN = re.compile(r"-(?:O(?:[0-3gsz]|fast)?|g(?:[0-3]|gdb[0-3]?|line-tables-only)?|W(?:all|extra|error"
                         r"(?:=[\w-]+)?|pedantic|no-[\w-]+|[\w-]+)|std=[\w+.-]+|stdlib=[\w+.-]+|march=[\w+.-]+|"
                         r"mcpu=[\w+.-]+|mtune=[\w+.-]+|f(?:no-)?sanitize=[\w,-]+|f(?:no-)?[\w-]+)")
_SOURCES = (".c", ".cc", ".cpp", ".cxx", ".C", ".m", ".mm", ".i", ".ii", ".s", ".S", ".c++")


class Compiler:
    """gcc, g++, cc, c++, clang, clang++ (v1 ``misc/compiler.py``): reads the
    sources and writes the output (``-o``, ``a.out``, ``NAME.o`` with ``-c``,
    ``NAME.s`` with ``-S``); the code is compiled, not run. Plugins, forwarded
    tool arguments (``-Wl,``), ``-B`` and response files run or read things
    that are not analyzed (execution.code-unavailable)."""
    names = frozenset({"gcc", "g++", "cc", "c++", "clang", "clang++"})

    def run(self, call: Invocation) -> CommandResult:
        effects: list[Effect] = []
        inputs: list[Arg] = []
        flags: set[str] = set()
        bound: dict[str, Arg] = {}
        unknown: list[str] = []
        args = list(call.args)
        index, ended = 0, False
        while index < len(args):
            arg = args[index]
            word = arg.known
            index += 1
            if ended or word is None or word == "-" or not word.startswith("-"):
                if word is not None and word.startswith("@") and not ended:
                    effects.append(Effect(Action.READ, call.paths.target(Text.literal(word[1:]))))
                    effects.append(_unavailable(call, f"the arguments in the response file {word[1:]}"))
                else:
                    inputs.append(arg)
                continue
            if word == "--":
                ended = True
                continue
            key, sep, attached = word.partition("=")
            value: Arg | None = None
            if key not in _CC_VALUED:
                prefix = next((k for k in ("-MF", "-MT", "-MQ", "-MJ", "-o", "-I", "-L", "-l", "-D", "-U", "-x", "-B")
                               if word.startswith(k) and len(word) > len(k)), None)
                if prefix:
                    key, attached, sep = prefix, word[len(prefix):], "attached"
            if key in _CC_VALUED:
                if sep:
                    value = Arg(Text.literal(attached))
                elif index < len(args):
                    value = args[index]
                    index += 1
                else:
                    return broken(call, f"missing argument to '{key}'")
                flags.add(key)
                bound[key] = value
                if key in ("-B", "-fplugin", "-specs", "--config", "-wrapper", "-Xclang", "-Xpreprocessor",
                           "-Xassembler", "-Xlinker"):
                    effects.append(_unavailable(call, f"{key} {value.describe()}"))
                if key in ("-include", "-imacros", "-fplugin", "-specs", "--config"):
                    effects.append(Effect(Action.READ, call.paths.target(value.text)))
            elif word.startswith(("-Wl,", "-Wa,", "-Wp,")):
                effects.append(_unavailable(call, f"arguments forwarded to another tool ({word})"))
            elif word in _CC_FLAGS or _CC_PATTERN.fullmatch(word):
                flags.add(word)
            else:
                unknown.append(key)
        if unknown:
            return unmodeled_options(call, unknown)
        if flags & _CC_QUERY:
            return information(call)
        sources = [a for a in inputs if a.known != "-"]
        for source in sources:
            effects.append(Effect(Action.READ, call.paths.target(source.text)))
        outputs: list[Text] = [bound[k].text for k in ("-o", "--output") if k in bound]
        primary_none = bool(flags & {"-fsyntax-only", "-E", "--preprocess", "-M", "-MM"})
        if "-fsyntax-only" in flags:
            outputs = []
        if not outputs and inputs and not primary_none:
            if flags & {"-c", "--compile", "-S", "--assemble"}:
                suffix = ".s" if flags & {"-S", "--assemble"} else ".o"
                for value in inputs:
                    known = value.known
                    if known is None or known == "-":
                        outputs.append(Text.opaque(TextKind.ANY, "an object file"))
                    elif known.endswith(_SOURCES) or "-x" in bound:
                        stem = posixpath.splitext(posixpath.basename(known.replace("\\", "/")))[0]
                        outputs.append(Text.literal(stem + suffix))
            elif not any((v.known or "").endswith((".h", ".hpp", ".hh")) for v in inputs):
                outputs.append(Text.literal("a.exe" if getattr(self, "platform", "posix") == "windows" else "a.out"))
        if flags & {"-M", "-MM", "-MD", "-MMD"} and "-MF" in bound:
            outputs.append(bound["-MF"].text)
        if "-MJ" in bound:
            outputs.append(bound["-MJ"].text)
        for output in outputs:
            if output.known != "-":
                effects.append(Effect(Action.WRITE, call.paths.target(output),
                                      Value.opaque(TextKind.ANY, "compiler output")))
        return _output(call, effects)


class WindowsCompiler(Compiler):
    names = frozenset({"gcc", "g++", "clang", "clang++"})
    platform = "windows"
