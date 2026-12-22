"""JavaScript source as effects (v1 ``javascript/semantics.py``), parsed
with tree-sitter when the optional ``javascript`` extra is installed
(``tree-sitter``, ``tree-sitter-javascript``); without it, ``available()``
is False and callers report the code as unreadable.

The effects and values are the Python analysis's (``languages.python``); this
module reads JavaScript syntax into them:

- Commands: ``child_process`` ``exec``/``execSync`` (shell code),
  ``spawn``/``spawnSync``/``execFile``/``execFileSync`` (a program and its
  arguments; shell code with ``shell: true``), ``fork`` (a Node script);
  ``cwd`` and ``input`` options are kept.
- Code: ``eval``, ``Function``/``new Function``, ``vm.runIn*Context``,
  ``new vm.Script`` of known text are analyzed; other text is
  execution.code-unavailable.
- Files: ``fs`` (sync, callback and promise forms) unlink, rm, rmdir,
  writeFile, appendFile, readFile, mkdir, copyFile, cp, rename, chmod,
  truncate, createWriteStream/createReadStream, readdir, stat, exists;
  ``process.chdir``.

Values: string literals, template literals, ``+``, ``path.join``,
``path.resolve``, ``process.env``, ``os.homedir()``, ``process.cwd()``,
object literals for options. A callback passed to any call may run.

What is not modeled is reported, as in Python: a package neither modeled nor
on the policy's safe list (``code.javascript_safe_modules``), or a function of
a modeled module that nothing models, is execution.unknown-name (once each);
what is chosen at run time (``require``/``import()`` or ``cp[name]`` with a
computed name, ``process.binding``, WebAssembly, assignments to a module's
functions, a function handed to code that is not followed) is
execution.unresolved. Classes, ``this``/``super``, array callbacks,
``call``/``apply``/``bind``, ``Reflect``, timers, ``.then``, file descriptors
(``fs.open`` flags, ``fs.write``/``close``, FileHandle), links and ``Bun.spawn``
are followed.
"""
from __future__ import annotations

import codecs
import itertools
import ntpath
import posixpath
import re
from dataclasses import dataclass

from ..core.numbers import parse_int
from ..commands.base import Invocation
from ..core.effects import Action, Effect, Reach
from ..core.evidence import FileKind
from ..core.paths import FsPath
from ..core.processes import signal_name
from ..core.targets import ProcessTarget, Selection, UnknownReason, UnknownTarget
from ..core.text import Text, TextKind
from ..core.values import Value
from ..core.coverage import Coverage, describe, grouped
from .python import (_NOT_MODELED, _OutOfSteps, _alternatives, UNKNOWN, Alt, Bound, Cls, Const, Dyn, Flags, Func, Handle, Inst, Obj, Partial, PathV,
                     PythonAnalysis, Reader, Ref, Seq, Str, Super, Typed, _chosen, _classes, _equal, _Exit, _mode, _truth,
                     read_source)

def _computed_path(value: object) -> bool:
    """A path argument whose value is not known: not a descriptor
    (readFileSync(0) reads standard input), an open handle or a buffer of
    data, so it names some file."""
    return value is UNKNOWN or isinstance(value, Alt)


def _js_join(parts: list[Text], windows: bool) -> Text:
    """Node's path.join: the non-empty parts joined by the separator, then
    normalized (repeated separators, "." and ".." of known text); "" is "."."""
    sep = "\\" if windows else "/"
    kept = [p for p in parts if p.known != ""]
    if not kept:
        return Text.literal(".")
    out = kept[0]
    for part in kept[1:]:
        out = out + Text.literal(sep) + part
    if out.known is not None:
        module = ntpath if windows else posixpath
        trailing = out.known.endswith(("/", "\\"))
        normal = module.normpath(out.known)
        return Text.literal(normal + sep if trailing and not normal.endswith(sep) else normal)
    # Pieces not known: only the separators doubled around them go.
    segments: list = []
    for segment in out.segments:
        if isinstance(segment, str):
            segment = re.sub(r"[\\/]{2,}" if windows else r"/{2,}", lambda m: sep, segment)
            if segments and isinstance(segments[-1], str):
                segments[-1] = re.sub(r"[\\/]{2,}" if windows else r"/{2,}", lambda m: sep, segments[-1] + segment)
                continue
        segments.append(segment)
    return Text(tuple(segments))


_PARSER = None
_MAX_NODES = 200_000


def available() -> bool:
    return _parser() is not None


def _parser():
    global _PARSER
    if _PARSER is None:
        try:
            from tree_sitter import Language, Parser
            import tree_sitter_javascript
        except ImportError:
            _PARSER = False
        else:
            _PARSER = Parser(Language(tree_sitter_javascript.language()))
    return _PARSER or None


_MODULES = {"child_process", "fs", "fs/promises", "path", "os", "vm", "process"}
_ALIASES = {"fs/promises": "fs"}
#: Modules that load or run code at run time: their use is execution.unresolved.
_DYNAMIC_MODULES = frozenset({"module", "inspector", "v8", "wasi", "repl", "ffi-napi", "ffi", "node-ffi",
                              "koffi", "bindings"})
#: Globals with no effect this analysis reports (a function they are given still runs, as callbacks do).
_SAFE_GLOBALS = frozenset({
    "console", "JSON", "Math", "Object", "Array", "String", "Number", "Boolean", "Date", "RegExp", "Map", "Set",
    "WeakMap", "WeakSet", "Symbol", "BigInt", "Error", "TypeError", "RangeError", "SyntaxError", "Promise",
    "Buffer", "parseInt", "parseFloat", "isNaN", "isFinite", "encodeURIComponent", "decodeURIComponent",
    "encodeURI", "decodeURI", "structuredClone", "TextEncoder", "TextDecoder", "URL", "URLSearchParams",
    "AbortController", "Intl", "atob", "btoa", "Uint8Array", "ArrayBuffer", "DataView", "Int32Array",
    "Float64Array", "performance", "clearTimeout", "clearInterval", "clearImmediate", "Proxy", "Atomics",
    "SharedArrayBuffer", "AggregateError", "EvalError", "URIError", "Iterator", "WeakRef"})
#: Globals modeled below.
_MODELED_GLOBALS = frozenset({"module", "require", "eval", "Function", "process", "fetch", "setTimeout", "setImmediate",
                              "setInterval", "queueMicrotask", "globalThis", "global", "Reflect", "__dirname",
                              "__filename", "WebAssembly", "Bun", "Deno"})
#: Functions of modeled modules that do nothing this analysis reports.
_SAFE_CALLS = frozenset({
    "process.exit", "process.on", "process.once", "process.off", "process.nextTick", "process.hrtime",
    "process.hrtime.bigint", "process.memoryUsage", "process.uptime", "process.emitWarning", "process.cpuUsage",
    "process.umask", "process.getuid", "process.geteuid", "process.getgid", "process.getegid", "process.exitCode",
    "process.stdout.write", "process.stderr.write", "process.stdin.on", "process.stdin.resume",
    "process.stdin.setEncoding", "process.stdin.pause", "process.stdout.on", "process.removeListener",
    "process.removeAllListeners", "process.listeners", "process.emit", "process.cwd",
    "vm.createContext", "vm.isContext",
    "fs.constants", "fs.Stats", "fs.Dirent", "fs.existsSync",
    "require.resolve",
})
#: Modules whose every function is safe here (path, os: path.join and os.homedir are modeled for values).
_SAFE_MODELED = ("path.", "os.", "console.", "JSON.", "Math.", "Object.", "Array.", "String.", "Number.",
                 "Date.", "Promise.", "Buffer.", "Symbol.", "Intl.", "performance.", "Reflect.has",
                 "Reflect.ownKeys", "Reflect.getPrototypeOf", "Reflect.defineProperty", "Atomics.")
_DATA_NAMES = frozenset({"process", "process.argv", "process.argv0", "process.platform", "process.pid",
                         "process.ppid", "process.arch", "process.version", "process.execPath", "process.title",
                         "process.exitCode", "process.execArgv", "__filename", "__dirname", "os.EOL",
                         "path.sep", "path.delimiter", "path.posix", "path.win32", "Math.PI", "Number.MAX_SAFE_INTEGER",
                         "fs.constants"})
_ARRAY_CALLBACKS = frozenset({"forEach", "map", "filter", "some", "every", "find", "findIndex", "findLast",
                              "flatMap", "reduce", "reduceRight", "sort", "toSorted"})


class JavaScriptAnalysis(PythonAnalysis):
    LANGUAGE = "javascript"
    base: Text | None = None        # the folder of the running script: require("./b") is found there

    # The fail-safe contract ------------------------------------------------------------------------

    def module_used(self, module: str) -> None:
        """require/import of a package: reported once per package unless
        modeled or safe; one that loads code at run time is unresolved."""
        name = module.removeprefix("node:")
        top = "/".join(name.split("/")[:2]) if name.startswith("@") else name.split("/")[0]
        if top in _DYNAMIC_MODULES:
            self.report_dynamic(f"module {top}, which loads or runs code at run time")
        elif name not in _MODULES and not self.safe_module(top) and not self.safe_module(name) and \
                not self.code.described(self.LANGUAGE, top):
            self.report_api(f"module {top}")

    def is_data(self, name: str) -> bool:
        last = name.rsplit(".", 1)[-1]
        return name in _DATA_NAMES or name.startswith(("process.env", "process.std", "process.versions",
                                                       "process.release", "process.config")) or \
            (last.isupper() and len(last) > 1)

    def safe_call(self, name: str) -> bool:
        if self.listed_safe(name):
            return True
        head = name.split(".")[0]
        parts = name.split(".")
        if any(self.is_data(".".join(parts[:index])) for index in range(2, len(parts))):
            return True                # a method of data: process.argv.slice, process.env.PATH.split
        if head in _SAFE_GLOBALS or name in _SAFE_CALLS or name.startswith(_SAFE_MODELED):
            return True
        return head not in _MODULES and head not in _MODELED_GLOBALS and self.safe_module(head)

    def unmodeled(self, name: str) -> None:
        if self.safe_call(name):
            return
        head = name.split(".")[0]
        if head in _DYNAMIC_MODULES:
            self.report_dynamic(f"{name}, which loads or runs code at run time")
        elif head in _MODULES or head in _MODELED_GLOBALS or self.code.described(self.LANGUAGE, name):
            self.report_api(name)
        # Else a function of a package reported where it was required: once per package.

    def call_value(self, function: object, args: list, keywords: dict) -> object:
        if isinstance(function, Func):
            return self.js_invoke(function, args)
        if isinstance(function, Ref):
            return self.js_library(function.name, args)
        if isinstance(function, Bound) and not isinstance(function.owner, (Inst, Super)):
            return self.js_method(function.owner, function.name, args)
        if isinstance(function, Cls):
            return self.instantiate(function, args, {})
        if isinstance(function, Typed):
            return self.js_library(f"{function.label}.__call__", args)
        return super().call_value(function, args, keywords)

    def instantiate(self, cls: Cls, args: list, keywords: dict) -> object:
        instance = Inst(cls)
        constructor = self._lookup(cls, "constructor")
        if isinstance(constructor, Func):
            self.method_call(cls, instance, constructor, args, keywords)
        return instance

    def method_call(self, cls: Cls, instance: object, function: Func, args: list, keywords: dict) -> object:
        self.methods.append((cls, instance))
        try:
            return self.js_invoke(function, args, this=instance)
        finally:
            self.methods.pop()

    def js_class(self, node, scope: dict) -> Cls:
        name = node.child_by_field_name("name")
        bases: list = []
        if name is not None:
            self.coverage.visit(name)
        for child in node.named_children:
            if child.type == "class_heritage":
                bases.extend(self.js_expr(c, scope) for c in child.named_children)
        names: dict = {}
        statics: list = []
        body = node.child_by_field_name("body")
        for member in (body.named_children if body is not None else []):
            if member.type == "method_definition":
                names[self.js_key(member.child_by_field_name("name"), scope)] = self.method_value(member, scope)
            elif member.type == "field_definition":
                key = member.child_by_field_name("property")
                value = member.child_by_field_name("value")
                if key is not None:
                    names[self.js_key(key, scope)] = self.js_expr(value, scope) if value is not None else Const(None)
            elif member.type == "class_static_block":
                statics.append(member)
        known = tuple(b for b in bases if isinstance(b, Cls))
        unknown_base = any(not isinstance(b, Cls) and not (isinstance(b, Ref) and self.safe_call(b.name))
                           for b in bases)
        cls = Cls(_text(name) if name is not None else "class", names, known, unknown_base)
        for block in statics:
            # static { ... }: runs once, when the class is defined, with this = the class.
            inner = dict(scope)
            inner["this"] = cls
            self.js_block(self.body_of(block.child_by_field_name("body")), inner)
        if unknown_base:
            # A base the analysis does not follow may call any method.
            for member in names.values():
                if isinstance(member, Func):
                    self.call_maybe_method(cls, member)
        return cls

    def call_maybe_method(self, cls: Cls, member: Func) -> None:
        self.possible += 1
        try:
            self.method_call(cls, Inst(cls), member, [UNKNOWN] * 4, {})
        except _Exit:
            pass
        finally:
            self.possible -= 1

    def js_store(self, target, value: object, scope: dict) -> None:
        """``a.b = v`` and ``a[k] = v``."""
        self.coverage.visit(target)
        owner = self.js_expr(target.child_by_field_name("object"), scope)
        if target.type == "member_expression":
            key: object = Str(Text.literal(_text(target.child_by_field_name("property"))))
        else:
            key = self.js_expr(target.child_by_field_name("index"), scope)
        known = key.text.known if isinstance(key, Str) else None
        if isinstance(owner, Ref) and owner.name == "process.env":
            self.set_environ("os.environ.setdefault", [key, value])
        elif isinstance(owner, Ref) and owner.name == "process" and known in ("exitCode", "title", "argv"):
            pass
        elif isinstance(owner, Ref) and (owner.name == "module" and known == "exports" or
                                         owner.name.startswith("module.exports")):
            self.escape("the module's exports", value)      # code that requires this module may call them
        elif isinstance(owner, Inst) and known is not None:
            owner.attrs[known] = value
        elif isinstance(owner, Cls) and known is not None:
            owner.names[known] = value
        elif isinstance(owner, Ref):
            # cp.execSync = f, require.cache[k] = m, globalThis.eval = f: every later use changes.
            self.report_dynamic(f"an assignment to {owner.name}.{known or '[a computed name]'}")
        else:
            self.escape("an object the analysis does not follow", value)

    @property
    def required(self) -> set:
        if not hasattr(self, "_required"):
            self._required = set()
        return self._required


    def run(self, source: str, scope: dict | None = None) -> bool:      # type: ignore[override]
        parser = _parser()
        if parser is None:
            return False
        try:
            tree = parser.parse(source.encode("utf-8"))
        except (ValueError, RecursionError):
            return False
        root = tree.root_node
        if root.has_error:
            return False
        if root.descendant_count > self.call.limits.source_nodes and _named_more_than(root, self.call.limits.source_nodes):
            self.too_large(f"syntax tree exceeds {self.call.limits.source_nodes} nodes")
            return True
        scope = {} if scope is None else scope
        self.consumed = set()
        self.coverage = Coverage(_node_key)
        self.coverage.roots.append(tree)
        self.running += 1
        try:
            self.guarded(lambda: self.js_block(root.named_children, scope))
        finally:
            self.running -= 1
        if not self.running:
            self.guarded(self.run_hooks)
        self.close_all()
        self.js_report_gaps(root)
        return True

    def node_key(self, node) -> object:  # type: ignore[no-untyped-def]
        return node.id

    def method_value(self, node, scope: dict) -> Func:  # type: ignore[no-untyped-def]
        """A method of a class or an object literal; a hook (run_hooks) by its
        name as written, with "get "/"set " before an accessor's."""
        function = Func(node, scope)
        name = node.child_by_field_name("name")
        if name is not None:
            accessor = _accessor(node)
            self.define((f"{accessor} " if accessor else "") + _text(name), function)
        return function

    def js_report_gaps(self, root) -> None:  # type: ignore[no-untyped-def]
        """Statements and expressions no part of the analysis processed (core/coverage.py)."""
        if self.coverage.stopped:
            return
        relevant = _relevant_types()
        gaps = self.coverage.gaps(root, self.js_coverage_children, lambda n: n.type in relevant)
        for what, nodes in grouped(gaps, lambda n: n.type):
            self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.UNRESOLVED_SYNTAX,
                f"{self.origin}: " + describe(f"JavaScript {what}", f"at line {nodes[0].start_point[0] + 1}",
                                              len(nodes))), reach=Reach.POSSIBLE))

    def js_coverage_children(self, node) -> list:  # type: ignore[no-untyped-def]
        """A function's parameters and body are looked at only if it ran."""
        children = node.named_children
        if node.type in _FUNCTION_NODES and node.id not in self.entered:
            left_out = {c.id for c in (node.child_by_field_name("parameters"), node.child_by_field_name("parameter"),
                                       node.child_by_field_name("body")) if c is not None}
            return [c for c in children if c.id not in left_out]
        return children

    # Statements ----------------------------------------------------------------------------------

    def js_block(self, nodes, scope: dict) -> None:
        # Function declarations are hoisted.
        for node in nodes:
            if node.type in ("function_declaration", "generator_function_declaration"):
                name = node.child_by_field_name("name")
                if name is not None:
                    self.coverage.visit(name)
                    scope[_text(name)] = Func(node, scope)
                    self.define(_text(name), scope[_text(name)])
        self.disposing.append([])
        try:
            for index, node in enumerate(nodes):
                for watched, points in self.raise_points:
                    if watched is scope:
                        points.append(dict(scope))         # a try body: its catch may start here
                try:
                    self.js_statement(node, scope)
                except _Exit as exit_:
                    # After return, throw, break: does not run; nor the rest of a statement whose call threw.
                    self.skip(nodes[index + 1:] if exit_.kind != "raise" or node.type == "throw_statement"
                              else nodes[index:])
                    raise
        finally:
            # using x = ...: when the block ends, however it ends, the values are disposed, last first.
            for value, wait in reversed(self.disposing.pop()):
                self.dispose(value, wait)

    def dispose(self, value: object, wait: bool) -> None:
        """``x[Symbol.dispose]()`` (``await using``: ``Symbol.asyncDispose`` first)."""
        for key in (("[Symbol.asyncDispose]", "[Symbol.dispose]") if wait else ("[Symbol.dispose]",)):
            method = self.member(value, key) if isinstance(value, (Obj, Inst)) else None
            if isinstance(method, Func):
                self.js_invoke(method, [], this=value)
                return
            if isinstance(method, Bound):
                self.call_value(method, [], {})          # a class's method, on the instance
                return

    def js_branch(self, nodes, scope: dict, *, loop: bool = False) -> dict:
        copy = dict(scope)
        self.possible += 1
        try:
            self.js_block(nodes, copy)
        except _Exit as exit_:
            if not (loop and exit_.kind in ("break", "continue")):
                self.exited_in_branch = True
        finally:
            self.possible -= 1
        return copy

    def body_of(self, node) -> list:
        if node is None:
            return []
        self.coverage.visit(node)
        if node.type == "statement_block":
            return node.named_children
        if node.type == "else_clause":
            return [c for c in node.named_children]
        return [node]

    def js_statement(self, node, scope: dict) -> None:
        self.step()
        self.coverage.visit(node)
        kind = node.type
        if kind in ("comment", "empty_statement", "hash_bang_line", "debugger_statement",
                    "function_declaration", "generator_function_declaration"):
            return
        if kind == "expression_statement":
            for child in node.named_children:
                self.js_expr(child, scope)
        elif kind in ("lexical_declaration", "variable_declaration", "using_declaration"):
            wait = kind == "using_declaration" and _text(node).startswith("await")
            for declarator in node.named_children:
                if declarator.type == "variable_declarator":
                    value_node = declarator.child_by_field_name("value")
                    value = self.js_expr(value_node, scope) if value_node is not None else Const(None)
                    self.js_assign(declarator.child_by_field_name("name"), value, scope)
                    if kind == "using_declaration" and self.disposing:
                        self.disposing[-1].append((value, wait))
        elif kind == "statement_block":
            self.js_block(node.named_children, scope)
        elif kind == "if_statement":
            test = self.js_truth(node.child_by_field_name("condition"), scope)
            consequence = self.body_of(node.child_by_field_name("consequence"))
            alternative = self.body_of(node.child_by_field_name("alternative"))
            if test is True:
                self.skip(alternative)
                self.js_block(consequence, scope)
            elif test is False:
                self.skip(consequence)
                self.js_block(alternative, scope)
            else:
                self.exited_in_branch = False
                first = self.js_branch(consequence, scope)
                second = self.js_branch(alternative, scope)
                self.merge(scope, first, second)
                if self.exited_in_branch:
                    self.exited = True
        elif kind == "for_in_statement" and self.js_for_of(node, scope):
            pass
        elif kind in ("for_statement", "for_in_statement", "while_statement", "do_statement"):
            for field in ("initializer", "right", "condition"):
                part = node.child_by_field_name(field)
                if part is not None:
                    if part.type in ("lexical_declaration", "variable_declaration", "expression_statement"):
                        self.js_statement(part, scope)
                    else:
                        self.js_expr(part, scope)
            left = node.child_by_field_name("left")
            loop_scope = dict(scope)
            if left is not None:
                target = left.child_by_field_name("name") if left.type in ("lexical_declaration",
                                                                          "variable_declaration") else left
                self.coverage.visit(left)
                if target is not None and target.type in ("identifier", "object_pattern", "array_pattern"):
                    self.js_assign(target, UNKNOWN, loop_scope)
                elif target is not None:
                    self.js_store(target, UNKNOWN, loop_scope)      # for (o.k in x)
            body = self.body_of(node.child_by_field_name("body"))
            increment = node.child_by_field_name("increment")
            if kind == "do_statement":
                self.js_block(body, loop_scope)
            else:
                loop_scope = self.js_branch(body, loop_scope, loop=True)
            if increment is not None:
                self.possible += 1                   # runs after each pass of the body
                try:
                    self.js_expr(increment, loop_scope)
                finally:
                    self.possible -= 1
            self.merge(scope, scope, loop_scope)
        elif kind == "try_statement":
            body_scope = dict(scope)
            handler = node.child_by_field_name("handler")
            finalizer = node.child_by_field_name("finalizer")
            # Where the body may throw: as each statement starts, and where a throw left it.
            raised_from: list[dict] = []
            self.raise_points.append((body_scope, raised_from))
            try:
                self.js_block(self.body_of(node.child_by_field_name("body")), body_scope)
            except _Exit as exit_:
                raised_from.append(dict(body_scope))
                if exit_.kind != "raise":
                    if handler is None:
                        if finalizer is not None:
                            self.js_block(self.body_of(finalizer.child_by_field_name("body") or finalizer), scope)
                        raise
                    # Something may throw before the return: the handler may run, and what follows.
                    self.exited = True
            finally:
                self.raise_points.pop()
            branches = [body_scope]
            if handler is not None:
                handler_scope: dict = {}
                self.merge(handler_scope, *(raised_from or [scope]))
                parameter = handler.child_by_field_name("parameter")
                if parameter is not None:
                    self.js_assign(parameter, UNKNOWN, handler_scope)    # catch (e): the error
                branches.append(self.js_branch(self.body_of(handler.child_by_field_name("body")), handler_scope))
            self.merge(scope, *branches)
            if finalizer is not None:
                self.js_block(self.body_of(finalizer.child_by_field_name("body") or finalizer), scope)
        elif kind == "switch_statement":
            self.js_expr(node.child_by_field_name("value"), scope)
            body = node.child_by_field_name("body")
            cases = [c for c in (body.named_children if body is not None else [])]
            self.possible += 1                       # case values are compared until one matches
            try:
                for case in cases:
                    self.coverage.visit(case)
                    self.js_expr(case.child_by_field_name("value"), scope)
            finally:
                self.possible -= 1
            branches = [self.js_branch([s for s in case.named_children if s != case.child_by_field_name("value")],
                                       scope, loop=True) for case in cases]
            self.merge(scope, scope, *branches)
        elif kind == "return_statement":
            values = _operands(node)
            raise _Exit("return", self.js_expr(values[0], scope) if values else Const(None))
        elif kind == "throw_statement":
            for child in node.named_children:
                self.js_expr(child, scope)
            raise _Exit("raise")
        elif kind == "break_statement":
            raise _Exit("break")
        elif kind == "continue_statement":
            raise _Exit("continue")
        elif kind == "import_statement":
            self.js_import(node, scope)
        elif kind == "export_statement":
            source = node.child_by_field_name("source")
            if source is not None:
                # export ... from "m": the module is loaded, as an import loads it.
                self.required_module(self.js_expr(source, scope))
            # What a module exports, code that imports it may call (as module.exports).
            for child in node.named_children:
                if child.type == "export_clause":
                    for part in _walk(child):
                        self.coverage.visit(part)        # names only; from "m": m's, loaded above
                    for specifier in child.named_children if source is None else ():
                        name = specifier.child_by_field_name("name")
                        if name is not None:
                            self.escape("the module's exports", scope.get(_text(name), UNKNOWN))
                elif child.type not in ("export_clause", "string"):
                    if child.type in ("function_declaration", "class_declaration", "lexical_declaration",
                                      "variable_declaration"):
                        if child.type == "function_declaration":
                            name = child.child_by_field_name("name")
                            if name is not None:
                                self.coverage.visit(child)
                                self.coverage.visit(name)
                                scope[_text(name)] = Func(child, scope)
                                self.define(_text(name), scope[_text(name)])
                        else:
                            self.js_statement(child, scope)
                        names = [child.child_by_field_name("name")] if child.type != "lexical_declaration" and \
                            child.type != "variable_declaration" else \
                            [d.child_by_field_name("name") for d in child.named_children
                             if d.type == "variable_declarator"]
                        for name in names:
                            if name is not None and name.type == "identifier":
                                self.escape("the module's exports", scope.get(_text(name), UNKNOWN))
                    else:
                        self.escape("the module's exports", self.js_expr(child, scope))   # export default
        elif kind == "labeled_statement":
            body = node.child_by_field_name("body")
            if body is not None:
                self.js_statement(body, scope)
        elif kind == "class_declaration":
            name = node.child_by_field_name("name")
            if name is not None:
                scope[_text(name)] = self.js_class(node, scope)
        elif kind == "with_statement":
            # with (o) { ... }: a name in the body that is not a variable is o's property.
            self.with_objects.append(self.js_expr(node.child_by_field_name("object"), scope))
            try:
                self.js_statement(node.child_by_field_name("body"), scope)
            finally:
                self.with_objects.pop()
        else:
            self.coverage.seen.discard(node.id)     # a statement not handled: a gap (js_report_gaps)

    def js_assign(self, target, value: object, scope: dict) -> None:
        if target is None:
            return
        self.coverage.visit(target)
        if target.type in ("identifier", "shorthand_property_identifier_pattern"):
            scope[_text(target)] = value
        elif target.type == "object_pattern":
            for part in target.named_children:
                if part.type == "shorthand_property_identifier_pattern":
                    name = _text(part)
                    scope[name] = self.member(value, name)
                elif part.type == "pair_pattern":
                    key = part.child_by_field_name("key")
                    self.js_assign(part.child_by_field_name("value"), self.member(value, self.js_key(key, scope)),
                                   scope)
                elif part.type == "object_assignment_pattern":
                    left = part.child_by_field_name("left")
                    if left is not None:
                        self.coverage.visit(left)
                        self.js_assign(left, self.defaulted(self.member(value, _text(left)),
                                                            part.child_by_field_name("right"), scope), scope)
                elif part.type == "rest_pattern":
                    self.coverage.visit(part)
                    for inner in part.named_children:
                        self.js_assign(inner, UNKNOWN, scope)
        elif target.type == "array_pattern":
            items = value.items if isinstance(value, Seq) else ()
            for index, part in enumerate(target.named_children):
                if part.type == "rest_pattern":
                    for inner in part.named_children:
                        self.js_assign(inner, Seq(tuple(items[index:])) if isinstance(value, Seq) else UNKNOWN,
                                       scope)
                    self.coverage.visit(part)
                    continue
                self.js_assign(part, items[index] if index < len(items) else UNKNOWN, scope)
        elif target.type == "assignment_pattern":
            self.js_assign(target.child_by_field_name("left"),
                           self.defaulted(value, target.child_by_field_name("right"), scope), scope)
        elif target.type in ("member_expression", "subscript_expression"):
            self.js_store(target, value, scope)

    def defaulted(self, value: object, default, scope: dict) -> object:  # type: ignore[no-untyped-def]
        """``x = d`` in a parameter or a pattern: d runs when the value is
        undefined; when that is unknown, it may run."""
        if default is None:
            return value
        if isinstance(value, Const) and value.value is None:
            return self.js_expr(default, scope)
        if value is not UNKNOWN:
            self.skip([default])
            return value
        self.possible += 1
        try:
            self.js_expr(default, scope)
        finally:
            self.possible -= 1
        return UNKNOWN

    def js_key(self, key, scope: dict) -> str:  # type: ignore[no-untyped-def]
        """A property's name; a computed one ([expr]) runs its expression."""
        if key is not None and key.type == "computed_property_name":
            self.coverage.visit(key)
            inner = _operands(key)
            value = self.js_expr(inner[0], scope) if inner else UNKNOWN
            if isinstance(value, Ref) and value.name.startswith("Symbol."):
                return f"[{value.name}]"             # [Symbol.dispose]() {...}: a well-known symbol
            return value.text.known if isinstance(value, Str) and value.text.known is not None else "[computed]"
        self.coverage.visit(key)
        return _key(key)

    def js_import(self, node, scope: dict) -> None:
        source = node.child_by_field_name("source")
        value = self.js_expr(source, scope) if source is not None else None
        module = self.required_module(value)
        for clause in node.named_children:
            if clause.type == "import_attribute":
                for part in clause.named_children:
                    self.js_expr(part, scope)            # with { type: "json" }: data
            if clause.type != "import_clause":
                continue
            for part in clause.named_children:
                for name_node in _walk(part):
                    self.coverage.visit(name_node)   # the names bound here
                if part.type == "identifier":
                    scope[_text(part)] = Ref(module) if module else UNKNOWN
                elif part.type == "namespace_import":
                    names = [c for c in part.named_children if c.type == "identifier"]
                    if names:
                        scope[_text(names[-1])] = Ref(module) if module else UNKNOWN
                elif part.type == "named_imports":
                    for spec in part.named_children:
                        name = spec.child_by_field_name("name")
                        alias = spec.child_by_field_name("alias") or name
                        if name is not None:
                            scope[_text(alias)] = Ref(f"{module}.{_text(name)}") if module else UNKNOWN

    # Expressions ---------------------------------------------------------------------------------

    def js_truth(self, node, scope: dict) -> bool | None:
        value = self.js_expr(node, scope)
        if isinstance(value, Const):
            return bool(value.value)
        if isinstance(value, Str) and value.text.known is not None:
            return bool(value.text.known)
        return None

    def js_expr(self, node, scope: dict) -> object:
        if node is None:
            return Const(None)
        self.coverage.visit(node)
        kind = node.type
        if kind == "string":
            return Str(Text.literal(_string(node)))
        if kind == "template_string":
            texts = [Text.literal("")]
            for part in node.named_children:
                if part.type == "string_fragment":
                    texts = [t + Text.literal(_text(part)) for t in texts]
                elif part.type == "escape_sequence":
                    texts = [t + Text.literal(_escape(_text(part))) for t in texts]
                elif part.type == "template_substitution":
                    inner = _operands(part)
                    texts = self.joined(texts, self.js_expr(inner[0], scope) if inner else UNKNOWN, "a substitution")
            return _alternatives([Str(t) for t in texts])
        if kind == "number":
            try:
                return Const(parse_int(_text(node), 0))
            except ValueError:
                return Const(_text(node))
        if kind in ("true", "false"):
            return Const(kind == "true")
        if kind in ("null", "undefined"):
            return Const(None)
        if kind == "identifier":
            name = _text(node)
            if name in scope:
                return scope[name]
            if self.with_objects:
                return self.member(self.with_objects[-1], name)
            if name in _MODELED_GLOBALS or name in _SAFE_GLOBALS:
                if name in ("__dirname",):
                    # The folder of the running script (or module), else the working directory.
                    folder = self.base if self.base is not None else self.cwd
                    return Str(folder) if folder is not None else UNKNOWN
                return Ref("globalThis" if name == "global" else name)
            return UNKNOWN
        if kind == "this":
            return scope.get("this", UNKNOWN)
        if kind == "super":
            if self.methods:
                cls, instance = self.methods[-1]
                return Super(cls, instance)
            return UNKNOWN
        if kind == "class":
            return self.js_class(node, scope)
        if kind == "parenthesized_expression":
            inner = [c for c in node.named_children if c.type != "comment"]     # (a // note\n)
            return self.js_expr(inner[-1], scope) if inner else UNKNOWN
        if kind == "sequence_expression":
            value: object = UNKNOWN
            for child in node.named_children:
                value = self.js_expr(child, scope)
            return value
        if kind == "binary_expression":
            operator = _text(node.child_by_field_name("operator"))
            left = self.js_expr(node.child_by_field_name("left"), scope)
            if operator in ("&&", "||", "??"):
                return self.js_short_circuit(operator, left, node.child_by_field_name("right"), scope)
            right = self.js_expr(node.child_by_field_name("right"), scope)
            if operator == "+":
                if isinstance(left, Str) or isinstance(right, Str):
                    return Str(self.text(left, "a value") + self.text(right, "a value"))
                return UNKNOWN
            if operator in ("===", "==", "!==", "!="):
                same = _equal(left, right)
                return UNKNOWN if same is None else Const(same if operator in ("===", "==") else not same)
            if operator == "|":
                return self.binop(__import__("ast").BitOr(), left, right)
            return UNKNOWN
        if kind == "unary_expression":
            operand = node.child_by_field_name("argument")
            if _text(node.child_by_field_name("operator")) == "!":
                value = self.js_truth(operand, scope)
                return UNKNOWN if value is None else Const(not value)
            self.js_expr(operand, scope)
            return UNKNOWN
        if kind in ("assignment_expression", "augmented_assignment_expression"):
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            value = self.js_expr(right, scope)
            if kind == "augmented_assignment_expression":
                current = self.js_expr(left, scope)
                value = Str(self.text(current, "a value") + self.text(value, "a value")) \
                    if isinstance(current, Str) else UNKNOWN
            if left is not None and left.type in ("identifier", "object_pattern", "array_pattern"):
                self.js_assign(left, value, scope)
            elif left is not None and left.type in ("member_expression", "subscript_expression"):
                self.js_store(left, value, scope)
            return value
        if kind == "ternary_expression":
            test = self.js_truth(node.child_by_field_name("condition"), scope)
            if test is not None:
                self.skip([node.child_by_field_name("alternative" if test else "consequence")])
                return self.js_expr(node.child_by_field_name("consequence" if test else "alternative"), scope)
            self.possible += 1
            try:
                first = self.js_expr(node.child_by_field_name("consequence"), scope)
                second = self.js_expr(node.child_by_field_name("alternative"), scope)
            finally:
                self.possible -= 1
            return _alternatives([first, second])       # a few strings stay alternatives
        if kind == "array":
            items: list | None = []
            for child in node.named_children:
                if child.type == "spread_element":
                    self.coverage.visit(child)
                    inner = self.js_expr(_operands(child)[0], scope) if _operands(child) else UNKNOWN
                    if isinstance(inner, Seq) and items is not None:
                        items.extend(inner.items)
                    else:
                        items = None                 # how many items is unknown; the rest still runs
                    continue
                value = self.js_expr(child, scope)
                if items is not None:
                    items.append(value)
            return Seq(tuple(items)) if items is not None else UNKNOWN
        if kind == "object":
            entries = []
            for child in node.named_children:
                if child.type == "pair":
                    entries.append((self.js_key(child.child_by_field_name("key"), scope),
                                    self.js_expr(child.child_by_field_name("value"), scope)))
                elif child.type == "shorthand_property_identifier":
                    entries.append((_text(child), scope.get(_text(child), UNKNOWN)))
                elif child.type == "method_definition":
                    entries.append((self.js_key(child.child_by_field_name("name"), scope),
                                    self.method_value(child, scope)))
                elif child.type == "spread_element":
                    # {...o}: o's own properties; unknown ones may replace those before.
                    self.coverage.visit(child)
                    inner = self.js_expr(_operands(child)[0], scope) if _operands(child) else UNKNOWN
                    if isinstance(inner, Obj):
                        entries.extend(inner.entries)
                    else:
                        entries = [(key, UNKNOWN) for key, _ in entries]
            return Obj(tuple(entries))
        if kind in ("arrow_function", "function_expression", "function", "generator_function"):
            name = node.child_by_field_name("name")
            if name is None:
                return Func(node, scope)
            # function f() {...} as a value: f names it inside its own body.
            self.coverage.visit(name)
            inner = dict(scope)
            function = Func(node, inner)
            inner[_text(name)] = function
            self.define(_text(name), function)
            return function
        if kind == "await_expression":
            inner = _operands(node)
            return self.js_expr(inner[0], scope) if inner else UNKNOWN
        if kind == "member_expression":
            owner = self.js_expr(node.child_by_field_name("object"), scope)
            return self.member(owner, _text(node.child_by_field_name("property")))
        if kind == "subscript_expression":
            owner = self.js_expr(node.child_by_field_name("object"), scope)
            key = self.js_expr(node.child_by_field_name("index"), scope)
            if isinstance(key, Str) and key.text.known is not None:
                return self.member(owner, key.text.known)
            if isinstance(owner, Seq) and isinstance(key, Const) and isinstance(key.value, int):
                return owner.items[key.value] if 0 <= key.value < len(owner.items) else UNKNOWN
            if isinstance(owner, Ref) and not self.is_data(owner.name):
                # cp[name], globalThis[name], require.cache[name]: which one is chosen at run time.
                self.report_dynamic(f"{owner.name}[a computed name]")
            return UNKNOWN
        if kind in ("call_expression", "new_expression"):
            return self.js_call(node, scope)
        for child in node.named_children:
            self.possible += 1
            try:
                self.js_expr(child, scope)
            finally:
                self.possible -= 1
        return UNKNOWN

    def member(self, owner: object, name: str) -> object:
        if name == "constructor":
            # A function's constructor is Function (code built from text: ''.constructor.constructor(code));
            # any other value's is a built-in class, whose constructor is Function again.
            if isinstance(owner, Inst):
                return owner.cls
            return Ref("Function") if isinstance(owner, (Func, Ref, Cls)) else Ref("Object")
        if isinstance(owner, Obj):
            value = owner.get(name)
            if isinstance(value, Func) and _accessor(value.node) == "get":
                return self.js_invoke(value, [], this=owner)     # o.x runs o's getter
            return UNKNOWN if value is None else value
        if isinstance(owner, Typed):
            return Ref(f"{owner.label}.{name}")
        if isinstance(owner, Ref):
            if owner.name == "process.env":
                return self.environment(Str(Text.literal(name)), None)
            if owner.name == "fs" and name == "promises":
                return owner
            if owner.name == "globalThis":
                return Ref("globalThis" if name in ("global", "globalThis") else name) \
                    if name in _MODELED_GLOBALS or name in _SAFE_GLOBALS else UNKNOWN
            return Ref(f"{owner.name}.{name}")
        if isinstance(owner, Inst):
            if name in owner.attrs:
                return owner.attrs[name]
            found = self._lookup(owner.cls, name)
            if isinstance(found, Func) and _accessor(found.node) == "get":
                return self.method_call(owner.cls, owner, found, [], {})   # a getter runs when read
            if isinstance(found, Func):
                return Bound(owner, name)
            return found if found is not None else UNKNOWN
        if isinstance(owner, Cls):
            found = self._lookup(owner, name)
            return found if found is not None else UNKNOWN
        if isinstance(owner, Super):
            found = self._lookup(owner.cls, name, after=owner.cls)
            return Bound(owner, name) if isinstance(found, Func) else (found if found is not None else UNKNOWN)
        if isinstance(owner, (Str, PathV, Handle, Seq, Func, Reader, Partial)):
            return Bound(owner, name)
        return UNKNOWN

    # Calls ---------------------------------------------------------------------------------------

    def js_call(self, node, scope: dict) -> object:
        callee = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        if callee is not None and callee.type == "import":
            function: object = Ref("import")
        else:
            function = self.js_expr(callee, scope)
        arguments = node.child_by_field_name("arguments")
        args: list = []
        if arguments is not None:
            if arguments.type == "template_string":       # tagged template: f`text ${value}`
                template = self.js_expr(arguments, scope)
                if isinstance(function, Ref) and function.name.removeprefix("globalThis.") == "Bun.$":
                    return self.subprocess(template, {}, shell=Const(True))
                if isinstance(function, Ref):
                    self.unmodeled(function.name.removeprefix("globalThis."))
                elif isinstance(function, Func):
                    self.js_invoke(function, [UNKNOWN, template])
                return UNKNOWN
            for child in arguments.named_children:
                if child.type == "spread_element":
                    inner = self.js_expr(_operands(child)[0], scope) if _operands(child) else UNKNOWN
                    args.extend(inner.items if isinstance(inner, Seq) else [UNKNOWN])
                else:
                    args.append(self.js_expr(child, scope))
        if isinstance(function, Func):
            return self.js_invoke(function, args)
        consumed: set[int] = set()
        self.consumed = consumed
        result = UNKNOWN
        if callee is not None and callee.type == "member_expression" and \
                _text(callee.child_by_field_name("property")) in ("then", "catch", "finally") and \
                args and isinstance(args[0], Func):
            # p.then(f): f gets what the promise gives (a promise is modeled as its value, as await is).
            owner = self.js_expr(callee.child_by_field_name("object"), scope) \
                if _text(callee.child_by_field_name("property")) == "then" else UNKNOWN
            self.possible += 1
            try:
                for handler in args:
                    if isinstance(handler, Func):
                        self.js_invoke(handler, [owner])
            except _Exit:
                pass                                 # a handler that throws rejects the promise
            finally:
                self.possible -= 1
            return UNKNOWN
        if isinstance(function, Super):
            constructor = self._lookup(function.cls, "constructor", after=function.cls)
            if isinstance(constructor, Func):
                owning = next((c for c in _classes(function.cls) if c.names.get("constructor") is constructor),
                              function.cls)
                self.method_call(owning, function.instance, constructor, args, {})
            return UNKNOWN
        if isinstance(function, Ref) and function.name == "eval":
            # A direct eval sees the variables around it.
            code = args[0] if args else None
            if isinstance(code, Str) and code.text.known is not None:
                self.javascript(code.text.known, dict(scope))
            else:
                self.unavailable("code it evaluates" + (f" ({code.text.describe()})" if isinstance(code, Str) else ""))
        elif isinstance(function, Ref) and any(isinstance(a, Alt) for a in args):
            result = self.library_each(function.name, args)
        elif isinstance(function, Ref):
            result = self.js_library(function.name, args)
        elif isinstance(function, Bound):
            result = self.call_value(function, args, {})
        elif isinstance(function, (Cls, Partial, Inst, Typed)):
            result = self.call_value(function, args, {})
        else:
            # A function the analysis does not know: what it is given may be called.
            for value in args:
                if not isinstance(value, Func):
                    self.escape("a function the analysis does not follow", value)
        # A callback given to another function may run.
        for value in args:
            if isinstance(value, Func) and id(value) not in consumed:
                self.possible += 1
                try:
                    self.js_invoke(value, [UNKNOWN] * 4)
                except _Exit:
                    pass                             # it may throw where it runs: not here
                finally:
                    self.possible -= 1
        return result

    def js_invoke(self, function: Func, args: list, *, this: object = None) -> object:
        node = function.node
        if node in self.calling:
            return UNKNOWN
        if len(self.calling) >= 8:
            self.call_too_deep()
            return UNKNOWN
        self.entered.add(node.id)
        local = dict(function.scope)
        if this is not None:
            local["this"] = this
        parameters = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        names = []
        if parameters is not None:
            names = [parameters] if parameters.type == "identifier" else list(parameters.named_children)
        for index, parameter in enumerate(names):
            value = args[index] if index < len(args) else UNKNOWN
            if parameter.type == "rest_pattern":
                self.coverage.visit(parameter)
                for inner in parameter.named_children:
                    self.js_assign(inner, Seq(tuple(args[index:])), local)
                continue
            self.js_assign(parameter, value, local)
        body = node.child_by_field_name("body")
        self.calling.append(node)
        exited = self.exited
        try:
            if body is None:
                return UNKNOWN
            if body.type != "statement_block":
                return self.js_expr(body, local)
            self.coverage.visit(body)
            self.js_block(body.named_children, local)
            return Const(None)
        except _Exit as exit_:
            if exit_.kind == "raise":
                raise
            return exit_.value if exit_.kind == "return" else UNKNOWN
        finally:
            self.calling.pop()
            self.exited = exited

    def required_module(self, value: object) -> str | None:
        """What require(value) or import gives: a module's name, after its
        code runs (a local one) or it is judged (a package)."""
        known = value.text.known if isinstance(value, Str) else None
        if known is None:
            self.report_dynamic("a module whose name is computed")
            return None
        if known.startswith(("./", "../", "/")):
            self.local_module(value.text)
            return None
        self.module_used(known)
        module = _module(value)
        if module is not None:
            return module
        name = known.removeprefix("node:")
        self.modules.add(name)
        return name

    def js_for_of(self, node, scope: dict) -> bool:  # type: ignore[no-untyped-def]
        """``for (x of [a, b])`` over a known array: the body runs once per
        item, with x that item (as Python's for). False when the loop is
        another kind or its items are not known: it is then run once with x
        unknown."""
        operator = node.child_by_field_name("operator")
        left = node.child_by_field_name("left")
        if operator is None or operator.type != "of" or left is None or left.type != "identifier":
            return False
        right_node = node.child_by_field_name("right")
        if right_node is None or right_node.type not in ("array", "identifier"):
            return False                     # evaluated again by the general loop: only what has no effects
        items = self.js_expr(right_node, scope)
        if not isinstance(items, Seq) or not 0 < len(items.items) <= self.call.limits.code_iterations:
            return False
        self.coverage.visit(node)
        self.coverage.visit(left)
        self.coverage.visit(operator)
        body = self.body_of(node.child_by_field_name("body"))
        for item in items.items:
            self.js_assign(left, item, scope)
            try:
                self.js_block(body, scope)
            except _Exit as exit_:
                if exit_.kind == "break":
                    break
                if exit_.kind != "continue":
                    raise
        return True

    def js_short_circuit(self, operator: str, left: object, right_node, scope: dict) -> object:  # type: ignore[no-untyped-def]
        """``a || b``, ``a && b``, ``a ?? b``: the operand the expression stops
        at; when that is not known, either (the right side may not run)."""
        if operator == "??":
            nullish = True if isinstance(left, Const) and left.value is None else \
                False if isinstance(left, (Str, PathV, Obj, Seq, Func)) or isinstance(left, Const) else None
            truth = None if nullish is None else not nullish
        else:
            truth = _truth(left)
        stop = operator != "&&"                      # || and ?? stop at a left side that is kept
        if truth is stop:
            self.skip([right_node])
            return left
        if truth is not None:
            return self.js_expr(right_node, scope)
        self.possible += 1
        try:
            right = self.js_expr(right_node, scope)
        finally:
            self.possible -= 1
        kept = _chosen(left, stop) if operator == "||" else left if operator == "??" and left is not UNKNOWN \
            else Str(Text.opaque(TextKind.ANY, "a value that is set")) if operator == "??" else None
        return _alternatives([v for v in (kept, right) if v is not None])

    def js_library(self, name: str, args: list) -> object:
        name = name.removeprefix("globalThis.")
        if name in ("console.log", "console.info", "console.debug"):
            # What the program shows: its standard output (credentials.read, environment values shown).
            for index, arg in enumerate(args):
                if index:
                    self.printed.append(Text.literal(" "))
                self.printed.append(self.text(arg, "a logged value"))
            self.printed.append(Text.literal("\n"))
            return Const(None)
        if name == "process.stdout.write" and args:
            self.printed.append(self.text(args[0], "written text"))
            return Const(True)
        result = self.js_dynamic(name, args)
        if result is _NOT_MODELED:
            result = self.js_modeled(name, args)
        if result is _NOT_MODELED:
            spec = self.code.function(self.LANGUAGE, name)
            if spec is not None:
                # A keyword of a JavaScript behavior is a property of an options object.
                keywords = {key: value for arg in args if isinstance(arg, Obj) for key, value in arg.entries}
                return self.policy_call(name, spec, args, keywords if any(
                    b.keyword in keywords for b in spec.behaviors) else {})
            self.unmodeled(name)
            if not self.safe_call(name) or name.startswith(("setTimeout", "setInterval", "setImmediate")):
                for value in args:
                    if not isinstance(value, Func):
                        self.escape(name, value, modules=not self.safe_call(name))
            return UNKNOWN
        return result

    def js_dynamic(self, name: str, args: list) -> object:
        """Names chosen at run time, and functions that call what they are given."""
        first = args[0] if args else None
        if name in ("require", "import", "process.mainModule.require", "module.require", "require.main.require",
                    "module.constructor._load", "module.constructor.createRequire"):
            if name.endswith(("_load", "createRequire")):
                self.report_dynamic(f"{name}, which loads modules its own way")
                return UNKNOWN
            module = self.required_module(first)
            return Ref(module) if module else UNKNOWN
        if name.endswith((".call", ".apply", ".bind")) and name.split(".")[0] in (
                _MODULES | _MODELED_GLOBALS | _SAFE_GLOBALS) and name.count(".") > 1 or \
                name in ("eval.call", "eval.apply", "eval.bind", "Function.call", "Function.apply"):
            base, _, how = name.rpartition(".")
            given = args[1:] if how != "apply" else list(args[1].items) if len(args) > 1 and isinstance(
                args[1], Seq) else [UNKNOWN] * 4
            if how == "bind":
                return Partial(Ref(base), tuple(args[1:]), ())
            return self.js_library(base, given)
        if name in ("Reflect.get", "Reflect.apply", "Reflect.construct"):
            if name == "Reflect.get":
                key = args[1] if len(args) > 1 else None
                if isinstance(key, Str) and key.text.known is not None:
                    return self.member(first, key.text.known)
                if isinstance(first, Ref):
                    self.report_dynamic(f"Reflect.get on {first.name} with a computed name")
                return UNKNOWN
            given = args[2] if name == "Reflect.apply" and len(args) > 2 else \
                args[1] if name == "Reflect.construct" and len(args) > 1 else None
            return self.call_value(first, list(given.items) if isinstance(given, Seq) else [UNKNOWN] * 4, {})
        if name in ("process.binding", "process._linkedBinding", "process.dlopen", "WebAssembly.instantiate",
                    "WebAssembly.compile", "WebAssembly.Module", "WebAssembly.Instance",
                    "WebAssembly.instantiateStreaming"):
            self.report_dynamic(f"{name}, which loads native or compiled code")
            return UNKNOWN
        if name in ("setTimeout", "setInterval", "setImmediate", "queueMicrotask", "process.nextTick"):
            extra = args[2:] if name in ("setTimeout", "setInterval") else args[1:]
            if first is not None and not isinstance(first, Func):
                if isinstance(first, Str):
                    # setTimeout("code"): the text is evaluated.
                    return self.js_library("eval", [first])
                self.call_maybe(first, 0) if not extra else self.call_value(first, extra, {})
            elif isinstance(first, Func):
                self.consumed.add(id(first))
                self.call_maybe(first, 0) if not extra else self.possibly(lambda: self.js_invoke(first, extra))
            return UNKNOWN
        if name in ("util.promisify", "util.callbackify"):
            return first if first is not None else UNKNOWN
        if name in ("Array.from", "Array.prototype.map.call") and len(args) > 1:
            items = first.items if isinstance(first, Seq) else None
            return self.dynamic("map", [args[1], first] if items is not None else [args[1]], {})
        return _NOT_MODELED

    def possibly(self, action) -> None:  # type: ignore[no-untyped-def]
        self.possible += 1
        try:
            action()
        except _Exit:
            pass
        finally:
            self.possible -= 1

    def js_modeled(self, name: str, args: list) -> object:
        first = args[0] if args else None
        second = args[1] if len(args) > 1 else None
        if name == "fetch":
            options = second if isinstance(second, Obj) else None
            body_value = options.get("body") if options is not None else None
            body = None if body_value is None or isinstance(body_value, Const) and body_value.value is None else \
                self.text(body_value, "computed data")
            files = (body_value.source,) if isinstance(body_value, Str) and body_value.source else ()
            from ..commands.network import code_request
            self.effects.extend(code_request(self.call, self.text(first, "a computed URL"), body, files=files,
                                             reach=self.reach,
                                             headers=self.headers(options.get("headers") if options else None)))
            return UNKNOWN
        if name == "process.kill":
            sig = second.text.known if isinstance(second, Str) else \
                str(second.value) if isinstance(second, Const) and isinstance(second.value, int) else \
                "TERM" if second is None else None
            target = ProcessTarget(self.text(first, "a process id"), Selection.PID,
                                   (signal_name(sig) if sig is not None else None) or "UNKNOWN")
            self.effects.append(Effect(Action.SIGNAL, target, reach=self.reach))
            return UNKNOWN
        if name in ("eval", "Function", "vm.runInThisContext", "vm.runInNewContext", "vm.runInContext",
                    "vm.Script", "vm.compileFunction"):
            code = args[-1] if name == "Function" and args else first
            if isinstance(code, Str) and code.text.known is not None:
                self.javascript(code.text.known)
            else:
                self.unavailable("code it evaluates")
            return UNKNOWN
        module, _, function = name.partition(".")
        function = function.removesuffix("Sync")
        if function.startswith("promises."):
            function = function[len("promises."):]
        if module == "child_process":
            options = next((a for a in args[1:] if isinstance(a, Obj)), None)
            keywords = self.process_options(options)
            if function == "exec":
                return self.subprocess(first, keywords, shell=Const(True))
            if function in ("spawn", "execFile"):
                words = second.items if isinstance(second, Seq) else ()
                shell = options.get("shell") if options is not None else None
                if shell is not None and not (isinstance(shell, Const) and shell.value in (False, None)):
                    parts = [self.text(v, "an argument") for v in (first, *words)]
                    code = Text.literal("")
                    for index, part in enumerate(parts):
                        code = code + (Text.literal(" ") if index else Text.literal("")) + part
                    return self.subprocess(Str(code), keywords, shell=Const(True))
                if second is not None and not isinstance(second, (Seq, Obj, Func)):
                    self.unresolved("a program's arguments built at run time")
                    return UNKNOWN
                return self.subprocess(Seq((first, *words)), keywords, shell=Const(False))
            if function == "fork":
                self.node_script(first)
                return UNKNOWN
            return _NOT_MODELED
        if module == "fs":
            return self.fs(function, first, second, args)
        if module == "path" and function in ("join", "posix.join", "win32.join", "normalize"):
            # Unlike path.resolve (and Python's os.path.join), join does not restart at an absolute
            # part: path.join("/w", "/etc/hosts") is "/w/etc/hosts".
            windows = function == "win32.join" or self.windows and function != "posix.join"
            return Str(_js_join([self.text(a, "a path part") for a in args], windows))
        if module == "path" and function == "resolve":
            parts = [self.text(a, "a path part") for a in args]
            if self.cwd is not None:
                parts.insert(0, self.cwd)
            return Str(self.join(parts))
        if name == "os.homedir":
            home = self.call.env.get("HOME") or self.call.env.get("USERPROFILE")
            return Str(home.single if home is not None and home.single is not None else
                       Text.opaque(TextKind.ANY, "the home directory"))
        if name == "process.cwd":
            return Str(self.cwd) if self.cwd is not None else UNKNOWN
        if name == "process.chdir":
            if isinstance(first, (Str, PathV)):
                self.cwd = self.path(first.text) if self.reach is Reach.CERTAIN else None
            else:
                self.cwd = None
            return UNKNOWN
        if name in ("Bun.spawn", "Bun.spawnSync"):
            command = first.get("cmd") if isinstance(first, Obj) else first
            return self.subprocess(command if isinstance(command, Seq) else Seq((command or UNKNOWN,)), {},
                                   shell=Const(False))
        return _NOT_MODELED

    def process_options(self, options: Obj | None) -> dict:
        if options is None:
            return {}
        keywords = {}
        for key in ("cwd", "input"):
            value = options.get(key)
            if value is not None:
                keywords[key] = value
        return keywords

    def fs(self, function: str, first: object, second: object, args: list) -> object:
        if function in ("open", "openSync"):
            flags = second if isinstance(second, (Str, Flags, Ref, Const)) else Str(Text.literal("r"))
            if isinstance(flags, Str) and flags.text.known is not None:
                letters = flags.text.known.replace("s", "")
                handle = self.open(first, Str(Text.literal(letters)))
            else:
                handle = self.open_flags(first, flags, "os.open")
            callback = next((a for a in args[1:] if isinstance(a, Func)), None)
            if callback is not None:
                # fs.open(path, flags, (err, fd) => ...): the descriptor goes to the callback.
                self.consumed.add(id(callback))
                self.possibly(lambda: self.js_invoke(callback, [Const(None), handle]))
            return handle
        if function in ("write", "writev", "ftruncate", "close", "fsync", "fdatasync", "fchmod", "fchown",
                        "futimes", "read", "readv", "fstat"):
            if isinstance(first, Handle):
                if function in ("write", "writev", "ftruncate"):
                    first.written.append(second if function == "write" and second is not None else UNKNOWN)
                elif function == "close":
                    self.close(first)
            elif isinstance(first, Reader) or function in ("close", "fsync", "fdatasync", "read", "readv", "fstat"):
                pass
            elif not (isinstance(first, Const) and first.value in (1, 2)):
                # Like the shell's >&$fd: a descriptor the analysis did not see opened.
                self.add(Action.WRITE, Text.opaque(TextKind.ANY, "a descriptor opened elsewhere"), clobbers=False,
                         content=Value.opaque(TextKind.ANY, "data"))
            return UNKNOWN
        if function in ("symlink", "link"):
            # fs.symlink(target, path): what is written through path reaches target.
            self.link(first, second, symbolic=function == "symlink")
            return UNKNOWN
        options = next((a for a in args[1:] if isinstance(a, Obj)), None)
        flag = (lambda key: isinstance(options.get(key), Const) and bool(options.get(key).value)) \
            if options is not None else (lambda key: False)
        if function in ("unlink", "rmdir", "rm"):
            recursive = flag("recursive")
            self.delete(first, recursive=recursive, force=flag("force"))
        elif function in ("writeFile", "appendFile", "outputFile"):
            if isinstance(first, (Str, PathV)):
                content = Value.of(second.text) if isinstance(second, Str) else \
                    Value.opaque(TextKind.ANY, "data")
                self.add(Action.APPEND if function == "appendFile" else Action.WRITE, first.text, content=content)
            else:
                self.add(Action.WRITE, Text.opaque(TextKind.ANY, "a computed path"),
                         content=Value.opaque(TextKind.ANY, "data"))
        elif function in ("readFile", "createReadStream"):
            if isinstance(first, (Str, PathV)):
                self.add(Action.READ, first.text)
                return self.content(first.text) if function == "readFile" else \
                    Str(Text.opaque(TextKind.ANY, f"content of {first.text.describe()}"), first.text.describe())
            if _computed_path(first):
                self.add(Action.READ, Text.opaque(TextKind.ANY, "a computed path"))
        elif function == "createWriteStream":
            if isinstance(first, (Str, PathV)):
                flags = options.get("flags") if options is not None else None
                mode = "a" if isinstance(flags, Str) and (flags.text.known or "").startswith("a") else "w"
                handle = Handle(first.text, mode, reach=self.reach)
                self.handles.append(handle)
                return handle
        elif function in ("mkdir", "mkdtemp", "ensureDir"):
            if isinstance(first, (Str, PathV)) and function != "mkdtemp":
                self.add(Action.CREATE, first.text, created=FileKind.DIRECTORY)
            elif _computed_path(first) and function != "mkdtemp":
                self.add(Action.CREATE, Text.opaque(TextKind.ANY, "a computed path"), created=FileKind.DIRECTORY)
        elif function in ("copyFile", "cp", "copy"):
            if isinstance(first, (Str, PathV)) or _computed_path(first):
                self.add(Action.READ, first.text if isinstance(first, (Str, PathV)) else
                         Text.opaque(TextKind.ANY, "a computed path"), recursive=flag("recursive"))
            if self.missing(first):
                return UNKNOWN           # the source is missing: it throws, nothing is written (as cp)
            target = second.text if isinstance(second, (Str, PathV)) else Text.opaque(TextKind.ANY, "a computed path")
            self.add(Action.WRITE, target, recursive=flag("recursive"),
                     content=Value.opaque(TextKind.ANY, "copied data"))
        elif function in ("rename", "move"):
            self.move(first, second)
        elif function in ("chmod", "chown", "lchown", "utimes", "lutimes"):
            if isinstance(first, (Str, PathV)) or _computed_path(first):
                self.add(Action.CHANGE_METADATA, first.text if isinstance(first, (Str, PathV)) else
                         Text.opaque(TextKind.ANY, "a computed path"),
                         content=_mode(second) if function == "chmod" else None)
        elif function == "truncate":
            if isinstance(first, (Str, PathV)):
                empty = second is None or isinstance(second, Const) and second.value == 0
                self.add(Action.WRITE, first.text, clobbers=False,
                         content=Value.literal("") if empty else Value.opaque(TextKind.ANY, "truncated data"))
        elif function in ("readdir", "opendir", "stat", "lstat", "exists", "access", "realpath", "watch",
                          "readlink", "statfs", "watchFile", "unwatchFile", "glob"):
            if isinstance(first, (Str, PathV)):
                self.add(Action.LIST, first.text)
            elif _computed_path(first):
                self.add(Action.LIST, Text.opaque(TextKind.ANY, "a computed path"))
        elif function in ("mkfifo",):
            if isinstance(first, (Str, PathV)):
                self.add(Action.CREATE, first.text, created=FileKind.FILE)
        else:
            return _NOT_MODELED
        return UNKNOWN

    def library_each(self, name: str, args: list) -> object:
        """fs.rmSync(p) where p is one of several strings: once per
        combination, each possible (too many: the strings are unknown)."""
        choices = [a.items if isinstance(a, Alt) else (a,) for a in args]
        combos = list(itertools.islice(itertools.product(*choices), self.call.limits.code_iterations + 1))
        if len(combos) > self.call.limits.code_iterations:
            return self.js_library(name, [UNKNOWN if isinstance(a, Alt) else a for a in args])
        results = []
        self.possible += 1
        try:
            for combo in combos:
                results.append(self.js_library(name, list(combo)))
        finally:
            self.possible -= 1
        return _alternatives(results)

    def js_method(self, owner: object, name: str, args: list) -> object:
        if isinstance(owner, Seq) and name in _ARRAY_CALLBACKS and args:
            function = args[0]
            if isinstance(function, Func):
                self.consumed.add(id(function))
            if len(owner.items) <= 16 and name not in ("sort", "toSorted", "reduce", "reduceRight"):
                results = [self.call_value(function, [item, Const(index), owner], {})
                           for index, item in enumerate(owner.items)]
                return Seq(tuple(results)) if name == "map" else UNKNOWN
            self.call_maybe(function, 2)
            return UNKNOWN
        if isinstance(owner, (Func, Partial)) and name in ("call", "apply", "bind"):
            given = args[1:] if name != "apply" else list(args[1].items) if len(args) > 1 and isinstance(
                args[1], Seq) else [UNKNOWN] * 4
            if name == "bind":
                return Partial(owner, tuple(args[1:]), ())
            if isinstance(owner, Func):
                return self.js_invoke(owner, given, this=args[0] if args else None)
            return self.call_value(owner, given, {})
        if isinstance(owner, Handle) and name in ("write", "writeFile", "appendFile", "truncate"):
            owner.written.append(args[0] if args and name != "truncate" else UNKNOWN)
            return UNKNOWN
        if isinstance(owner, Handle) and name == "close":
            self.close(owner)
            return UNKNOWN
        if isinstance(owner, Handle) and name == "end":
            if args and not isinstance(args[0], Func):
                owner.written.append(args[0])
            self.close(owner)
            return UNKNOWN
        if isinstance(owner, Str) and name in ("trim", "toLowerCase", "toUpperCase", "toString") and \
                owner.text.known is not None:
            value = owner.text.known
            return Str(Text.literal({"trim": value.strip(), "toLowerCase": value.lower(),
                                     "toUpperCase": value.upper()}.get(name, value)))
        if isinstance(owner, Str) and name == "concat":
            text = owner.text
            for arg in args:
                text = text + self.text(arg, "a value")
            return Str(text)
        return self.method(owner, name, args, {})

    def javascript(self, source: str, scope: dict | None = None, base: Text | None = None) -> None:
        if self.depth >= 8:
            self.unavailable("code nested too deeply")
            return
        inner = JavaScriptAnalysis(self.call, origin=self.origin, depth=self.depth + 1)
        inner.cwd = self.cwd
        inner.base = base if base is not None else self.base
        inner._required = self.required
        inner.possible = 1 if self.reach is Reach.POSSIBLE else 0
        if inner.run(source, scope):
            self.effects.extend(inner.effects)
            self.runs.extend(inner.runs)

    def local_module(self, name: Text) -> None:
        """require("./b"): the module's code runs, found next to the script
        that requires it (b, b.js, b/index.js), once."""
        base = self.base if self.base is not None else self.cwd
        known = name.known or ""
        if base is not None and not known.startswith("/"):
            name = base + Text.literal("" if (base.known or "").endswith("/") else "/") + name
        candidates = [name] if known.endswith((".js", ".cjs", ".mjs", ".json")) else \
            [name + Text.literal(".js"), name, name + Text.literal("/index.js")]
        for candidate in candidates:
            target = self.call.paths.target(self.path(candidate))
            source = read_source(self.call, target)
            if source is None:
                continue
            key = target.path.known                 # read_source found an FsPath
            if key in self.required:
                return
            self.required.add(key)
            self.effects.append(Effect(Action.READ, target, reach=self.reach))
            if not known.endswith(".json"):
                self.javascript(source, base=_folder(target))
            return
        self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
            UnknownReason.CODE_UNAVAILABLE, f"{self.origin}: the module {known}"), reach=Reach.POSSIBLE))

    def node_script(self, value: object) -> None:
        if not isinstance(value, (Str, PathV)):
            self.unavailable("a script at a computed path")
            return
        target = self.call.paths.target(self.path(value.text))
        self.effects.append(Effect(Action.READ, target, reach=self.reach))
        source = read_source(self.call, target)
        if source is None:
            self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.CODE_UNAVAILABLE, f"{self.origin}: the script {value.text.describe()}"),
                reach=Reach.POSSIBLE))
            return
        self.javascript(source, base=_folder(target))


def _text(node) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def _escape(sequence: str) -> str:
    try:
        return codecs.decode(sequence, "unicode_escape")
    except (UnicodeDecodeError, ValueError):
        return sequence[1:]


def _string(node) -> str:
    out = []
    for part in node.named_children:
        if part.type == "string_fragment":
            out.append(_text(part))
        elif part.type == "escape_sequence":
            out.append(_escape(_text(part)))
    return "".join(out)


_FUNCTION_NODES = frozenset({"function_declaration", "generator_function_declaration", "function_expression",
                             "function", "generator_function", "arrow_function", "method_definition"})
_RELEVANT: frozenset | None = None


def _relevant_types() -> frozenset:
    """The node types the analysis must process: the grammar's statements,
    declarations, expressions and patterns (not names of properties, labels,
    punctuation)."""
    global _RELEVANT
    if _RELEVANT is None:
        from tree_sitter import Language
        import tree_sitter_javascript
        language = Language(tree_sitter_javascript.language())
        supertypes = {language.node_kind_for_id(s): s for s in language.supertypes}
        found: set = set()
        pending = [supertypes[name] for name in ("statement", "expression", "pattern", "declaration")
                   if name in supertypes]
        while pending:
            for sub in language.subtypes(pending.pop()):
                kind = language.node_kind_for_id(sub)
                if kind in supertypes and supertypes[kind] not in pending and kind not in found:
                    pending.append(supertypes[kind])
                found.add(kind)
        _RELEVANT = frozenset(found - set(supertypes))
    return _RELEVANT


def _operands(node) -> list:  # type: ignore[no-untyped-def]
    """Named children without comments: ``return /* note */ (x)`` returns x."""
    return [child for child in node.named_children if child.type != "comment"]


def _node_key(node):  # type: ignore[no-untyped-def]
    return node.id


def _walk(node):  # type: ignore[no-untyped-def]
    yield node
    for child in node.named_children:
        yield from _walk(child)


def _accessor(node) -> str | None:  # type: ignore[no-untyped-def]
    """"get" or "set" for an accessor method (get x() {...}), else None."""
    if node.type != "method_definition":
        return None
    for child in node.children:
        if child.type in ("get", "set"):
            return child.type
        if child.is_named:
            return None
    return None


def _key(node) -> str:
    if node is None:
        return ""
    if node.type == "string":
        return _string(node)
    return _text(node)


def _folder(target: object) -> Text | None:
    """The folder of a script's file target: require("./b") is found there."""
    path = getattr(target, "path", None)
    folder = path.parent.known if isinstance(path, FsPath) and path.parts else None
    return Text.literal(folder) if folder else None


def _module(value: object) -> str | None:
    if not isinstance(value, Str) or value.text.known is None:
        return None
    name = value.text.known.removeprefix("node:")
    if name in _MODULES:
        return _ALIASES.get(name, name)
    return None


def _named_more_than(root, nodes: int) -> bool:  # type: ignore[no-untyped-def]
    """Whether the tree has more than ``nodes`` named nodes (punctuation is
    not counted, as Python's tree has none)."""
    cursor, count = root.walk(), 0
    while True:
        if cursor.node.is_named:
            count += 1
            if count > nodes:
                return True
        if cursor.goto_first_child() or cursor.goto_next_sibling():
            continue
        while True:
            if not cursor.goto_parent():
                return False
            if cursor.goto_next_sibling():
                break
