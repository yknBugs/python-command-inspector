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
"""
from __future__ import annotations

import codecs
from dataclasses import dataclass

from ..commands.base import Invocation
from ..core.effects import Action, Effect, Reach
from ..core.evidence import FileKind
from ..core.paths import FsPath
from ..core.processes import signal_name
from ..core.targets import ProcessTarget, Selection, UnknownReason, UnknownTarget
from ..core.text import Text, TextKind
from ..core.values import Value
from .python import (UNKNOWN, Bound, Const, Func, Handle, Obj, PathV, PythonAnalysis, Ref, Seq, Str, _equal, _Exit, _mode,
                     read_source)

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


class JavaScriptAnalysis(PythonAnalysis):
    base: Text | None = None        # the folder of the running script: require("./b") is found there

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
        scope = {} if scope is None else scope
        try:
            self.js_block(root.named_children, scope)
        except _Exit:
            pass
        except RecursionError:
            self.unavailable("code nested too deeply")
        self.close_all()
        return True

    # Statements ----------------------------------------------------------------------------------

    def js_block(self, nodes, scope: dict) -> None:
        # Function declarations are hoisted.
        for node in nodes:
            if node.type in ("function_declaration", "generator_function_declaration"):
                name = node.child_by_field_name("name")
                if name is not None:
                    scope[_text(name)] = Func(node, scope)
        for node in nodes:
            self.js_statement(node, scope)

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
        if node.type == "statement_block":
            return node.named_children
        if node.type == "else_clause":
            return [c for c in node.named_children]
        return [node]

    def js_statement(self, node, scope: dict) -> None:
        kind = node.type
        if kind in ("comment", "empty_statement", "hash_bang_line", "debugger_statement",
                    "function_declaration", "generator_function_declaration"):
            return
        if kind == "expression_statement":
            for child in node.named_children:
                self.js_expr(child, scope)
        elif kind in ("lexical_declaration", "variable_declaration"):
            for declarator in node.named_children:
                if declarator.type == "variable_declarator":
                    value_node = declarator.child_by_field_name("value")
                    value = self.js_expr(value_node, scope) if value_node is not None else Const(None)
                    self.js_assign(declarator.child_by_field_name("name"), value, scope)
        elif kind == "statement_block":
            self.js_block(node.named_children, scope)
        elif kind == "if_statement":
            test = self.js_truth(node.child_by_field_name("condition"), scope)
            consequence = self.body_of(node.child_by_field_name("consequence"))
            alternative = self.body_of(node.child_by_field_name("alternative"))
            if test is True:
                self.js_block(consequence, scope)
            elif test is False:
                self.js_block(alternative, scope)
            else:
                self.exited_in_branch = False
                first = self.js_branch(consequence, scope)
                second = self.js_branch(alternative, scope)
                self.merge(scope, first, second)
                if self.exited_in_branch:
                    self.exited = True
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
                if target is not None and target.type == "identifier":
                    loop_scope[_text(target)] = UNKNOWN
            body = self.body_of(node.child_by_field_name("body"))
            if kind == "do_statement":
                self.js_block(body, loop_scope)
            else:
                loop_scope = self.js_branch(body, loop_scope, loop=True)
            self.merge(scope, scope, loop_scope)
        elif kind == "try_statement":
            body_scope = dict(scope)
            try:
                self.js_block(self.body_of(node.child_by_field_name("body")), body_scope)
            except _Exit as exit_:
                if exit_.kind != "raise":
                    raise
            branches = [body_scope]
            handler = node.child_by_field_name("handler")
            if handler is not None:
                branches.append(self.js_branch(self.body_of(handler.child_by_field_name("body")), scope))
            self.merge(scope, *branches)
            finalizer = node.child_by_field_name("finalizer")
            if finalizer is not None:
                self.js_block(self.body_of(finalizer.child_by_field_name("body") or finalizer), scope)
        elif kind == "switch_statement":
            self.js_expr(node.child_by_field_name("value"), scope)
            body = node.child_by_field_name("body")
            cases = [c for c in (body.named_children if body is not None else [])]
            branches = [self.js_branch([s for s in case.named_children if s != case.child_by_field_name("value")],
                                       scope, loop=True) for case in cases]
            self.merge(scope, scope, *branches)
        elif kind == "return_statement":
            values = node.named_children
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
            for child in node.named_children:
                if child.type not in ("export_clause", "string"):
                    if child.type in ("function_declaration", "class_declaration", "lexical_declaration",
                                      "variable_declaration"):
                        if child.type == "function_declaration":
                            name = child.child_by_field_name("name")
                            if name is not None:
                                scope[_text(name)] = Func(child, scope)
                        else:
                            self.js_statement(child, scope)
                    else:
                        self.js_expr(child, scope)
        elif kind == "labeled_statement":
            body = node.child_by_field_name("body")
            if body is not None:
                self.js_statement(body, scope)
        elif kind == "class_declaration":
            name = node.child_by_field_name("name")
            if name is not None:
                scope[_text(name)] = UNKNOWN

    def js_assign(self, target, value: object, scope: dict) -> None:
        if target is None:
            return
        if target.type in ("identifier", "shorthand_property_identifier_pattern"):
            scope[_text(target)] = value
        elif target.type == "object_pattern":
            for part in target.named_children:
                if part.type == "shorthand_property_identifier_pattern":
                    name = _text(part)
                    scope[name] = self.member(value, name)
                elif part.type == "pair_pattern":
                    key = part.child_by_field_name("key")
                    self.js_assign(part.child_by_field_name("value"), self.member(value, _key(key)), scope)
                elif part.type == "object_assignment_pattern":
                    left = part.child_by_field_name("left")
                    if left is not None:
                        scope[_text(left)] = self.member(value, _text(left))
        elif target.type == "array_pattern":
            items = value.items if isinstance(value, Seq) else ()
            for index, part in enumerate(target.named_children):
                self.js_assign(part, items[index] if index < len(items) else UNKNOWN, scope)
        elif target.type == "assignment_pattern":
            self.js_assign(target.child_by_field_name("left"), value, scope)

    def js_import(self, node, scope: dict) -> None:
        source = node.child_by_field_name("source")
        module = _module(self.js_expr(source, scope)) if source is not None else None
        for clause in node.named_children:
            if clause.type != "import_clause":
                continue
            for part in clause.named_children:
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
        kind = node.type
        if kind == "string":
            return Str(Text.literal(_string(node)))
        if kind == "template_string":
            text = Text.literal("")
            for part in node.named_children:
                if part.type == "string_fragment":
                    text = text + Text.literal(_text(part))
                elif part.type == "escape_sequence":
                    text = text + Text.literal(_escape(_text(part)))
                elif part.type == "template_substitution":
                    inner = part.named_children
                    text = text + self.text(self.js_expr(inner[0], scope) if inner else UNKNOWN, "a substitution")
            return Str(text)
        if kind == "number":
            try:
                return Const(int(_text(node), 0))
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
            if name in ("require", "eval", "Function", "process", "console", "fetch", "setTimeout", "setImmediate",
                        "Promise", "JSON", "Buffer", "globalThis", "__dirname", "__filename"):
                if name in ("__dirname",):
                    return Str(self.cwd) if self.cwd is not None else UNKNOWN
                return Ref(name)
            return UNKNOWN
        if kind == "parenthesized_expression":
            inner = node.named_children
            return self.js_expr(inner[-1], scope) if inner else UNKNOWN
        if kind == "sequence_expression":
            value: object = UNKNOWN
            for child in node.named_children:
                value = self.js_expr(child, scope)
            return value
        if kind == "binary_expression":
            operator = _text(node.child_by_field_name("operator"))
            left = self.js_expr(node.child_by_field_name("left"), scope)
            right = self.js_expr(node.child_by_field_name("right"), scope)
            if operator == "+":
                if isinstance(left, Str) or isinstance(right, Str):
                    return Str(self.text(left, "a value") + self.text(right, "a value"))
                return UNKNOWN
            if operator in ("===", "==", "!==", "!="):
                same = _equal(left, right)
                return UNKNOWN if same is None else Const(same if operator in ("===", "==") else not same)
            if operator in ("&&", "||", "??"):
                return UNKNOWN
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
            return value
        if kind == "ternary_expression":
            test = self.js_truth(node.child_by_field_name("condition"), scope)
            if test is not None:
                return self.js_expr(node.child_by_field_name("consequence" if test else "alternative"), scope)
            self.possible += 1
            try:
                first = self.js_expr(node.child_by_field_name("consequence"), scope)
                second = self.js_expr(node.child_by_field_name("alternative"), scope)
            finally:
                self.possible -= 1
            return first if first == second else UNKNOWN
        if kind == "array":
            items = []
            for child in node.named_children:
                if child.type == "spread_element":
                    inner = self.js_expr(child.named_children[0], scope) if child.named_children else UNKNOWN
                    if not isinstance(inner, Seq):
                        return UNKNOWN
                    items.extend(inner.items)
                else:
                    items.append(self.js_expr(child, scope))
            return Seq(tuple(items))
        if kind == "object":
            entries = []
            for child in node.named_children:
                if child.type == "pair":
                    entries.append((_key(child.child_by_field_name("key")),
                                    self.js_expr(child.child_by_field_name("value"), scope)))
                elif child.type == "shorthand_property_identifier":
                    entries.append((_text(child), scope.get(_text(child), UNKNOWN)))
                elif child.type == "method_definition":
                    entries.append((_key(child.child_by_field_name("name")), Func(child, scope)))
            return Obj(tuple(entries))
        if kind in ("arrow_function", "function_expression", "function", "generator_function"):
            return Func(node, scope)
        if kind == "await_expression":
            inner = node.named_children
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
        if isinstance(owner, Obj):
            value = owner.get(name)
            return UNKNOWN if value is None else value
        if isinstance(owner, Ref):
            if owner.name == "process.env":
                return self.environment(Str(Text.literal(name)), None)
            if owner.name == "fs" and name == "promises":
                return owner
            return Ref(f"{owner.name}.{name}")
        if isinstance(owner, (Str, PathV, Handle)):
            return Bound(owner, name)
        return UNKNOWN

    # Calls ---------------------------------------------------------------------------------------

    def js_call(self, node, scope: dict) -> object:
        callee = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        function = self.js_expr(callee, scope)
        arguments = node.child_by_field_name("arguments")
        args: list = []
        if arguments is not None:
            if arguments.type == "template_string":       # tagged template
                return UNKNOWN
            for child in arguments.named_children:
                if child.type == "spread_element":
                    inner = self.js_expr(child.named_children[0], scope) if child.named_children else UNKNOWN
                    args.extend(inner.items if isinstance(inner, Seq) else [UNKNOWN])
                else:
                    args.append(self.js_expr(child, scope))
        if isinstance(function, Func):
            return self.js_invoke(function, args)
        result = UNKNOWN
        if isinstance(function, Ref) and function.name == "eval":
            # A direct eval sees the variables around it.
            code = args[0] if args else None
            if isinstance(code, Str) and code.text.known is not None:
                self.javascript(code.text.known, dict(scope))
            else:
                self.unavailable("code it evaluates" + (f" ({code.text.describe()})" if isinstance(code, Str) else ""))
        elif isinstance(function, Ref):
            result = self.js_library(function.name, args)
        elif isinstance(function, Bound):
            result = self.js_method(function.owner, function.name, args)
        # A callback given to another function may run.
        for value in args:
            if isinstance(value, Func):
                self.possible += 1
                try:
                    self.js_invoke(value, [UNKNOWN] * 4)
                finally:
                    self.possible -= 1
        return result

    def js_invoke(self, function: Func, args: list) -> object:
        node = function.node
        if node in self.calling or len(self.calling) >= 8:
            return UNKNOWN
        local = dict(function.scope)
        parameters = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        names = []
        if parameters is not None:
            names = [parameters] if parameters.type == "identifier" else list(parameters.named_children)
        for index, parameter in enumerate(names):
            value = args[index] if index < len(args) else UNKNOWN
            if parameter.type == "rest_pattern":
                inner = parameter.named_children
                if inner:
                    local[_text(inner[0])] = Seq(tuple(args[index:]))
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
            self.js_block(body.named_children, local)
            return Const(None)
        except _Exit as exit_:
            if exit_.kind == "raise":
                raise
            return exit_.value if exit_.kind == "return" else UNKNOWN
        finally:
            self.calling.pop()
            self.exited = exited

    def js_library(self, name: str, args: list) -> object:
        first = args[0] if args else None
        second = args[1] if len(args) > 1 else None
        if name == "require":
            module = _module(first)
            if module is None and isinstance(first, Str) and (first.text.known or "").startswith(("./", "../", "/")):
                self.local_module(first.text)
            return Ref(module) if module else UNKNOWN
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
            return UNKNOWN
        if module == "fs":
            return self.fs(function, first, second, args)
        if module == "path" and function in ("join", "resolve", "normalize", "posix.join", "win32.join"):
            parts = [self.text(a, "a path part") for a in args]
            if function == "resolve" and self.cwd is not None:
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
        elif function in ("copyFile", "cp", "copy"):
            if isinstance(first, (Str, PathV)):
                self.add(Action.READ, first.text, recursive=flag("recursive"))
            target = second.text if isinstance(second, (Str, PathV)) else Text.opaque(TextKind.ANY, "a computed path")
            self.add(Action.WRITE, target, recursive=flag("recursive"),
                     content=Value.opaque(TextKind.ANY, "copied data"))
        elif function in ("rename", "move"):
            self.move(first, second)
        elif function in ("chmod", "chown", "lchown", "utimes", "lutimes"):
            if isinstance(first, (Str, PathV)):
                self.add(Action.CHANGE_METADATA, first.text, content=_mode(second) if function == "chmod" else None)
        elif function == "truncate":
            if isinstance(first, (Str, PathV)):
                empty = second is None or isinstance(second, Const) and second.value == 0
                self.add(Action.WRITE, first.text, clobbers=False,
                         content=Value.literal("") if empty else Value.opaque(TextKind.ANY, "truncated data"))
        elif function in ("symlink", "link"):
            if isinstance(second, (Str, PathV)):
                self.add(Action.CREATE, second.text, created=FileKind.FILE)
        elif function in ("readdir", "opendir", "stat", "lstat", "exists", "access", "realpath", "watch"):
            if isinstance(first, (Str, PathV)):
                self.add(Action.LIST, first.text)
        return UNKNOWN

    def js_method(self, owner: object, name: str, args: list) -> object:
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
