"""Python source as effects (v1 ``python/semantics.py``), with the standard
library's ``ast``: the code is never run or imported.

What is modeled:

- Commands: ``subprocess.run/call/check_call/check_output/Popen``,
  ``getoutput``, ``getstatusoutput``, ``os.system``, ``os.popen``,
  ``os.exec*``/``os.spawn*``, ``asyncio.create_subprocess_exec/shell``. An
  argument list runs the program; a string with ``shell=True`` (always for
  ``os.system``) is shell code. Both are analyzed as child processes
  (``CodeRun``); ``cwd=`` and ``input=`` are kept. A command that is not
  known is execution.unresolved.
- Code: ``exec``/``eval``/``compile`` of known text is analyzed as Python;
  ``runpy.run_path`` analyzes the file. Text that is not known, and
  ``runpy.run_module``, are execution.code-unavailable.
- Files: ``open`` (by mode; what is written through the handle becomes the
  file's content), ``pathlib.Path`` methods, ``os`` and ``shutil`` file
  functions, ``os.chdir`` for the paths that follow.

Values are followed through assignments, f-strings, ``+``, ``os.path.join``,
``Path / name``, ``os.environ``, ``sys.executable``; anything else is an
unknown part of the text. Effects in a branch, a loop, an ``except`` or after
a ``return`` that may happen are possible. A function's body runs where it is
called, with its arguments; one that is never called does nothing.
"""
from __future__ import annotations

import ast
import itertools
import json
from dataclasses import dataclass, field

from ..commands.base import CodeRun, Invocation, argv_run
from ..core.effects import Action, Effect, Reach
from ..core.evidence import FileKind
from ..core.paths import FsPath, PathStyle
from ..core.processes import signal_name
from ..core.targets import ProcessTarget, Selection, UnknownReason, UnknownTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value

_MAX_DEPTH = 8
_MAX_ITERATIONS = 16


@dataclass(frozen=True)
class Str:
    text: Text
    source: str | None = None       # the file the text was read from


@dataclass(frozen=True)
class PathV:
    text: Text


@dataclass(frozen=True)
class Const:
    value: object


@dataclass(frozen=True)
class Seq:
    items: tuple


@dataclass(frozen=True)
class Obj:
    """A dict (Python) or object (JavaScript) whose keys are known."""
    entries: tuple          # (key, value) pairs

    def get(self, key: str) -> object:
        for name, value in self.entries:
            if name == key:
                return value
        return None


@dataclass(frozen=True)
class Reader:
    """A file opened for reading: ``.read()`` gives its content."""
    text: Text


@dataclass(frozen=True)
class Alt:
    """One of several strings (branches assigned different paths)."""
    items: tuple


def _alternatives(values: list) -> object:
    """A value that is one of ``values``: the value itself when they are all
    equal, Alt for a few strings, else unknown."""
    flat: list = []
    for value in values:
        for item in (value.items if isinstance(value, Alt) else (value,)):
            if item not in flat:
                flat.append(item)
    if len(flat) == 1:
        return flat[0]
    if all(isinstance(v, (Str, PathV)) for v in flat) and len(flat) <= _MAX_ITERATIONS:
        return Alt(tuple(flat))
    return UNKNOWN


@dataclass(frozen=True)
class Ref:
    """A module, a module attribute or a builtin, by qualified name."""
    name: str


@dataclass(frozen=True)
class Bound:
    """A method of a value: ``Path(p).unlink``."""
    owner: object
    name: str


@dataclass(frozen=True)
class Code:
    text: Text


@dataclass(eq=False)
class Handle:
    text: Text
    mode: str            # "w", "a", "x", "r+"
    written: list = field(default_factory=list)
    closed: bool = False
    reach: Reach = Reach.CERTAIN


@dataclass(frozen=True)
class Func:
    node: ast.AST
    scope: dict


class Unknown:
    def __repr__(self) -> str:
        return "Unknown"


UNKNOWN = Unknown()


class _Exit(Exception):
    """return, raise, break, continue: the rest of the block does not run."""
    def __init__(self, kind: str, value: object = None):
        self.kind, self.value = kind, value


_HTTP = {f"{module}.{verb}" for module in ("requests", "httpx")
         for verb in ("get", "post", "put", "patch", "delete", "head", "options", "request", "stream")}

_BUILTINS = {"open", "exec", "eval", "compile", "str", "print", "len", "repr", "bytes", "list", "tuple",
             "__import__"}


class PythonAnalysis:
    """Effects and child commands of one piece of Python code."""

    def __init__(self, call: Invocation, *, origin: str, depth: int = 0) -> None:
        self.call = call
        self.origin = origin
        self.depth = depth
        self.windows = call.paths.style is PathStyle.WINDOWS
        self.effects: list[Effect] = []
        self.runs: list[CodeRun] = []
        self.cwd: Text | None = call.cwd
        self.possible = 0
        self.exited = False           # a return/raise/break may have happened before
        self.handles: list[Handle] = []
        self.calling: list[ast.AST] = []
        self.exited_in_branch = False

    # Entry points ------------------------------------------------------------------------------

    def run(self, source: str, scope: dict | None = None) -> bool:
        """Analyze ``source``; False when it is not valid Python (nothing runs)."""
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return False
        scope = {"__name__": Str(Text.literal("__main__"))} if scope is None else scope
        try:
            self.block(tree.body, scope)
        except _Exit:
            pass
        except RecursionError:
            self.unavailable("code nested too deeply")
        self.close_all()
        return True

    @property
    def reach(self) -> Reach:
        return Reach.POSSIBLE if self.possible or self.exited else Reach.CERTAIN

    def add(self, action: Action, text: Text, **fields) -> None:
        self.effects.append(Effect(action, self.call.paths.target(self.path(text)), reach=self.reach, **fields))

    def unavailable(self, what: str) -> None:
        self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE,
                                                                 f"{self.origin}: {what}"), reach=self.reach))

    def unresolved(self, what: str) -> None:
        certain = self.reach is Reach.CERTAIN
        self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.UNRESOLVED_COMMAND,
                                                                 f"{self.origin}: {what}", site_certain=certain),
                                   reach=self.reach))

    # Paths ---------------------------------------------------------------------------------------

    def absolute(self, text: Text) -> bool:
        known = _prefix(text)
        if self.windows:
            return len(known) >= 2 and known[1] == ":" or known.startswith(("\\\\", "/", "\\"))
        return known.startswith(("/", "~"))

    def path(self, text: Text) -> Text:
        """The path relative to the code's current directory (os.chdir)."""
        if self.cwd is self.call.cwd or self.absolute(text):
            return text
        base = self.cwd if self.cwd is not None else Text.opaque(TextKind.ANY, "the directory after os.chdir")
        return base + Text.literal("\\" if self.windows else "/") + text

    def join(self, parts: list[Text]) -> Text:
        sep = "\\" if self.windows else "/"
        out: Text | None = None
        for part in parts:
            if out is None or self.absolute(part):
                out = part
            else:
                tail = out.known
                needs = not (tail is not None and tail.endswith(("/", "\\")))
                out = out + Text.literal(sep) + part if needs else out + part
        return out if out is not None else Text.literal("")

    # Statements ----------------------------------------------------------------------------------

    def block(self, body: list[ast.stmt], scope: dict) -> None:
        for statement in body:
            self.statement(statement, scope)

    def branch(self, body: list[ast.stmt], scope: dict, *, catch_loop: bool = False) -> dict:
        """Run ``body`` as one that may not run, on a copy of ``scope``."""
        copy = dict(scope)
        self.possible += 1
        try:
            self.block(body, copy)
        except _Exit as exit_:
            if not (catch_loop and exit_.kind in ("break", "continue")):
                self.exited_in_branch = True
        finally:
            self.possible -= 1
        return copy

    def merge(self, scope: dict, *branches: dict) -> None:
        names = set().union(*(b.keys() for b in branches))
        for name in names:
            values = [b.get(name, UNKNOWN) for b in branches]
            scope[name] = _alternatives(values)

    def statement(self, node: ast.stmt, scope: dict) -> None:
        if isinstance(node, ast.Expr):
            self.expr(node.value, scope)
        elif isinstance(node, ast.Assign):
            value = self.expr(node.value, scope)
            for target in node.targets:
                self.assign(target, value, scope)
        elif isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self.assign(node.target, self.expr(node.value, scope), scope)
        elif isinstance(node, ast.AugAssign):
            current = self.expr(node.target, scope) if isinstance(node.target, ast.Name) else UNKNOWN
            value = self.expr(node.value, scope)
            self.assign(node.target, self.binop(node.op, current, value), scope)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                self.expr(decorator, scope)
            scope[node.name] = Func(node, scope)
        elif isinstance(node, ast.ClassDef):
            body_scope = dict(scope)
            self.block([s for s in node.body], body_scope)
            scope[node.name] = UNKNOWN
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            self.imports(node, scope)
        elif isinstance(node, ast.If):
            self.if_(node, scope)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self.for_(node, scope)
        elif isinstance(node, ast.While):
            test = self.truth(node.test, scope)
            if test is False:
                self.merge(scope, scope, self.branch(node.orelse, scope))
                return
            after = self.branch(node.body, scope, catch_loop=True)
            self.merge(scope, scope, after)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            opened = []
            for item in node.items:
                value = self.expr(item.context_expr, scope)
                if isinstance(value, Handle):
                    opened.append(value)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, value, scope)
            try:
                self.block(node.body, scope)
            finally:
                for handle in opened:
                    self.close(handle)
        elif isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
            body_scope = dict(scope)
            try:
                self.block(node.body, body_scope)      # type: ignore[attr-defined]
                raised = False
            except _Exit as exit_:
                raised = exit_.kind != "raise"
                if raised:
                    scope.update(body_scope)
                    self.block(node.finalbody, scope)  # type: ignore[attr-defined]
                    raise
            branches = [body_scope]
            for handler in node.handlers:              # type: ignore[attr-defined]
                handler_scope = dict(scope)
                if handler.name:
                    handler_scope[handler.name] = UNKNOWN
                branches.append(self.branch(handler.body, handler_scope))
            if node.orelse:                            # type: ignore[attr-defined]
                branches.append(self.branch(node.orelse, body_scope))   # type: ignore[attr-defined]
            self.merge(scope, *branches)
            self.block(node.finalbody, scope)          # type: ignore[attr-defined]
        elif isinstance(node, ast.Match):
            self.expr(node.subject, scope)
            self.merge(scope, scope, *(self.branch(case.body, scope) for case in node.cases))
        elif isinstance(node, ast.Return):
            value = self.expr(node.value, scope) if node.value is not None else Const(None)
            raise _Exit("return", value)
        elif isinstance(node, ast.Raise):
            if node.exc is not None:
                self.expr(node.exc, scope)
            raise _Exit("raise")
        elif isinstance(node, ast.Break):
            raise _Exit("break")
        elif isinstance(node, ast.Continue):
            raise _Exit("continue")
        elif isinstance(node, ast.Assert):
            self.expr(node.test, scope)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    scope.pop(target.id, None)
        elif isinstance(node, (ast.Global, ast.Nonlocal, ast.Pass)):
            pass

    def if_(self, node: ast.If, scope: dict) -> None:
        test = self.truth(node.test, scope)
        if test is True:
            self.block(node.body, scope)
        elif test is False:
            self.block(node.orelse, scope)
        else:
            self.exited_in_branch = False
            first = self.branch(node.body, scope)
            second = self.branch(node.orelse, scope)
            self.merge(scope, first, second)
            if self.exited_in_branch:
                self.exited = True

    def for_(self, node, scope: dict) -> None:
        iterable = self.expr(node.iter, scope)
        if isinstance(iterable, Seq) and 0 < len(iterable.items) <= _MAX_ITERATIONS:
            for item in iterable.items:
                self.assign(node.target, item, scope)
                try:
                    self.block(node.body, scope)
                except _Exit as exit_:
                    if exit_.kind == "break":
                        break
                    if exit_.kind != "continue":
                        raise
            return
        loop = dict(scope)
        self.assign(node.target, UNKNOWN, loop)
        self.possible += 1
        try:
            self.block(node.body, loop)
        except _Exit:
            pass
        finally:
            self.possible -= 1
        self.merge(scope, scope, loop)
        if node.orelse:
            self.merge(scope, scope, self.branch(node.orelse, scope))

    def assign(self, target: ast.expr, value: object, scope: dict) -> None:
        if isinstance(target, ast.Name):
            scope[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            items = value.items if isinstance(value, Seq) and len(value.items) == len(target.elts) else None
            for index, element in enumerate(target.elts):
                self.assign(element, items[index] if items is not None else UNKNOWN, scope)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, UNKNOWN, scope)

    def imports(self, node: ast.Import | ast.ImportFrom, scope: dict) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    scope[alias.asname] = Ref(alias.name)
                else:
                    head = alias.name.split(".")[0]
                    scope[head] = Ref(head)
            return
        if node.level or node.module is None:
            for alias in node.names:
                scope[alias.asname or alias.name] = UNKNOWN
            return
        for alias in node.names:
            if alias.name != "*":
                scope[alias.asname or alias.name] = Ref(f"{node.module}.{alias.name}")

    # Expressions ---------------------------------------------------------------------------------

    def truth(self, node: ast.expr, scope: dict) -> bool | None:
        value = self.expr(node, scope)
        if isinstance(value, Const):
            return bool(value.value)
        if isinstance(value, Str) and value.text.known is not None:
            return bool(value.text.known)
        return None

    def expr(self, node: ast.expr | None, scope: dict) -> object:
        if node is None:
            return Const(None)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return Str(Text.literal(node.value))
            if isinstance(node.value, bytes):
                try:
                    return Str(Text.literal(node.value.decode()))
                except UnicodeDecodeError:
                    return UNKNOWN
            return Const(node.value)
        if isinstance(node, ast.Name):
            if node.id in scope:
                return scope[node.id]
            if node.id in _BUILTINS:
                return Ref(node.id)
            return UNKNOWN
        if isinstance(node, ast.JoinedStr):
            text = Text.literal("")
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    text = text + Text.literal(part.value)
                elif isinstance(part, ast.FormattedValue):
                    text = text + self.text(self.expr(part.value, scope), "a formatted value",
                                            plain=part.conversion in (-1, ord("s")) and part.format_spec is None)
            return Str(text)
        if isinstance(node, ast.BinOp):
            return self.binop(node.op, self.expr(node.left, scope), self.expr(node.right, scope))
        if isinstance(node, (ast.List, ast.Tuple)):
            items = []
            for element in node.elts:
                if isinstance(element, ast.Starred):
                    inner = self.expr(element.value, scope)
                    if isinstance(inner, Seq):
                        items.extend(inner.items)
                        continue
                    return UNKNOWN
                items.append(self.expr(element, scope))
            return Seq(tuple(items))
        if isinstance(node, ast.Attribute):
            owner = self.expr(node.value, scope)
            if isinstance(owner, Ref):
                if owner.name == "sys" and node.attr == "executable":
                    return Str(Text.literal("python"))
                return Ref(f"{owner.name}.{node.attr}")
            if isinstance(owner, (Str, PathV, Handle, Alt, Reader)):
                return Bound(owner, node.attr)
            return UNKNOWN
        if isinstance(node, ast.Subscript):
            owner = self.expr(node.value, scope)
            key = self.expr(node.slice, scope)
            if isinstance(owner, Ref) and owner.name == "os.environ" and isinstance(key, Str):
                return self.environment(key, None)
            if isinstance(owner, Seq) and isinstance(key, Const) and isinstance(key.value, int):
                try:
                    return owner.items[key.value]
                except IndexError:
                    return UNKNOWN
            return UNKNOWN
        if isinstance(node, ast.Call):
            return self.call_(node, scope)
        if isinstance(node, ast.IfExp):
            test = self.truth(node.test, scope)
            if test is True:
                return self.expr(node.body, scope)
            if test is False:
                return self.expr(node.orelse, scope)
            self.possible += 1
            try:
                first, second = self.expr(node.body, scope), self.expr(node.orelse, scope)
            finally:
                self.possible -= 1
            return _alternatives([first, second])
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)) and len(node.generators) == 1 \
                and not node.generators[0].ifs and not node.generators[0].is_async:
            iterable = self.expr(node.generators[0].iter, scope)
            if isinstance(iterable, Seq) and len(iterable.items) <= _MAX_ITERATIONS:
                # [f(n) for n in ("a", "b")]: once per item, in its own scope.
                results = []
                for item in iterable.items:
                    inner = dict(scope)
                    self.assign(node.generators[0].target, item, inner)
                    results.append(self.expr(node.elt, inner))
                return Seq(tuple(results))
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left, right = self.expr(node.left, scope), self.expr(node.comparators[0], scope)
            same = _equal(left, right)
            if same is not None and isinstance(node.ops[0], (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)):
                return Const(same if isinstance(node.ops[0], (ast.Eq, ast.Is)) else not same)
            return UNKNOWN
        if isinstance(node, ast.BoolOp):
            values = [self.truth(v, scope) for v in node.values]
            if isinstance(node.op, ast.And):
                return Const(False) if False in values else Const(True) if all(v is True for v in values) else UNKNOWN
            return Const(True) if True in values else Const(False) if all(v is False for v in values) else UNKNOWN
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            value = self.truth(node.operand, scope)
            return UNKNOWN if value is None else Const(not value)
        if isinstance(node, (ast.Dict, ast.Set)):
            # A literal of constants ({"a": 1}): its text, as json= sends it.
            try:
                literal = ast.literal_eval(node)
            except (ValueError, SyntaxError, TypeError, RecursionError, MemoryError):
                literal = None
            if literal is not None:
                try:
                    return Str(Text.literal(json.dumps(literal)))
                except (TypeError, ValueError):
                    return Str(Text.literal(repr(literal)))
            if isinstance(node, ast.Dict) and all(isinstance(k, ast.Constant) and isinstance(k.value, str)
                                                  for k in node.keys):
                # Known keys, computed values ({"Authorization": f"Bearer {k}"}).
                return Obj(tuple((k.value, self.expr(v, scope)) for k, v in zip(node.keys, node.values)))
        if isinstance(node, ast.Lambda):
            return Func(node, scope)
        if isinstance(node, (ast.Await, ast.Starred)):
            return self.expr(node.value, scope)
        # Comprehensions, dicts, sets...: their calls still run.
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.possible += 1
                try:
                    self.expr(child, scope)
                finally:
                    self.possible -= 1
        return UNKNOWN

    def headers(self, value: object) -> tuple[tuple[Text, Text], ...]:
        """The headers a request sends: a dict or object of them, or the
        JSON text of a literal one."""
        if isinstance(value, Str) and value.text.known is not None:
            try:
                literal = json.loads(value.text.known)
            except ValueError:
                return ()
            return tuple((Text.literal(str(k)), Text.literal(str(v))) for k, v in literal.items()) \
                if isinstance(literal, dict) else ()
        if isinstance(value, Obj):
            return tuple((Text.literal(k), self.text(v, "a computed header")) for k, v in value.entries
                         if isinstance(k, str))
        return ()

    def text(self, value: object, origin: str, *, plain: bool = True) -> Text:
        if plain and isinstance(value, (Str, PathV)):
            return value.text
        if plain and isinstance(value, Const) and isinstance(value.value, (int, float)) \
                and not isinstance(value.value, bool):
            return Text.literal(str(value.value))
        return Text.opaque(TextKind.ANY, origin)

    def binop(self, op: ast.operator, left: object, right: object) -> object:
        if isinstance(left, Alt) or isinstance(right, Alt):
            return _alternatives([self.binop(op, a, b) for a in (left.items if isinstance(left, Alt) else (left,))
                                  for b in (right.items if isinstance(right, Alt) else (right,))])
        if isinstance(op, ast.Add) and isinstance(left, Str) and isinstance(right, Str):
            return Str(left.text + right.text)
        if isinstance(op, ast.Div) and isinstance(left, PathV):
            return PathV(self.join([left.text, self.text(right, "a path part")]))
        if isinstance(op, ast.Mod) and isinstance(left, Str):
            return Str(Text.opaque(TextKind.ANY, "a %-formatted string"))
        if isinstance(op, ast.Add) and isinstance(left, Seq) and isinstance(right, Seq):
            return Seq(left.items + right.items)
        if isinstance(op, (ast.BitOr, ast.Add)) and isinstance(left, Const) and isinstance(right, Const) and \
                isinstance(left.value, int) and isinstance(right.value, int):
            return Const(left.value | right.value if isinstance(op, ast.BitOr) else left.value + right.value)
        if isinstance(left, Str) or isinstance(right, Str):
            return Str(Text.opaque(TextKind.ANY, "a computed string"))
        return UNKNOWN

    def environment(self, key: Str, default: object) -> object:
        name = key.text.known
        value = self.call.env.get(name) if name is not None else None
        if value is not None and value.single is not None:
            return Str(value.single)
        if value is None and name is not None and default is not None:
            return Str(Text.opaque(TextKind.ANY, f"${name}")) if not isinstance(default, Str) else default
        return Str(Text.opaque(TextKind.ANY, f"${name or 'variable'}"))

    # Calls ---------------------------------------------------------------------------------------

    def call_(self, node: ast.Call, scope: dict) -> object:
        function = self.expr(node.func, scope)
        args = []
        for arg in node.args:
            if isinstance(arg, ast.Starred):
                inner = self.expr(arg.value, scope)
                args.extend(inner.items if isinstance(inner, Seq) else [UNKNOWN])
            else:
                args.append(self.expr(arg, scope))
        keywords = {k.arg: self.expr(k.value, scope) for k in node.keywords if k.arg is not None}
        if any(isinstance(v, Alt) for v in (*args, *keywords.values())):
            return self.call_each(function, args, keywords)
        return self.call_value(function, args, keywords)

    def call_each(self, function: object, args: list, keywords: dict) -> object:
        """A call with an argument that is one of several strings: once per
        combination, each possible."""
        names = list(keywords)
        choices = [v.items if isinstance(v, Alt) else (v,) for v in (*args, *keywords.values())]
        combos = list(itertools.islice(itertools.product(*choices), _MAX_ITERATIONS + 1))
        if len(combos) > _MAX_ITERATIONS:
            return self.call_value(function, [UNKNOWN if isinstance(a, Alt) else a for a in args],
                                   {k: UNKNOWN if isinstance(v, Alt) else v for k, v in keywords.items()})
        results = []
        self.possible += 1
        try:
            for combo in combos:
                results.append(self.call_value(function, list(combo[:len(args)]),
                                               dict(zip(names, combo[len(args):]))))
        finally:
            self.possible -= 1
        return _alternatives(results)

    def call_value(self, function: object, args: list, keywords: dict) -> object:
        if isinstance(function, Bound) and isinstance(function.owner, Alt):
            # p.unlink() where p is one of several paths.
            results = []
            self.possible += 1
            try:
                for owner in function.owner.items:
                    results.append(self.method(owner, function.name, args, keywords))
            finally:
                self.possible -= 1
            return _alternatives(results)
        if isinstance(function, Func):
            return self.invoke(function, args, keywords)
        if isinstance(function, Ref):
            return self.library(function.name, args, keywords)
        if isinstance(function, Bound):
            return self.method(function.owner, function.name, args, keywords)
        return UNKNOWN

    def invoke(self, function: Func, args: list, keywords: dict) -> object:
        node = function.node
        if node in self.calling or len(self.calling) >= _MAX_DEPTH:
            return UNKNOWN
        local = dict(function.scope)
        parameters = node.args
        names = [a.arg for a in parameters.posonlyargs + parameters.args]
        for index, name in enumerate(names):
            local[name] = args[index] if index < len(args) else keywords.get(name, UNKNOWN)
        for arg in parameters.kwonlyargs:
            local[arg.arg] = keywords.get(arg.arg, UNKNOWN)
        if parameters.vararg:
            local[parameters.vararg.arg] = Seq(tuple(args[len(names):]))
        if parameters.kwarg:
            local[parameters.kwarg.arg] = UNKNOWN
        self.calling.append(node)
        exited = self.exited
        try:
            if isinstance(node, ast.Lambda):
                return self.expr(node.body, local)
            self.block(node.body, local)
            return Const(None)
        except _Exit as exit_:
            if exit_.kind == "raise":
                raise
            return exit_.value if exit_.kind == "return" else UNKNOWN
        finally:
            self.calling.pop()
            self.exited = exited

    def arg(self, args: list, keywords: dict, index: int | None, *names: str) -> object:
        if index is not None and index < len(args):
            return args[index]
        for name in names:
            if name in keywords:
                return keywords[name]
        return None

    def library(self, name: str, args: list, keywords: dict) -> object:
        first = self.arg(args, keywords, 0, "path", "file", "src", "args", "cmd", "command", "name", "source")
        if name in ("subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
                    "subprocess.Popen"):
            return self.subprocess(first, keywords, shell=keywords.get("shell", Const(False)))
        if name in ("subprocess.getoutput", "subprocess.getstatusoutput", "os.system", "os.popen",
                    "asyncio.create_subprocess_shell", "commands.getoutput"):
            return self.subprocess(first, keywords, shell=Const(True))
        if name == "asyncio.create_subprocess_exec":
            return self.subprocess(Seq(tuple(args)), keywords, shell=Const(False))
        if name.startswith(("os.exec", "os.spawn", "os.posix_spawn")):
            return self.exec_family(name, args)
        if name in ("exec", "eval", "builtins.exec", "builtins.eval"):
            source = first
            if isinstance(source, (Str, Code)) and source.text.known is not None:
                self.python(source.text.known, "evaluated code")
            else:
                self.unavailable("code it evaluates (" + (self.text(source, "?").describe()
                                                         if isinstance(source, (Str, Code)) else "a computed value")
                                 + ")")
            return UNKNOWN
        if name in _HTTP or name in ("urllib.request.urlopen", "urllib.request.urlretrieve", "urllib.request.Request"):
            return self.http(name, args, keywords)
        if name in ("os.kill", "os.killpg"):
            # os.kill(pid, signal.SIGKILL): system.process-termination.
            sig = self.arg(args, keywords, 1, "sig", "signal")
            word = sig.name.rsplit(".", 1)[-1] if isinstance(sig, Ref) else \
                str(sig.value) if isinstance(sig, Const) and isinstance(sig.value, int) else None
            target = ProcessTarget(self.text(args[0] if args else UNKNOWN, "a process id"),
                                   Selection.GROUP if name == "os.killpg" else Selection.PID,
                                   (signal_name(word) if word is not None else None) or "UNKNOWN")
            self.effects.append(Effect(Action.SIGNAL, target, reach=self.reach))
            return UNKNOWN
        if name in ("compile", "builtins.compile"):
            return Code(first.text) if isinstance(first, Str) else UNKNOWN
        if name == "runpy.run_path":
            self.script(first)
            return UNKNOWN
        if name in ("runpy.run_module", "importlib.import_module", "__import__"):
            if name == "runpy.run_module":
                self.unavailable(f"the module {self.text(first, 'a module').describe()}")
            return UNKNOWN
        if name in ("os.path.join", "posixpath.join", "ntpath.join"):
            return Str(self.join([self.text(a, "a path part") for a in args]))
        if name in ("os.path.expanduser",) and isinstance(first, Str):
            known = first.text.known
            home = self.call.env.get("HOME") or self.call.env.get("USERPROFILE")
            if known is not None and known.startswith("~") and home is not None and home.single is not None:
                return Str(home.single + Text.literal(known[1:]))
            return first
        if name in ("os.path.abspath", "os.path.realpath", "os.path.normpath", "os.fspath", "str", "os.fsencode",
                    "os.fsdecode"):
            if isinstance(first, (Str, PathV)):
                return Str(first.text)
            return Str(Text.opaque(TextKind.ANY, "a computed string")) if name == "str" else UNKNOWN
        if name in ("os.getcwd", "pathlib.Path.cwd"):
            return (PathV if name.startswith("pathlib") else Str)(
                self.cwd if self.cwd is not None else Text.opaque(TextKind.ANY, "the current directory"))
        if name in ("pathlib.Path.home",):
            home = self.call.env.get("HOME") or self.call.env.get("USERPROFILE")
            return PathV(home.single if home is not None and home.single is not None else
                         Text.opaque(TextKind.ANY, "the home directory"))
        if name in ("pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "pathlib.WindowsPath"):
            if not args:
                return PathV(Text.literal("."))
            return PathV(self.join([self.text(a, "a path part") for a in args]))
        if name in ("os.environ.get", "os.getenv"):
            if isinstance(first, Str):
                return self.environment(first, self.arg(args, keywords, 1, "default"))
            return UNKNOWN
        if name in ("open", "io.open", "builtins.open", "codecs.open"):
            mode = self.arg(args, keywords, 1, "mode")
            return self.open(first, mode if mode is not None else Str(Text.literal("r")))
        if name == "os.open":
            if isinstance(first, (Str, PathV)):
                self.add(Action.READ, first.text)
                self.add(Action.WRITE, first.text, content=Value.opaque(TextKind.ANY, "data"),
                         clobbers=False)
            return UNKNOWN
        if name in ("os.remove", "os.unlink"):
            self.delete(first, recursive=False)
        elif name in ("os.rmdir", "os.removedirs"):
            self.delete(first, recursive=False)
        elif name == "shutil.rmtree":
            ignore = keywords.get("ignore_errors", self.arg(args, {}, 1))
            self.delete(first, recursive=True, force=isinstance(ignore, Const) and bool(ignore.value))
        elif name in ("os.mkdir", "os.makedirs"):
            if isinstance(first, (Str, PathV)):
                self.add(Action.CREATE, first.text, created=FileKind.DIRECTORY)
        elif name in ("shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree"):
            source, destination = first, self.arg(args, keywords, 1, "dst")
            tree = name == "shutil.copytree"
            if isinstance(source, (Str, PathV)):
                self.add(Action.READ, source.text, recursive=tree)
            if isinstance(destination, (Str, PathV)):
                self.add(Action.WRITE, destination.text, recursive=tree,
                         content=Value.opaque(TextKind.ANY, "copied data"))
            else:
                self.unknown_target("the copy destination")
        elif name in ("shutil.move", "os.rename", "os.replace", "os.renames"):
            self.move(first, self.arg(args, keywords, 1, "dst"))
        elif name in ("os.chmod", "os.chown", "shutil.chown", "os.lchmod", "os.lchown", "os.utime"):
            if isinstance(first, (Str, PathV)):
                mode = _mode(self.arg(args, keywords, 1, "mode")) if name in ("os.chmod", "os.lchmod") else None
                self.add(Action.CHANGE_METADATA, first.text, content=mode)
        elif name == "os.truncate":
            if isinstance(first, (Str, PathV)):
                size = self.arg(args, keywords, 1, "length")
                empty = isinstance(size, Const) and size.value == 0
                self.add(Action.WRITE, first.text, clobbers=False,
                         content=Value.literal("") if empty else Value.opaque(TextKind.ANY, "truncated data"))
        elif name in ("os.listdir", "os.scandir", "os.walk", "os.stat", "os.lstat", "os.access", "os.path.exists",
                      "os.path.isfile", "os.path.isdir", "os.path.getsize", "os.path.islink", "os.path.lexists"):
            target = first if first is not None else Str(Text.literal("."))
            if isinstance(target, (Str, PathV)):
                self.add(Action.LIST, target.text, recursive=name == "os.walk")
        elif name in ("glob.glob", "glob.iglob"):
            if isinstance(first, Str):
                self.add(Action.SEARCH, first.text, recursive=isinstance(keywords.get("recursive"), Const)
                         and bool(keywords["recursive"].value))
            return UNKNOWN
        elif name == "os.chdir":
            if isinstance(first, (Str, PathV)):
                self.cwd = self.path(first.text) if self.reach is Reach.CERTAIN else None
            else:
                self.cwd = None
        elif name in ("print", "len", "repr", "list", "tuple"):
            return Seq(tuple(args)) if name in ("list", "tuple") and args and isinstance(args[0], Seq) else UNKNOWN
        return UNKNOWN

    def method(self, owner: object, name: str, args: list, keywords: dict) -> object:
        if isinstance(owner, Reader):
            return self.content(owner.text) if name == "read" and not args else UNKNOWN
        if isinstance(owner, Handle):
            if name in ("write", "writelines"):
                data = args[0] if args else UNKNOWN
                if name == "writelines" and isinstance(data, Seq):
                    owner.written.extend(data.items)
                else:
                    owner.written.append(data)
            elif name == "close":
                self.close(owner)
            return UNKNOWN
        if isinstance(owner, PathV):
            first = args[0] if args else None
            if name in ("read_text", "read_bytes"):
                self.add(Action.READ, owner.text)
                return self.content(owner.text) if name == "read_text" else \
                    Str(Text.opaque(TextKind.ANY, f"content of {owner.text.describe()}"))
            if name in ("write_text", "write_bytes"):
                content = Value.of(first.text) if isinstance(first, Str) and name == "write_text" else \
                    Value.opaque(TextKind.ANY, "data")
                self.add(Action.WRITE, owner.text, content=content)
            elif name in ("unlink", "rmdir"):
                missing_ok = keywords.get("missing_ok", first if name == "unlink" else None)
                self.delete(owner, recursive=False, force=isinstance(missing_ok, Const) and bool(missing_ok.value))
            elif name == "mkdir":
                self.add(Action.CREATE, owner.text, created=FileKind.DIRECTORY)
            elif name == "touch":
                self.add(Action.CREATE, owner.text, created=FileKind.FILE)
            elif name in ("rename", "replace"):
                self.move(owner, first)
                return PathV(first.text) if isinstance(first, (Str, PathV)) else UNKNOWN
            elif name in ("chmod", "lchmod"):
                self.add(Action.CHANGE_METADATA, owner.text, content=_mode(self.arg(args, keywords, 0, "mode")))
            elif name in ("exists", "is_file", "is_dir", "stat", "lstat", "iterdir", "is_symlink", "owner"):
                self.add(Action.LIST, owner.text)
            elif name in ("glob", "rglob"):
                pattern = first.text if isinstance(first, Str) else Text.opaque(TextKind.ANY, "a pattern")
                self.add(Action.SEARCH, self.join([owner.text, pattern]), recursive=name == "rglob")
            elif name == "open":
                mode = self.arg(args, keywords, 0, "mode")
                return self.open(owner, mode if mode is not None else Str(Text.literal("r")))
            elif name in ("joinpath",):
                return PathV(self.join([owner.text, *(self.text(a, "a path part") for a in args)]))
            elif name in ("resolve", "absolute", "expanduser"):
                return owner
            return UNKNOWN
        if isinstance(owner, Str):
            if name == "format":
                return Str(Text.opaque(TextKind.ANY, "a formatted string"))
            if name == "join" and args and isinstance(args[0], Seq) and owner.text.known is not None:
                parts = [self.text(i, "an item") for i in args[0].items]
                out = Text.literal("")
                for index, part in enumerate(parts):
                    out = out + (owner.text if index else Text.literal("")) + part
                return Str(out)
            if name in ("strip", "lower", "upper", "encode", "decode") and owner.text.known is not None:
                value = owner.text.known
                return Str(Text.literal(getattr(value, name)() if name not in ("encode", "decode") else value))
            if name == "split" and owner.text.known is not None and not args:
                return Seq(tuple(Str(Text.literal(w)) for w in owner.text.known.split()))
            return Str(Text.opaque(TextKind.ANY, "a computed string"))
        return UNKNOWN

    # Effects -------------------------------------------------------------------------------------

    def http(self, name: str, args: list, keywords: dict) -> object:
        """requests/httpx calls and urllib.request: a network request to the URL,
        sending the body (data=, json=, files=, content=) when there is one."""
        index = 1 if name.endswith(".request") and name != "urllib.request.Request" else 0
        address = self.arg(args, keywords, index, "url")
        destination = self.text(address, "a computed URL")
        if name == "urllib.request.Request":
            return Str(destination)                  # its URL; urlopen sends it
        body_value = next((keywords[k] for k in ("data", "json", "files", "content") if k in keywords), None)
        if body_value is None and name == "urllib.request.urlopen" and len(args) > 1:
            body_value = args[1]
        body = None if body_value is None or isinstance(body_value, Const) and body_value.value is None else \
            self.text(body_value, "computed data")
        from ..commands.network import code_request
        files = (body_value.source,) if isinstance(body_value, Str) and body_value.source else ()
        self.effects.extend(code_request(self.call, destination, body, files=files, reach=self.reach,
                                         headers=self.headers(keywords.get("headers"))))
        if name == "urllib.request.urlretrieve":
            target = self.arg(args, keywords, 1, "filename")
            if target is not None and not (isinstance(target, Const) and target.value is None):
                self.add(Action.WRITE, self.text(target, "a computed path"),
                         content=Value.opaque(TextKind.ANY, f"data from {destination.describe()}"))
        return Str(Text.opaque(TextKind.ANY, "a response"))

    def content(self, text: Text) -> Str:
        """A file's text, as the evidence or an earlier write knows it:
        exec(open(f).read()) runs that code."""
        path = getattr(self.call.paths.target(self.path(text)), "path", None)
        data = self.call.fs.read(path) if isinstance(path, FsPath) else None
        if isinstance(data, Value) and data.single is not None and data.single.known is not None:
            return Str(data.single, text.describe())
        return Str(Text.opaque(TextKind.ANY, f"content of {text.describe()}"), text.describe())

    def unknown_target(self, what: str) -> None:
        self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.UNSUPPORTED_ARGUMENTS,
                                                                 f"{self.origin}: {what}"), reach=self.reach))

    def delete(self, value: object, *, recursive: bool, force: bool = False) -> None:
        text = value.text if isinstance(value, (Str, PathV)) else Text.opaque(TextKind.ANY, "a computed path")
        self.add(Action.DELETE, text, recursive=recursive, force=force)

    def move(self, source: object, destination: object) -> None:
        if isinstance(source, (Str, PathV)):
            self.add(Action.DELETE, source.text, recursive=True, force=True)
        text = destination.text if isinstance(destination, (Str, PathV)) else \
            Text.opaque(TextKind.ANY, "a computed path")
        self.add(Action.WRITE, text, recursive=None, content=Value.opaque(TextKind.ANY, "moved data"))

    def open(self, path: object, mode: object) -> object:
        if not isinstance(path, (Str, PathV)):
            if isinstance(path, Const) and isinstance(path.value, int):
                return UNKNOWN                     # a file descriptor
            path = Str(Text.opaque(TextKind.ANY, "a computed path"))
        text = path.text
        known = mode.text.known if isinstance(mode, Str) else None
        if known is None:
            # A mode that is not known: it may read, and it may write.
            self.add(Action.READ, text)
            self.effects.append(Effect(Action.WRITE, self.call.paths.target(self.path(text)),
                                       Value.opaque(TextKind.ANY, "data"), reach=Reach.POSSIBLE, clobbers=False))
            return UNKNOWN
        letters = known.replace("b", "").replace("t", "")
        if "r" in letters or "+" in letters:
            self.add(Action.READ, text)
        if "r" in letters and "+" not in letters:
            return Reader(text)
        kind = "r+" if "r" in letters else "w" if "w" in letters else "a" if "a" in letters else "x"
        handle = Handle(text, kind, reach=self.reach)
        self.handles.append(handle)
        return handle

    def close(self, handle: Handle) -> None:
        if handle.closed:
            return
        handle.closed = True
        parts = [self.text(v, "data written") if isinstance(v, (Str, Const)) else
                 Text.opaque(TextKind.ANY, "data written") for v in handle.written]
        content_text = Text.literal("")
        for part in parts:
            content_text = content_text + part
        content = Value.of(content_text)
        target = self.call.paths.target(self.path(handle.text))
        reach = handle.reach if handle.reach is Reach.POSSIBLE else self.reach
        if handle.mode == "a":
            self.effects.append(Effect(Action.APPEND, target, content, reach=reach))
        elif handle.mode == "x":
            self.effects.append(Effect(Action.WRITE, target, content, reach=reach, clobbers=False))
        elif handle.mode == "r+":
            self.effects.append(Effect(Action.WRITE, target, Value.opaque(TextKind.ANY, "updated data"),
                                       reach=reach, clobbers=False))
        else:
            self.effects.append(Effect(Action.WRITE, target, content, reach=reach))

    def close_all(self) -> None:
        for handle in self.handles:
            self.close(handle)

    def python(self, source: str, what: str) -> None:
        if self.depth >= _MAX_DEPTH:
            self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.BUDGET_EXCEEDED,
                                                                     f"{self.origin}: {what}"), reach=self.reach))
            return
        inner = PythonAnalysis(self.call, origin=self.origin, depth=self.depth + 1)
        inner.cwd = self.cwd
        inner.possible = 1 if self.reach is Reach.POSSIBLE else 0
        if not inner.run(source):
            return
        self.effects.extend(inner.effects)
        self.runs.extend(inner.runs)

    def script(self, value: object) -> None:
        """runpy.run_path(FILE): the file's Python, when its content is known."""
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
        self.python(source, f"the script {value.text.describe()}")

    def subprocess(self, command: object, keywords: dict, *, shell: object) -> object:
        if isinstance(shell, Const):
            uses_shell = bool(shell.value)
        else:
            uses_shell = None
        stdin = keywords.get("input")
        stdin_value = Value.of(stdin.text) if isinstance(stdin, Str) else None
        directory = keywords.get("cwd")
        folder = directory.text if isinstance(directory, (Str, PathV)) else None
        if directory is not None and folder is None and not (isinstance(directory, Const) and directory.value is None):
            folder = Text.opaque(TextKind.ANY, "a computed directory")
        if folder is None and self.cwd is not self.call.cwd:
            folder = self.cwd if self.cwd is not None else Text.opaque(TextKind.ANY, "the directory after os.chdir")
        elif folder is not None:
            folder = self.path(folder)
        certain = self.reach is Reach.CERTAIN
        if uses_shell is None:
            self.unresolved("a command whose shell= is computed")
            return UNKNOWN
        if uses_shell:
            code = command.text if isinstance(command, Str) else command.items[0].text \
                if isinstance(command, Seq) and command.items and isinstance(command.items[0], Str) else None
            if code is None or code.known is None:
                self.unresolved(f"the shell command {code.describe() if code is not None else '(computed)'}")
                return UNKNOWN
            self.runs.append(self.shell_run(code.known, folder, stdin_value, certain))
            return UNKNOWN
        words = [command] if isinstance(command, (Str, PathV)) else list(command.items) \
            if isinstance(command, Seq) else None
        if not words:
            if words is None:
                self.unresolved("a command built at run time")
            return UNKNOWN
        if self.windows and len(words) == 1 and isinstance(words[0], Str) and words[0].text.known is not None:
            # A Windows command line: the program parses it itself, like cmd would.
            self.runs.append(self.shell_run(words[0].text.known, folder, stdin_value, certain))
            return UNKNOWN
        args = [Arg(w.text) if isinstance(w, (Str, PathV)) else Arg(Text.opaque(TextKind.ANY, "an argument"))
                for w in words]
        executable = keywords.get("executable")
        if executable is not None and not (isinstance(executable, Const) and executable.value is None):
            # executable= is the program that runs; the list's first word is only its argv[0].
            args[0] = Arg(executable.text) if isinstance(executable, (Str, PathV)) else \
                Arg(Text.opaque(TextKind.ANY, "a computed program"))
        if args[0].known is None:
            self.unresolved(f"the program {args[0].describe()}")
            return UNKNOWN
        if self.windows:
            line = " ".join(_quote_windows(a.known) if a.known is not None else "%UNKNOWN%" for a in args)
            self.runs.append(self.shell_run(line, folder, stdin_value, certain))
            return UNKNOWN
        run = argv_run(tuple(args), stdin=stdin_value, directory=folder)
        self.runs.append(CodeRun(run.code, run.stdin, certain, run.language, run.positional, run.env))
        return UNKNOWN

    def shell_run(self, code: str, folder: Text | None, stdin: Value | None, certain: bool) -> CodeRun:
        if folder is None:
            return CodeRun(code, stdin, certain)
        if self.windows:
            known = folder.known
            if known is None:
                return CodeRun(f'cd /d "%PYDIR%" && {code}', stdin, certain)
            return CodeRun(f'cd /d "{known}" && {code}', stdin, certain)
        return CodeRun('cd -- "$1" || exit 1; eval "$2"', stdin, certain, "bash",
                       (Value.of(folder), Value.literal(code)))

    def exec_family(self, name: str, args: list) -> object:
        base = name.split(".")[-1]
        if base.startswith("spawn"):
            args = args[1:]                         # the mode (os.P_WAIT)
        if not args:
            return UNKNOWN
        program = args[0]
        rest = args[1:]
        if base.endswith(("v", "ve", "vp", "vpe")) or "posix_spawn" in base:
            argv = rest[0] if rest else Seq(())
            words = list(argv.items[1:]) if isinstance(argv, Seq) else None
        else:
            words = rest[1:] if base.endswith(("l", "lp")) else rest[1:-1]
        if words is None:
            self.unresolved("a program's arguments built at run time")
            return UNKNOWN
        return self.subprocess(Seq((program, *words)), {}, shell=Const(False))


def read_source(call: Invocation, target: object) -> str | None:
    path = getattr(target, "path", None)
    if not isinstance(path, FsPath):
        return None
    content = call.fs.read(path)
    if isinstance(content, Value) and content.known is not None and len(content.known) == 1:
        return content.known[0]
    return None


def _prefix(text: Text) -> str:
    out = []
    for segment in text.segments:
        if not isinstance(segment, str):
            break
        out.append(segment)
    return "".join(out)


def _equal(left: object, right: object) -> bool | None:
    if isinstance(left, Str) and isinstance(right, Str):
        a, b = left.text.known, right.text.known
        return None if a is None or b is None else a == b
    if isinstance(left, Const) and isinstance(right, Const):
        return left.value == right.value
    if isinstance(left, Const) and left.value is None and isinstance(right, (Str, Seq, PathV)):
        return False
    return None


def _quote_windows(word: str) -> str:
    return f'"{word}"' if not word or any(c in word for c in ' \t&|<>^"') else word


def _mode(value: object) -> Value | None:
    """A permission mode argument as chmod writes it: 0o777 is "777"."""
    if isinstance(value, Const) and isinstance(value.value, int) and not isinstance(value.value, bool):
        return Value.literal(format(value.value, "o"))
    if isinstance(value, Str) and value.text.known is not None:
        return Value.literal(value.text.known)
    return None
