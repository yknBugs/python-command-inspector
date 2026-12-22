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

What is not modeled is reported, never passed over: a module neither modeled
nor on the policy's safe list (``code.python_safe_modules``), or a function of
a modeled module that nothing models, is execution.unknown-name (once each);
what is chosen at run time (``getattr``/``__import__`` with a computed name,
``ctypes``, ``pickle``, a function handed to code that is not followed) is
execution.unresolved. The same lookups with known names, classes, ``map``,
``functools.partial``, threads and callbacks are followed.

Values are followed through assignments, f-strings, ``+``, ``os.path.join``,
``Path / name``, ``os.environ``, ``sys.executable``; anything else is an
unknown part of the text. Effects in a branch, a loop, an ``except`` or after
a ``return`` that may happen are possible. A function's body runs where it is
called, with its arguments; one that is never called does nothing.
"""
from __future__ import annotations

import ast
import builtins
import dataclasses
import itertools
import json
from dataclasses import dataclass, field

from ..commands.base import CodeRun, Invocation, argv_run
from ..core.effects import Action, Effect, Reach
from ..core.evidence import FileKind
from ..core.paths import FsPath, PathStyle
from ..core.processes import signal_name
from ..core.targets import ProcessTarget, Selection, UnknownReason, UnknownTarget
from ..core.text import Arg, Opaque, Text, TextKind
from ..core.values import Value, concat, split_empty
from ..core.coverage import Coverage, describe, grouped

# A value with more string alternatives than this is unknown (_alternatives).
_ALTERNATIVES = 16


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
class Inherited:
    """``{**os.environ, "HOME": "/srv"}``, ``dict(os.environ, HOME="/srv")``:
    the caller's environment with ``entries`` changed."""
    entries: tuple          # (key, value) pairs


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
    if UNKNOWN in flat and any(isinstance(v, (Str, PathV)) for v in flat):
        # Unknown on one path, a string on another (p = argv[2]; if not p: p = "/etc/hosts"): the
        # strings stay, each possible, with an unknown string for the rest.
        flat = [Str(Text.opaque(TextKind.ANY, "a computed value")) if v is UNKNOWN else v for v in flat]
    if all(isinstance(v, (Str, PathV)) for v in flat) and len(flat) <= _ALTERNATIVES:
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
class Prop:
    """``property(fget, fset, fdel)`` (``@property``, ``@x.setter``): reading
    the attribute of an instance calls ``fget``, assigning calls ``fset``,
    ``del`` calls ``fdel``."""
    fget: object = None
    fset: object = None
    fdel: object = None


_PROPERTIES = frozenset({"property", "functools.cached_property"})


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


@dataclass(frozen=True)
class Partial:
    """functools.partial(f, *args, **keywords)."""
    function: object
    args: tuple
    keywords: tuple


@dataclass(eq=False)
class Dyn:
    """A namespace as a dict: ``globals()``, ``vars(os)``, ``os.__dict__``.
    ``owner``: the scope dict, a Ref (a module) or an Inst."""
    owner: object
    what: str


@dataclass(eq=False)
class Cls:
    """A class the code defines: its own names (methods, attributes) and
    bases; ``unknown_base``: a base that is not a class defined here, whose
    code may call the methods."""
    name: str
    names: dict
    bases: tuple
    unknown_base: bool


@dataclass(eq=False)
class Inst:
    """An instance of a Cls; ``attrs`` holds what is assigned to it."""
    cls: Cls
    attrs: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Super:
    """super() in a method of ``cls``, for ``instance``."""
    cls: Cls
    instance: object


@dataclass(frozen=True)
class Typed:
    """What a function the policy lists returns: a value of the type
    ``label`` (code.<language>_functions); what is done with it is looked
    up as ``label.name``."""
    label: str


@dataclass(frozen=True)
class Flags:
    """os.O_* flags or-ed together: their names."""
    names: frozenset


class Unknown:
    def __repr__(self) -> str:
        return "Unknown"


UNKNOWN = Unknown()


class _Exit(Exception):
    """return, raise, break, continue: the rest of the block does not run."""
    def __init__(self, kind: str, value: object = None):
        self.kind, self.value = kind, value


class _OutOfSteps(Exception):
    """The analysis ran more statements than its budget: it stops there."""


#: A name no branch has (merge).
_ABSENT = object()


_HTTP = {f"{module}.{verb}" for module in ("requests", "httpx")
         for verb in ("get", "post", "put", "patch", "delete", "head", "options", "request", "stream")}

#: Builtins with no effect this analysis reports, that call nothing they are given.
_SAFE_BUILTINS = frozenset({
    "abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes", "callable", "chr", "classmethod",
    "complex", "dict", "dir", "divmod", "enumerate", "float", "format", "frozenset", "hasattr", "hash", "hex", "id",
    "input", "int", "isinstance", "issubclass", "iter", "len", "list", "memoryview", "next", "object", "oct",
    "ord", "pow", "print", "property", "range", "repr", "reversed", "round", "set", "slice", "staticmethod",
    "str", "sum", "tuple", "type", "zip", "aiter", "anext", "exit", "quit", "NotImplemented", "Ellipsis",
    "BaseException", "Exception", "StopIteration", "StopAsyncIteration", "GeneratorExit", "KeyboardInterrupt",
    "SystemExit", "ArithmeticError", "AssertionError", "AttributeError", "EOFError", "ImportError",
    "LookupError", "IndexError", "KeyError", "NameError", "OSError", "IOError", "RuntimeError", "TypeError",
    "ValueError", "ZeroDivisionError", "FileNotFoundError", "FileExistsError", "PermissionError",
    "NotImplementedError", "TimeoutError", "UnicodeError", "UnicodeDecodeError", "UnicodeEncodeError",
    "Warning", "UserWarning", "DeprecationWarning", "RuntimeWarning", "ConnectionError", "RecursionError",
    "OverflowError", "IsADirectoryError", "NotADirectoryError", "BrokenPipeError", "ChildProcessError",
    "ProcessLookupError", "InterruptedError", "BlockingIOError", "BufferError", "MemoryError",
    "ModuleNotFoundError", "SyntaxError", "SystemError", "ExceptionGroup", "BaseExceptionGroup"})
#: Builtins modeled below (they run code, look names up at run time, or call what they are given).
_MODELED_BUILTINS = frozenset({"open", "exec", "eval", "compile", "__import__", "getattr", "setattr", "delattr",
                               "vars", "globals", "locals", "map", "filter", "sorted", "min", "max", "breakpoint",
                               "super", "help"})
#: Callables that never call a function they are given: passing one to them is not an escape.
_NON_CALLING = frozenset({"print", "len", "str", "repr", "isinstance", "issubclass", "id", "type", "hash", "bool",
                          "callable", "hasattr", "getattr", "list", "tuple", "set", "frozenset", "dict", "dir"})
#: Modules this file models: a function of one that is neither handled in library() nor safe
#: (_SAFE_CALLS, _SAFE_PREFIXES) is execution.unknown-name. Others are judged where imported.
_MODELED_MODULES = frozenset({
    "os", "os.path", "posixpath", "ntpath", "sys", "subprocess", "shutil", "pathlib", "io", "codecs", "glob",
    "builtins", "requests", "httpx", "urllib", "urllib.request", "asyncio", "runpy", "importlib", "signal", "pty",
    "threading", "multiprocessing", "atexit", "logging", "commands", "timeit", "tempfile"})
_SAFE_CALLS = frozenset({
    "os.getcwdb", "os.getpid", "os.getppid", "os.getuid", "os.geteuid", "os.getgid", "os.getegid",
    "os.getgroups", "os.getlogin", "os.cpu_count", "os.process_cpu_count", "os.urandom", "os.get_terminal_size",
    "os.strerror", "os.uname", "os.times", "os.isatty", "os.get_exec_path", "os.getloadavg", "os.umask",
    "os.device_encoding", "os.sched_getaffinity", "os.environ.copy", "os.environ.items", "os.environ.keys",
    "os.environ.values", "os.terminal_size", "os.get_blocking",
    "sys.exit", "sys.getsizeof", "sys.getrecursionlimit", "sys.setrecursionlimit", "sys.getdefaultencoding",
    "sys.getfilesystemencoding", "sys.intern", "sys.exc_info", "sys.exception", "sys.getrefcount",
    "sys.is_finalizing",
    "subprocess.CalledProcessError", "subprocess.TimeoutExpired", "subprocess.CompletedProcess",
    "subprocess.SubprocessError", "subprocess.list2cmdline",
    "shutil.which", "shutil.disk_usage", "shutil.get_terminal_size", "shutil.copyfileobj", "shutil.ignore_patterns",
    "shutil.get_archive_formats", "shutil.get_unpack_formats",
    "pathlib.PurePosixPath", "pathlib.PureWindowsPath",
    "io.StringIO", "io.BytesIO", "io.TextIOWrapper", "io.BufferedReader", "io.BufferedWriter",
    "codecs.encode", "codecs.decode", "codecs.lookup", "codecs.getreader", "codecs.getwriter",
    "codecs.getencoder", "codecs.getdecoder", "codecs.iterencode", "codecs.iterdecode",
    "asyncio.run", "asyncio.sleep", "asyncio.gather", "asyncio.wait", "asyncio.wait_for", "asyncio.create_task",
    "asyncio.get_event_loop", "asyncio.new_event_loop", "asyncio.set_event_loop", "asyncio.get_running_loop",
    "asyncio.Queue", "asyncio.Event", "asyncio.Lock", "asyncio.Semaphore", "asyncio.as_completed",
    "asyncio.shield", "asyncio.iscoroutine", "asyncio.iscoroutinefunction", "asyncio.timeout",
    "asyncio.TimeoutError", "asyncio.CancelledError", "asyncio.ensure_future", "asyncio.Future",
    "signal.alarm", "signal.pause", "signal.getsignal", "signal.Signals", "signal.raise_signal",
    "signal.setitimer", "signal.siginterrupt", "signal.strsignal", "signal.valid_signals",
    "threading.Lock", "threading.RLock", "threading.Event", "threading.Semaphore", "threading.BoundedSemaphore",
    "threading.Condition", "threading.Barrier", "threading.current_thread", "threading.main_thread",
    "threading.get_ident", "threading.get_native_id", "threading.active_count", "threading.enumerate",
    "threading.local",
    "multiprocessing.cpu_count", "multiprocessing.Queue", "multiprocessing.Lock", "multiprocessing.Event",
    "multiprocessing.Manager", "multiprocessing.current_process", "multiprocessing.freeze_support",
    "multiprocessing.set_start_method", "multiprocessing.get_context", "multiprocessing.Pool",
    "multiprocessing.Value", "multiprocessing.Array",
    "atexit.unregister",
    "requests.exceptions.RequestException", "requests.exceptions.HTTPError", "requests.exceptions.Timeout",
    "requests.exceptions.ConnectionError", "requests.RequestException", "requests.HTTPError",
    "importlib.invalidate_caches", "importlib.reload",
    "timeit.default_timer",
    "tempfile.gettempdir", "tempfile.gettempdirb", "tempfile.gettempprefix", "tempfile.gettempprefixb",
    "tempfile.mktemp",             # only a name: nothing is created
})
_SAFE_PREFIXES = ("os.path.", "posixpath.", "ntpath.", "sys.stdout.", "sys.stderr.", "sys.stdin.", "sys.path.",
                  "requests.exceptions.", "httpx.HTTPError", "httpx.TimeoutException")
#: Modules that load or run code at run time: their use is execution.unresolved.
_DYNAMIC_MODULES = frozenset({"ctypes", "cffi", "pickle", "cPickle", "_pickle", "marshal", "shelve", "dill",
                              "cloudpickle", "code", "codeop", "importlib.util", "importlib.machinery", "zipimport",
                              "imp", "pkgutil", "_ctypes", "_posixsubprocess", "_winapi", "nt", "posix"})
#: Attributes that reach code objects, frames and namespaces (().__class__.__subclasses__()).
_INTROSPECTION = frozenset({"__globals__", "__subclasses__", "__builtins__", "__code__", "__closure__",
                            "__getattribute__", "__reduce__", "__reduce_ex__", "f_globals", "f_locals",
                            "f_builtins", "gi_frame", "tb_frame", "__loader__"})
#: os.open flags that write.
_WRITE_FLAGS = frozenset({"O_WRONLY", "O_RDWR", "O_APPEND", "O_CREAT", "O_TRUNC", "O_EXCL"})
#: tempfile's creating functions: the positions of their dir and suffix arguments (prefix follows suffix).
_TEMPFILE = {"tempfile.mkstemp": (2, 0), "tempfile.mkdtemp": (2, 0), "tempfile.TemporaryDirectory": (2, 0),
             "tempfile.NamedTemporaryFile": (6, 4), "tempfile.TemporaryFile": (6, 4),
             "tempfile.SpooledTemporaryFile": (7, 5)}
_NOT_MODELED = object()
_ALL_BUILTINS = frozenset(name for name in dir(builtins) if not name.startswith("_") or name == "__build_class__")


class PythonAnalysis:
    """Effects and child commands of one piece of Python code."""

    LANGUAGE = "python"          # whose safe list the policy gives (code.<language>_safe_modules)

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
        self.returns: list[list[object]] = []          # per call being run: the values its returns gave
        self.printed: list[Text] = []                  # what print() and sys.stdout.write show, in order
        self.child_env: tuple[tuple[str, Value], ...] | None = None   # env= of the subprocess call being run
        self.child_overrides: tuple[tuple[str, Value], ...] = ()      # env={**os.environ, ...}: the changes
        self.module_scope: dict | None = None         # the top-level scope: where "global x" assigns
        self.exited_in_branch = False
        self.scope: dict | None = None    # the scope of the call being analyzed
        # The fail-safe contract: what is neither modeled nor safe is reported, once each.
        self.reported: set[str] = set()
        self.modules: set[str] = set()    # names bound to modules: a module passed around escapes
        self.stars: list[str] = []        # from M import *: names not found may be M's
        self.methods: list[tuple[Cls, object]] = []   # (class, instance) of the methods running: super()
        self.instantiated: set[int] = set()
        self.escaped: set[int] = set()
        self.environ: dict[str, Text] = {}             # os.environ changes: what child processes get
        self.statements = 0                            # statements run, against limits.code_statements
        self.package: str | None = None                # the script's package: relative imports resolve in it
        self.coverage = Coverage()                     # the nodes processed: execution.unresolved-syntax
        self.entered: set[int] = set()                 # functions whose body ran: others are not gaps
        self.hooks: list[Func] = []                    # functions the language may call (code.python_hooks)
        self.running = 0                               # run() calls under way: hooks run at the outermost's end
        self.with_objects: list = []                    # JavaScript with (o) { ... }: o, innermost last
        self.disposing: list[list] = []                 # JavaScript using: per block, (value, await) to dispose
        self.raise_points: list[tuple[dict, list]] = []  # JavaScript try bodies: (scope, states a throw may leave)
        tools = getattr(call.paths, "code_policy", None)
        if tools is None:
            from ..policy import DEFAULT_POLICY
            self.code = DEFAULT_POLICY.code
        else:
            self.code = tools()
        self.safe_module = lambda module: self.code.safe_module(self.LANGUAGE, module)

    # Entry points ------------------------------------------------------------------------------

    def run(self, source: str, scope: dict | None = None, *, file: Text | None = None) -> bool:
        """Analyze ``source``; False when it is not valid Python (nothing runs).
        ``file``: the script's path, which ``__file__`` holds (code from
        ``-c`` or the input has none)."""
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return False
        if _larger_than(tree, self.call.limits.source_nodes):
            self.too_large(f"syntax tree exceeds {self.call.limits.source_nodes} nodes")
            return True
        if scope is None:
            scope = {"__name__": Str(Text.literal("__main__"))}
            if self.module_scope is None:
                self.module_scope = scope
            if file is not None:
                scope["__file__"] = Str(file)
                self.package = self.package_of(file)
        self.running += 1
        try:
            self.guarded(lambda: self.block(tree.body, scope))
        finally:
            self.running -= 1
        if not self.running:
            self.guarded(self.run_hooks)
        self.close_all()
        self.report_gaps(tree)
        return True

    def guarded(self, work) -> None:  # type: ignore[no-untyped-def]
        """Run ``work``, stopping as the code does at exit, at the statement
        budget, or when nested too deeply."""
        if self.coverage.stopped:
            return
        try:
            work()
        except _Exit:
            pass
        except _OutOfSteps:
            self.out_of_statements()
        except RecursionError:
            self.unavailable("code nested too deeply")
            self.coverage.stopped = True

    # Hooks: functions the language calls ----------------------------------------------------------

    def node_key(self, node) -> object:  # type: ignore[no-untyped-def]
        return id(node)

    def define(self, name: str, function: Func) -> None:
        """A function the code defines, named ``name``: if the language itself
        may call it (code.<language>_hooks), it is kept for run_hooks."""
        if self.code.hook(self.LANGUAGE, name):
            self.hooks.append(function)

    def run_hooks(self) -> None:
        """Each hook the analysis did not see run runs once, possibly, with
        unknown arguments: __init_subclass__ when a subclass is defined, a
        setter when a property is assigned. Hooks they define run too."""
        done = 0
        while done < len(self.hooks):
            function = self.hooks[done]
            done += 1
            if self.node_key(function.node) in self.entered:
                continue
            self.possible += 1
            try:
                self.call_value(function, [UNKNOWN] * _arity(function), {})
            except _Exit:
                pass
            finally:
                self.possible -= 1

    # Coverage: syntax nothing processed ------------------------------------------------------------

    def report_gaps(self, tree: ast.AST) -> None:
        """Statements and expressions of ``tree`` the analysis neither ran nor
        found unreachable (core/coverage.py), one finding per kind."""
        if self.coverage.stopped:
            return
        gaps = self.coverage.gaps(tree, self.coverage_children, _relevant_node)
        for what, nodes in grouped(gaps, lambda n: type(n).__name__):
            self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.UNRESOLVED_SYNTAX,
                f"{self.origin}: " + describe(f"Python {what}", f"at line {getattr(nodes[0], 'lineno', '?')}",
                                              len(nodes))), reach=Reach.POSSIBLE))

    def coverage_children(self, node: ast.AST) -> list:
        """A function's body is looked at only if it ran: one nothing calls does not run."""
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and id(node) not in self.entered:
            body = node.body if isinstance(node.body, list) else [node.body]
            return [c for c in ast.iter_child_nodes(node) if c not in body]
        return list(ast.iter_child_nodes(node))

    def skip(self, nodes) -> None:          # type: ignore[no-untyped-def]
        self.coverage.skip(nodes)

    def package_of(self, file: Text) -> str | None:
        """The package a script belongs to: the folders above it, as far up as
        each holds an __init__.py the evidence shows. None for a loose script."""
        path = getattr(self.call.paths.target(file), "path", None)
        if not isinstance(path, FsPath) or path.is_root:
            return None
        folder, names = path.parent, []
        while not folder.is_root and len(names) < self.call.limits.depth * 4:
            info = self.call.fs.stat(folder.child("__init__.py"))
            name = folder.name.known if folder.name is not None else None
            if getattr(info, "kind", None) is not FileKind.FILE or name is None or not name.isidentifier():
                break
            names.insert(0, name)
            folder = folder.parent
        return ".".join(names) or None

    def absolute_module(self, level: int, module: str | None) -> str | None:
        """``from ..x import y`` in package a.b.c is a.x; None past the top or
        outside a known package."""
        if self.package is None:
            return None
        parts = self.package.split(".")
        if level > len(parts):
            return None
        base = parts[:len(parts) - level + 1]
        return ".".join(base + ([module] if module else [])) or None

    @property
    def reach(self) -> Reach:
        return Reach.POSSIBLE if self.possible or self.exited else Reach.CERTAIN

    def missing(self, value: object) -> bool:
        """Whether a file the code reads is certainly missing: the evidence
        shows no file there and the code has not written one (a copy from
        it fails, as cp's does). Nothing else follows from it."""
        if not isinstance(value, (Str, PathV)) or value.text.known is None:
            return False
        target = self.call.paths.target(self.path(value.text))
        path = getattr(target, "path", None)
        if not isinstance(path, FsPath):
            return False
        for effect in self.effects:
            if effect.action in (Action.WRITE, Action.APPEND, Action.CREATE, Action.UNKNOWN) and (
                    getattr(effect.target, "path", None) == path or not isinstance(
                        getattr(effect.target, "path", None), FsPath)):
                return False             # written here, or somewhere not known: it may exist
        for handle in self.handles:      # opened for writing here: created now, written when closed
            opened = getattr(self.call.paths.target(self.path(handle.text)), "path", None)
            if opened == path or not isinstance(opened, FsPath):
                return False
        info = self.call.fs.stat(path)
        return getattr(info, "kind", None) is FileKind.MISSING

    def add(self, action: Action, text: Text, **fields) -> None:
        self.effects.append(Effect(action, self.call.paths.target(self.path(text)), reach=self.reach, **fields))
        for empty in _empty_pieces(text, self.call.limits):
            # An unknown piece may be empty: X + "/" may be "/". A whole unknown path stays unresolved.
            self.effects.append(Effect(action, self.call.paths.target(self.path(empty)), reach=Reach.POSSIBLE,
                                       **fields))

    def too_large(self, what: str) -> None:
        """Code past a source budget: nothing of it is read, as a shell's own source is not."""
        self.coverage.stopped = True
        self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.BUDGET_EXCEEDED,
                                                                 f"{self.origin}: {what}"), reach=self.reach))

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
                # join("", "b") is "b": no separator after an empty part.
                needs = not (tail is not None and (tail == "" or tail.endswith(("/", "\\"))))
                out = out + Text.literal(sep) + part if needs else out + part
        return out if out is not None else Text.literal("")

    # Statements ----------------------------------------------------------------------------------

    def block(self, body: list[ast.stmt], scope: dict) -> None:
        for index, statement in enumerate(body):
            try:
                self.statement(statement, scope)
            except _Exit as exit_:
                # After return, raise, break: does not run; nor the rest of a statement whose call raised.
                self.skip(body[index + 1:] if exit_.kind != "raise" or isinstance(statement, ast.Raise)
                          else body[index:])
                raise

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
            first = branches[0].get(name, _ABSENT)
            if first is not _ABSENT and all(b.get(name, _ABSENT) is first for b in branches[1:]):
                scope[name] = first             # the same value on every branch (a copied global)
                continue
            values = [b.get(name, UNKNOWN) for b in branches]
            scope[name] = _alternatives(values)

    def step(self) -> None:
        """One more statement run: calls are followed into their bodies, so one
        line may run many times. Past code_statements the analysis stops."""
        self.statements += 1
        if self.statements > self.call.limits.code_statements:
            raise _OutOfSteps()

    def out_of_statements(self) -> None:
        self.coverage.stopped = True
        self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
            UnknownReason.BUDGET_EXCEEDED, f"{self.origin}: more than {self.call.limits.code_statements} statements run"),
            reach=Reach.POSSIBLE))

    def statement(self, node: ast.stmt, scope: dict) -> None:
        self.step()
        self.coverage.visit(node)
        if isinstance(node, ast.Expr):
            self.expr(node.value, scope)
        elif isinstance(node, ast.Assign):
            value = self.expr(node.value, scope)
            for target in node.targets:
                self.assign(target, value, scope)
        elif isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self.assign(node.target, self.expr(node.value, scope), scope)
            else:
                self.coverage.visit(node.target)     # x: int names x, binds nothing
            self.possible += 1                       # evaluated at once in a module or class, before 3.14
            try:
                self.expr(node.annotation, scope)
            finally:
                self.possible -= 1
        elif isinstance(node, ast.AugAssign):
            current = self.expr(node.target, scope) if isinstance(node.target, ast.Name) else UNKNOWN
            value = self.expr(node.value, scope)
            self.assign(node.target, self.binop(node.op, current, value), scope)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decorators = [self.expr(decorator, scope) for decorator in node.decorator_list]
            self.signature(node, scope)
            function = Func(node, scope)
            self.define(node.name, function)
            scope[node.name] = self.decorated(function, decorators)
        elif isinstance(node, ast.ClassDef):
            bases = [self.expr(base, scope) for base in node.bases]
            for keyword in node.keywords:
                self.expr(keyword.value, scope)
            body_scope = dict(scope)
            self.block([s for s in node.body], body_scope)
            names = {k: v for k, v in body_scope.items() if k not in scope or scope[k] is not v}
            known = tuple(b for b in bases if isinstance(b, Cls))
            unknown_base = any(not isinstance(b, Cls) and not (isinstance(b, Ref) and self.safe_call(b.name))
                               for b in bases)
            cls = Cls(node.name, names, known, unknown_base)
            scope[node.name] = cls
            decorated = self.decorated(cls, [self.expr(d, scope) for d in node.decorator_list])
            if decorated is not cls:
                scope[node.name] = decorated
            if unknown_base:
                # A base the analysis does not follow may call any method (a framework's handlers).
                for member in names.values():
                    if isinstance(member, Func):
                        self.possible += 1
                        try:
                            self.method_call(cls, Inst(cls), member,
                                             [UNKNOWN] * max(_arity(member) - 1, 0), {})
                        except _Exit:
                            pass
                        finally:
                            self.possible -= 1
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            self.imports(node, scope)
        elif isinstance(node, ast.If):
            self.if_(node, scope)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self.for_(node, scope)
        elif isinstance(node, ast.While):
            test = self.truth(node.test, scope)
            if test is False:
                self.skip(node.body)
                self.merge(scope, scope, self.branch(node.orelse, scope))
                return
            after = self.branch(node.body, scope, catch_loop=True)
            self.merge(scope, scope, after)
            if node.orelse:
                # The else body runs when the loop ends without break.
                self.merge(scope, scope, self.branch(node.orelse, scope))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            opened = []
            exits = []
            for item in node.items:
                value = self.expr(item.context_expr, scope)
                if isinstance(value, Handle):
                    opened.append(value)
                if isinstance(value, Inst):
                    entered = self.method(value, "__enter__", [], {})
                    exits.append(value)
                    value = entered
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, value, scope)
            try:
                self.block(node.body, scope)
            finally:
                for handle in opened:
                    self.close(handle)
                for instance in exits:
                    self.method(instance, "__exit__", [Const(None)] * 3, {})
        elif isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
            body_scope = dict(scope)
            pending: _Exit | None = None
            # Where the body may raise: as each statement starts, and where a raise left it.
            # A handler starts from any of them (p = '/etc/passwd'; raise ...: except sees the new p).
            raised_from: list[dict] = []
            try:
                for index, statement in enumerate(node.body):   # type: ignore[attr-defined]
                    raised_from.append(dict(body_scope))
                    try:
                        self.statement(statement, body_scope)
                    except _Exit as exit_:
                        self.skip(node.body[index + 1:] if exit_.kind != "raise" or      # type: ignore[attr-defined]
                                  isinstance(statement, ast.Raise) else node.body[index:])  # type: ignore[attr-defined]
                        raise
            except _Exit as exit_:
                raised_from.append(dict(body_scope))
                if exit_.kind != "raise":
                    pending = exit_                    # return, break, continue
            if pending is not None and not node.handlers:   # type: ignore[attr-defined]
                self.skip(node.orelse)                 # type: ignore[attr-defined]
                scope.update(body_scope)
                self.block(node.finalbody, scope)      # type: ignore[attr-defined]
                raise pending
            if pending is not None:
                # Something may raise before the return: the handlers may run, and
                # what follows the try with them (as after a branch that returns).
                self.exited = True
            branches = [body_scope]
            for handler in node.handlers:              # type: ignore[attr-defined]
                if handler.type is not None:
                    self.possible += 1                 # evaluated when something is raised
                    try:
                        self.expr(handler.type, scope)
                    finally:
                        self.possible -= 1
                handler_scope: dict = {}
                self.merge(handler_scope, *(raised_from or [scope]))
                if handler.name:
                    handler_scope[handler.name] = UNKNOWN
                branches.append(self.branch(handler.body, handler_scope))
            if pending is not None:
                self.skip(node.orelse)                 # type: ignore[attr-defined]
            elif node.orelse:                          # type: ignore[attr-defined]
                branches.append(self.branch(node.orelse, body_scope))   # type: ignore[attr-defined]
            self.merge(scope, *branches)
            self.block(node.finalbody, scope)          # type: ignore[attr-defined]
        elif isinstance(node, ast.Match):
            self.expr(node.subject, scope)
            self.merge(scope, scope, *(self.case(case, scope) for case in node.cases))
        elif isinstance(node, ast.Return):
            value = self.expr(node.value, scope) if node.value is not None else Const(None)
            if self.returns:
                self.returns[-1].append(value)     # a return in a branch that may not run counts too
            raise _Exit("return", value)
        elif isinstance(node, ast.Raise):
            if node.exc is not None:
                self.expr(node.exc, scope)
            if node.cause is not None:
                self.expr(node.cause, scope)
            raise _Exit("raise")
        elif isinstance(node, ast.Break):
            raise _Exit("break")
        elif isinstance(node, ast.Continue):
            raise _Exit("continue")
        elif isinstance(node, ast.Assert):
            test = self.truth(node.test, scope)
            if node.msg is not None and test is True:
                self.skip([node.msg])
            elif node.msg is not None:
                # The message is evaluated when the test fails.
                self.possible += test is None
                try:
                    self.expr(node.msg, scope)
                finally:
                    self.possible -= test is None
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.coverage.visit(target)
                    scope.pop(target.id, None)
                elif isinstance(target, ast.Attribute) and isinstance(owner := self.expr(target.value, scope), Inst) \
                        and isinstance(member := self._lookup(owner.cls, target.attr), Prop):
                    self.coverage.visit(target)
                    self.accessor(owner.cls, owner, target.attr, member.fdel, [])     # del o.x runs the deleter
                else:
                    self.expr(target, scope)         # del d[k], del o.a: what they name is evaluated
        elif isinstance(node, (ast.Global, ast.Nonlocal, ast.Pass)):
            pass
        else:
            # A statement this analysis does not know (newer syntax): the calls
            # in it may run; the statement itself is a gap (report_gaps).
            self.coverage.seen.discard(id(node))
            for child in ast.walk(node):
                if isinstance(child, ast.Call):
                    self.possible += 1
                    try:
                        self.expr(child, scope)
                    finally:
                        self.possible -= 1

    def signature(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda, scope: dict) -> None:
        """What a def evaluates when it runs: the defaults; and the annotations,
        which Python before 3.14 evaluates then too (later ones when read)."""
        arguments = node.args
        for default in (*arguments.defaults, *(d for d in arguments.kw_defaults if d is not None)):
            self.expr(default, scope)
        if isinstance(node, ast.Lambda):
            return
        annotations = [a.annotation for a in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs,
                                              *(v for v in (arguments.vararg, arguments.kwarg) if v is not None))
                       if a.annotation is not None]
        if node.returns is not None:
            annotations.append(node.returns)
        self.possible += 1
        try:
            for annotation in annotations:
                self.expr(annotation, scope)
        finally:
            self.possible -= 1

    def decorated(self, value: object, decorators: list) -> object:
        """``@d def f``: ``f = d(f)``, innermost decorator first. A decorator
        this code defines runs, with the function (it may call it); one from a
        library is reported where it is imported, and the name keeps the
        function it decorates."""
        for decorator in reversed(decorators):
            if isinstance(decorator, Ref) and decorator.name in _PROPERTIES:
                value = Prop(value)
                continue
            if not isinstance(decorator, (Func, Bound, Partial, Cls, Inst)):
                continue
            result = self.call_value(decorator, [value], {})
            if isinstance(result, (Func, Bound, Partial, Cls, Inst, Prop)):
                value = result
        return value

    def if_(self, node: ast.If, scope: dict) -> None:
        test = self.truth(node.test, scope)
        if test is True:
            self.skip(node.orelse)
            self.block(node.body, scope)
        elif test is False:
            self.skip(node.body)
            self.block(node.orelse, scope)
        else:
            self.exited_in_branch = False
            first = self.branch(node.body, scope)
            second = self.branch(node.orelse, scope)
            self.merge(scope, first, second)
            if self.exited_in_branch:
                self.exited = True

    def case(self, case: ast.match_case, scope: dict) -> dict:
        """One case of a match: its guard runs when the pattern matches, and
        its body when the guard holds too."""
        branch = dict(scope)
        self.possible += 1
        try:
            self.pattern(case.pattern, branch)
            if case.guard is not None and self.truth(case.guard, branch) is False:
                self.skip(case.body)
                return branch
        finally:
            self.possible -= 1
        return self.branch(case.body, branch)

    def pattern(self, pattern: ast.pattern, scope: dict) -> None:
        """Any case may match: the values a pattern compares with are
        evaluated, and the names it captures may hold anything."""
        for node in ast.walk(pattern):
            if isinstance(node, ast.expr):
                self.expr(node, scope)
            elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
                scope[node.name] = UNKNOWN
            elif isinstance(node, ast.MatchMapping) and node.rest:
                scope[node.rest] = UNKNOWN

    def for_(self, node, scope: dict) -> None:
        iterable = self.expr(node.iter, scope)
        if isinstance(iterable, Seq) and 0 < len(iterable.items) <= self.call.limits.code_iterations:
            for item in iterable.items:
                self.assign(node.target, item, scope)
                try:
                    self.block(node.body, scope)
                except _Exit as exit_:
                    if exit_.kind == "break":
                        self.skip(node.orelse)
                        break
                    if exit_.kind != "continue":
                        self.skip(node.orelse)       # return, raise, exit: the else body does not run
                        raise
            else:
                self.block(node.orelse, scope)       # no break: the else body runs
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
        self.coverage.visit(target)
        if isinstance(target, ast.Name):
            scope[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            items = value.items if isinstance(value, Seq) and len(value.items) == len(target.elts) else None
            for index, element in enumerate(target.elts):
                self.assign(element, items[index] if items is not None else UNKNOWN, scope)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, UNKNOWN, scope)
        elif isinstance(target, ast.Attribute):
            owner = self.expr(target.value, scope)
            # Objects are shared by every branch: on one that may not run, the attribute may keep its value.
            # (One the class gives stays replaced: the replacement is the one followed.)
            member = self._lookup(owner.cls, target.attr) if isinstance(owner, Inst) else None
            if isinstance(member, Prop):
                self.accessor(owner.cls, owner, target.attr, member.fset, [value])   # o.x = v runs the setter
            elif isinstance(owner, Inst):
                old = owner.attrs.get(target.attr, _ABSENT)
                owner.attrs[target.attr] = value if not self.possible or old is _ABSENT else _alternatives([old, value])
            elif isinstance(owner, Cls):
                old = owner.names.get(target.attr, _ABSENT)
                owner.names[target.attr] = value if not self.possible or old is _ABSENT else _alternatives([old, value])
            elif isinstance(owner, Ref):
                # os.system = f, subprocess.Popen = X: every later use changes.
                self.report_dynamic(f"an assignment to {owner.name}.{target.attr}")
            else:
                self.escape("an attribute the analysis does not follow", value)
        elif isinstance(target, ast.Subscript):
            owner = self.expr(target.value, scope)
            key = self.expr(target.slice, scope)
            if isinstance(owner, Ref) and owner.name == "os.environ":
                self.set_environ("os.environ.setdefault", [key, value])
            elif isinstance(owner, Dyn):
                known = key.text.known if isinstance(key, Str) else None
                if isinstance(owner.owner, dict) and known is not None:
                    owner.owner[known] = value
                else:
                    self.report_dynamic(f"an assignment to {owner.what}" +
                                        (" with a computed name" if known is None else ""))
            elif isinstance(owner, Ref) and owner.name == "sys.modules":
                self.report_dynamic("an assignment to sys.modules")
            else:
                self.escape("a container the analysis does not follow", value)

    def imports(self, node: ast.Import | ast.ImportFrom, scope: dict) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                self.module_used(alias.name)
                if alias.asname:
                    scope[alias.asname] = Ref(alias.name)
                    self.modules.add(alias.name)
                else:
                    head = alias.name.split(".")[0]
                    scope[head] = Ref(head)
                    self.modules.add(head)
            return
        module = node.module
        if node.level:
            # A module of the script's own package: its full name, when the package is known.
            module = self.absolute_module(node.level, node.module)
        if module is None:
            # A module of the code's own package: code that is not read.
            self.module_used("." * node.level + (node.module or ""))
            for alias in node.names:
                scope[alias.asname or alias.name] = UNKNOWN
            return
        self.module_used(module)
        for alias in node.names:
            if alias.name == "*":
                self.stars.append(module)
            else:
                scope[alias.asname or alias.name] = Ref(f"{module}.{alias.name}")

    # The fail-safe contract ------------------------------------------------------------------------

    def report_api(self, api: str) -> None:
        """execution.unknown-name for ``api``, once."""
        if api in self.reported:
            return
        self.reported.add(api)
        self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.UNMODELED_API, api), reach=self.reach))

    def report_dynamic(self, what: str) -> None:
        """execution.unresolved for ``what``, once: what runs is chosen at run time."""
        if what in self.reported:
            return
        self.reported.add(what)
        self.unresolved(what)

    @staticmethod
    def _within(name: str, modules: frozenset[str]) -> bool:
        parts = name.split(".")
        return any(".".join(parts[:index]) in modules for index in range(1, len(parts) + 1))

    def module_used(self, module: str) -> None:
        """An import: a module neither modeled nor safe is reported, once per
        top-level package; one that loads code at run time is unresolved."""
        if self._within(module, _DYNAMIC_MODULES):
            self.report_dynamic(f"module {module}, which loads or runs code at run time")
        elif module.startswith("."):
            self.report_api(f"module {module}")
        elif not self.safe_module(module) and not self._within(module, _MODELED_MODULES) and \
                not self.code.described(self.LANGUAGE, module):
            self.report_api(f"module {module.split('.')[0]}")

    def is_data(self, name: str) -> bool:
        """A constant or a data object, not a function (os.O_RDONLY, sys.argv)."""
        return _is_data(name)

    def listed_safe(self, name: str) -> bool:
        """Whether the policy lists ``name`` as a function that does nothing
        reported (report = false, no behavior that touches anything)."""
        spec = self.code.function(self.LANGUAGE, name)
        return spec is not None and not spec.report and all(b.action in ("none", "accepts") for b in spec.behaviors)

    def policy_call(self, name: str, spec, args: list, keywords: dict) -> object:  # type: ignore[no-untyped-def]
        """A call of a function the policy lists: its behaviors, what it
        returns; with report = true, the use itself is reported too."""
        if spec.report:
            self.report_api(name)
        indexes, names = set(), set()
        for listed in spec.behaviors:
            # rest: the position and every later one, each as its own argument (load_policy(*overlays)).
            each = [dataclasses.replace(listed, index=i) for i in range(listed.index, max(len(args), listed.index + 1))] \
                if listed.rest else [listed]
            for behavior in each:
                self.apply_behavior(name, behavior, args, keywords, indexes, names)
        # What no behavior describes is handed to code that is not followed.
        for index, value in enumerate(args):
            if spec.report or index not in indexes:
                self.escape(name, value)
        for key, value in keywords.items():
            if spec.report or key not in names:
                self.escape(name, value)
        return Const(None) if spec.returns == "void" else Typed(spec.returns)

    def apply_behavior(self, name: str, behavior, args: list, keywords: dict, indexes: set,  # type: ignore[no-untyped-def]
                       names: set) -> None:
        """One behavior of a listed function, on the argument it describes;
        ``indexes`` and ``names`` collect the arguments described."""
        if behavior.index >= 0:
            indexes.add(behavior.index)
        if behavior.keyword is not None:
            names.add(behavior.keyword)
        if behavior.keyword is not None and behavior.keyword in keywords:
            value, given = keywords[behavior.keyword], True
        elif 0 <= behavior.index < len(args):
            value, given = args[behavior.index], True
        else:
            value, given = None, False
        possible = False
        if behavior.conditional:
            if not given:
                if not behavior.when_missing:
                    return
            else:
                same = _matches(value, behavior.when)
                if same is False:
                    return
                possible = same is None
        elif not given and behavior.action not in ("none", "execute"):
            return
        self.possible += possible
        try:
            self.behave(name, behavior, value)
        finally:
            self.possible -= possible

    def behave(self, name: str, behavior, value: object) -> None:  # type: ignore[no-untyped-def]
        action = behavior.action
        if action in ("read", "list", "write", "append", "delete") and (
                isinstance(value, (Obj, Seq)) or isinstance(value, Const) and not isinstance(value.value, str)):
            return        # a dict, a list, a number, None: no path (load_policy({...}) takes a table instead)
        if action in ("read", "list"):
            if isinstance(value, (Handle, Reader)):
                return                          # read where it was opened
            text = value.text if isinstance(value, (Str, PathV)) else Text.opaque(TextKind.ANY, "a computed path")
            self.add(Action.READ if action == "read" else Action.LIST, text)
        elif action in ("write", "append"):
            if isinstance(value, Handle):
                value.written.append(UNKNOWN)
                return
            text = value.text if isinstance(value, (Str, PathV)) else Text.opaque(TextKind.ANY, "a computed path")
            self.add(Action.WRITE if action == "write" else Action.APPEND, text,
                     content=Value.opaque(TextKind.ANY, f"data {name} writes"))
        elif action == "delete":
            self.delete(value, recursive=False)
        elif action == "execute":
            self.report_dynamic(f"{name}, which runs code from its data")
        elif action == "accepts":
            if isinstance(value, Typed) and value.label == behavior.type or isinstance(value, (Str, Const, PathV)):
                return
            if isinstance(value, (Func, Ref, Inst, Cls, Partial, Bound, Seq, Obj)):
                self.escape(name, value)
            else:
                self.report_dynamic(f"{name} given a value that may not be {behavior.type}")

    def safe_call(self, name: str) -> bool:
        if self.listed_safe(name):
            return True
        if name in _SAFE_BUILTINS or name in _SAFE_CALLS or name.startswith(_SAFE_PREFIXES):
            return True
        return "." in name and self.safe_module(name.rsplit(".", 1)[0])

    def unmodeled(self, name: str) -> None:
        """A call of ``name`` that nothing models."""
        if self.safe_call(name):
            return
        if self._within(name, _DYNAMIC_MODULES):
            self.report_dynamic(f"{name}, which loads or runs code at run time")
        elif "." not in name or self._within(name, _MODELED_MODULES) or self.code.described(self.LANGUAGE, name):
            self.report_api(name)
        # Else a function of a module reported where it was imported: once per module.

    def escape(self, where: str, value: object, depth: int = 0, *, modules: bool = True) -> None:
        """``value`` goes where the analysis does not follow it, which may
        call it: a function there may run (analyzed as possible), a module or
        a function that is not safe is execution.unresolved."""
        if depth > 3:
            return
        if isinstance(value, (Seq, Alt)):
            for item in value.items:
                self.escape(where, item, depth + 1, modules=modules)
        elif isinstance(value, Obj):
            for _, item in value.entries:
                self.escape(where, item, depth + 1, modules=modules)
        elif isinstance(value, Partial):
            self.escape(where, value.function, depth + 1, modules=modules)
        elif isinstance(value, Ref):
            if self.is_data(value.name):
                return
            if value.name in self.modules:
                if modules and not self.safe_module(value.name):
                    self.report_dynamic(f"the module {value.name}, passed to {where}")
            elif not self.safe_call(value.name):
                self.report_dynamic(f"{value.name}, passed to {where}, which may call it")
        elif isinstance(value, Dyn) and not isinstance(value.owner, Unknown):
            self.report_dynamic(f"{value.what}, passed to {where}")
        elif isinstance(value, (Func, Cls, Inst, Bound)) and len(self.calling) < self.call.limits.depth:
            if isinstance(value, Bound) and not isinstance(value.owner, Inst):
                if isinstance(value.owner, PathV):
                    self.report_dynamic(f"a path method ({value.name}), passed to {where}")
                return
            if isinstance(value, Inst):
                # Code that gets an object may call any of its methods: each is analyzed as possible, once.
                if id(value.cls) in self.escaped:
                    return
                self.escaped.add(id(value.cls))
                for cls in _classes(value.cls):
                    for member in cls.names.values():
                        functions = [member] if isinstance(member, Func) else \
                            [f for f in (member.fget, member.fset, member.fdel) if isinstance(f, Func)] \
                            if isinstance(member, Prop) else []
                        for function in functions:
                            self.possible += 1
                            try:
                                self.method_call(cls, value, function, [UNKNOWN] * max(_arity(function) - 1, 0), {})
                            except _Exit:
                                pass
                            finally:
                                self.possible -= 1
                return
            self.possible += 1
            try:
                self.call_value(value, [UNKNOWN] * _arity(value), {})
            except _Exit:
                pass
            finally:
                self.possible -= 1

    # Classes -------------------------------------------------------------------------------------

    def _lookup(self, cls: Cls, name: str, after: Cls | None = None) -> object | None:
        """``name`` in ``cls`` or its bases (depth first, as the MRO mostly is);
        ``after``: start past that class (super())."""
        order: list[Cls] = []

        def walk(c: Cls) -> None:
            if c not in order and len(order) < 32:
                order.append(c)
                for base in c.bases:
                    walk(base)
        walk(cls)
        if after is not None and after in order:
            order = order[order.index(after) + 1:]
        for c in order:
            if name in c.names:
                return c.names[name]
        return None

    def instantiate(self, cls: Cls, args: list, keywords: dict) -> object:
        instance = Inst(cls)
        new = self._lookup(cls, "__new__")
        if isinstance(new, Func):
            self.method_call(cls, cls, new, args, keywords)     # __new__(cls, ...), before __init__
        init = self._lookup(cls, "__init__")
        if isinstance(init, Func):
            self.method_call(cls, instance, init, args, keywords)
        if id(cls) not in self.instantiated:
            # An instance exists: its special methods may run (print, iteration, comparison...).
            self.instantiated.add(id(cls))
            for c in [cls, *cls.bases]:
                for name, member in c.names.items():
                    if isinstance(member, Func) and name.startswith("__") and name.endswith("__") and \
                            name not in ("__init__", "__new__", "__init_subclass__", "__class_getitem__"):
                        self.possible += 1
                        try:
                            self.method_call(c, instance, member, [UNKNOWN] * max(_arity(member) - 1, 0), {})
                        except _Exit:
                            pass
                        finally:
                            self.possible -= 1
        return instance

    def method_call(self, cls: Cls, instance: object, function: Func, args: list, keywords: dict) -> object:
        decorators = [d.id for d in getattr(function.node, "decorator_list", ()) if isinstance(d, ast.Name)]
        if "staticmethod" in decorators:
            bound_args = args
        elif "classmethod" in decorators:
            bound_args = [cls, *args]
        else:
            bound_args = [instance, *args]
        self.methods.append((cls, instance))
        try:
            return self.invoke(function, bound_args, keywords)
        finally:
            self.methods.pop()

    def attribute(self, owner: object, attr: str) -> object:
        """``owner.attr``."""
        if attr in _INTROSPECTION:
            self.report_dynamic(f"{attr}, which reaches code and namespaces at run time")
            return UNKNOWN
        if attr == "__dict__" and isinstance(owner, (Ref, Inst, Cls)):
            return Dyn(owner, f"{owner.name if isinstance(owner, Ref) else 'an object'}.__dict__")
        if isinstance(owner, Ref):
            if owner.name == "sys" and attr == "executable":
                return Str(Text.literal("python"))
            return Ref(f"{owner.name}.{attr}")
        if isinstance(owner, Typed):
            return Ref(f"{owner.label}.{attr}")
        if isinstance(owner, Inst):
            if attr in owner.attrs:
                return owner.attrs[attr]
            member = self._lookup(owner.cls, attr)
            if isinstance(member, Func):
                return Bound(owner, attr)
            if isinstance(member, Prop):
                return self.accessor(owner.cls, owner, attr, member.fget, [])
            return member if member is not None else UNKNOWN
        if isinstance(owner, Cls):
            member = self._lookup(owner, attr)
            return member if member is not None else UNKNOWN
        if isinstance(owner, Super):
            member = self._lookup(owner.cls, attr, after=owner.cls)
            if isinstance(member, Func):
                return Bound(owner, attr)
            if isinstance(member, Prop):
                return self.accessor(owner.cls, owner.instance, attr, member.fget, [])
            return member if member is not None else UNKNOWN
        if isinstance(owner, PathV) and attr in ("parent", "name", "stem", "suffix", "anchor"):
            return self.path_part(owner, attr)
        if isinstance(owner, (Str, PathV, Handle, Alt, Reader, Dyn, Const, Prop)):
            return Bound(owner, attr)
        return UNKNOWN

    def path_part(self, owner: PathV, attr: str) -> object:
        """``Path(p).parent`` (a path), ``.name``, ``.stem``, ``.suffix`` (strings)."""
        split = _path_split(owner.text, self.windows)
        if split is None:
            return PathV(Text.opaque(TextKind.ANY, "a computed path")) if attr == "parent" else \
                Str(Text.opaque(TextKind.ANY, f"the {attr} of {owner.text.describe()}"))
        head, name = split
        if attr == "parent":
            return PathV(head if head.segments else Text.literal("."))
        known = name.known or ""
        dot = known.rfind(".")
        if attr == "stem":
            return Str(Text.literal(known[:dot] if dot > 0 else known))
        if attr == "suffix":
            return Str(Text.literal(known[dot:] if dot > 0 else ""))
        if attr == "anchor":
            return Str(Text.opaque(TextKind.ANY, "a path's anchor"))
        return Str(name)

    def accessor(self, cls: Cls, instance: object, attr: str, function: object, args: list) -> object:
        """A property's getter, setter or deleter, run for ``instance.attr``."""
        if isinstance(function, Func):
            owning = next((c for c in _classes(cls) if isinstance(c.names.get(attr), Prop)), cls)
            return self.method_call(owning, instance, function, args, {})
        if function is not None:
            return self.call_value(function, [instance, *args], {})
        return UNKNOWN

    def namespace_item(self, owner: Dyn, key: object) -> object:
        """``globals()[key]``, ``vars(os)[key]``."""
        name = key.text.known if isinstance(key, Str) else None
        if name is None:
            self.report_dynamic(f"{owner.what} with a computed name")
            return UNKNOWN
        if isinstance(owner.owner, dict):
            if name in owner.owner:
                return owner.owner[name]
            return self.expr(ast.Name(name, ast.Load()), owner.owner)
        return self.attribute(owner.owner, name)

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
        self.coverage.visit(node)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return Str(Text.literal(node.value))
            if isinstance(node.value, bytes):
                try:
                    return Str(Text.literal(node.value.decode()))
                except UnicodeDecodeError:
                    return UNKNOWN
            return Const(node.value)
        if isinstance(node, ast.NamedExpr):
            # (x := value): assigns x and is the value. (In a comprehension Python binds x in the
            # enclosing scope; here it stays in the comprehension's copy.)
            value = self.expr(node.value, scope)
            self.coverage.visit(node.target)
            scope[node.target.id] = value
            return value
        if isinstance(node, ast.Name):
            if node.id in scope:
                return scope[node.id]
            if node.id in _SAFE_BUILTINS or node.id in _MODELED_BUILTINS or node.id in _ALL_BUILTINS:
                return Ref(node.id)          # a builtin neither safe nor modeled is reported where called
            if node.id == "__builtins__":
                return Ref("builtins")
            if self.stars:
                return Ref(f"{self.stars[-1]}.{node.id}")    # from M import *: M's, most likely
            return UNKNOWN
        if isinstance(node, ast.JoinedStr):
            texts = [Text.literal("")]
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    texts = [t + Text.literal(part.value) for t in texts]
                elif isinstance(part, ast.FormattedValue):
                    value = self.expr(part.value, scope)
                    if part.format_spec is not None:
                        self.expr(part.format_spec, scope)      # f"{x:{width}}": evaluated too
                    texts = self.joined(texts, value, "a formatted value",
                                        plain=part.conversion in (-1, ord("s")) and part.format_spec is None)
                self.coverage.visit(part)
            return _alternatives([Str(t) for t in texts])
        if isinstance(node, ast.BinOp):
            return self.binop(node.op, self.expr(node.left, scope), self.expr(node.right, scope))
        if isinstance(node, (ast.List, ast.Tuple)):
            items: list | None = []
            for element in node.elts:
                if isinstance(element, ast.Starred):
                    self.coverage.visit(element)
                    inner = self.expr(element.value, scope)
                    if isinstance(inner, Seq) and items is not None:
                        items.extend(inner.items)
                    else:
                        items = None             # how many items is unknown; the rest still runs
                    continue
                value = self.expr(element, scope)
                if items is not None:
                    items.append(value)
            return Seq(tuple(items)) if items is not None else UNKNOWN
        if isinstance(node, ast.Attribute):
            return self.attribute(self.expr(node.value, scope), node.attr)
        if isinstance(node, ast.Subscript):
            owner = self.expr(node.value, scope)
            key = self.expr(node.slice, scope)
            if isinstance(owner, Ref) and owner.name == "os.environ" and isinstance(key, Str):
                return self.environment(key, None)
            if isinstance(owner, Ref) and owner.name == "sys.modules":
                if isinstance(key, Str) and key.text.known is not None:
                    self.module_used(key.text.known)
                    return Ref(key.text.known)
                self.report_dynamic("sys.modules with a computed name")
                return UNKNOWN
            if isinstance(owner, Dyn):
                return self.namespace_item(owner, key)
            if isinstance(owner, Obj) and isinstance(key, Str) and key.text.known is not None:
                found = owner.get(key.text.known)
                return found if found is not None else UNKNOWN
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
                self.skip([node.orelse])
                return self.expr(node.body, scope)
            if test is False:
                self.skip([node.body])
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
            if isinstance(iterable, Seq) and len(iterable.items) <= self.call.limits.code_iterations:
                # [f(n) for n in ("a", "b")]: once per item, in its own scope.
                if not iterable.items:
                    self.skip([node.elt, node.generators[0].target])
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
            # Short-circuit: a and b stops at a false a, a or b at a true one; past an
            # operand of unknown truth the rest may not run. The value is the operand it stops at.
            stop = isinstance(node.op, ast.Or)
            chosen: list = []
            raised = 0
            try:
                for index, operand in enumerate(node.values):
                    value = self.expr(operand, scope)
                    truth = _truth(value)
                    last = index == len(node.values) - 1
                    if truth is stop or last:
                        if truth is stop:
                            self.skip(node.values[index + 1:])
                        chosen.append(value)
                        break
                    if truth is None:
                        chosen.append(_chosen(value, stop))
                        if not raised:
                            self.possible += 1
                            raised = 1
            finally:
                self.possible -= raised
            return _alternatives([c for c in chosen if c is not None]) if chosen else UNKNOWN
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
                for part in ast.walk(node):
                    self.coverage.visit(part)            # constants only, all read
                try:
                    return Str(Text.literal(json.dumps(literal)))
                except (TypeError, ValueError):
                    return Str(Text.literal(repr(literal)))
            if isinstance(node, ast.Dict) and any(k is None for k in node.keys) and all(
                    k is None or isinstance(k, ast.Constant) and isinstance(k.value, str) for k in node.keys):
                spreads = [self.expr(v, scope) for k, v in zip(node.keys, node.values) if k is None]
                entries = tuple((k.value, self.expr(v, scope)) for k, v in zip(node.keys, node.values)
                                if k is not None)
                for key in node.keys:
                    if key is not None:
                        self.coverage.visit(key)
                if all(isinstance(v, Ref) and v.name == "os.environ" for v in spreads):
                    return Inherited(entries)
                return UNKNOWN
            if isinstance(node, ast.Dict) and all(isinstance(k, ast.Constant) and isinstance(k.value, str)
                                                  for k in node.keys):
                # Known keys, computed values ({"Authorization": f"Bearer {k}"}).
                for key in node.keys:
                    self.coverage.visit(key)
                return Obj(tuple((k.value, self.expr(v, scope)) for k, v in zip(node.keys, node.values)))
        if isinstance(node, ast.Lambda):
            self.signature(node, scope)
            return Func(node, scope)
        if isinstance(node, (ast.Await, ast.Starred)):
            return self.expr(node.value, scope)
        # Comprehensions, dicts, sets...: their calls still run.
        inner = dict(scope) if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)) \
            else scope
        self.possible += 1
        try:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.comprehension):
                    # for x in it if cond: the iterable and the conditions run, x may be anything.
                    self.expr(child.iter, inner)
                    self.assign(child.target, UNKNOWN, inner)
                    for condition in child.ifs:
                        self.expr(condition, inner)
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.expr(child, inner)
        finally:
            self.possible -= 1
        return UNKNOWN

    def expanduser(self, text: Text) -> Text:
        """``~/x``: the home folder's x (HOME, or USERPROFILE on Windows)."""
        segments = text.segments
        first = segments[0] if segments else ""
        if not (isinstance(first, str) and first.startswith("~") and (len(first) == 1 or first[1] in "/\\")):
            return text
        home = self.call.env.get("HOME") or self.call.env.get("USERPROFILE")
        if home is None or home.single is None:
            return text
        return home.single + Text((first[1:], *segments[1:]))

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

    def joined(self, texts: list[Text], value: object, origin: str, *, plain: bool = True) -> list[Text]:
        """Each of ``texts`` followed by ``value``: by each of its few
        alternatives (f"rm -rf {x}" with x "/" or "build"), else by its text."""
        if isinstance(value, Alt) and len(texts) * len(value.items) <= _ALTERNATIVES:
            return [t + self.text(item, origin, plain=plain) for t in texts for item in value.items]
        if len(texts) > 1:
            return [Text.opaque(TextKind.ANY, "a computed string")]  # too many: widened
        return [texts[0] + self.text(value, origin, plain=plain)]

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
        if isinstance(op, ast.BitOr) and all(isinstance(v, Flags) or isinstance(v, Ref) and (v.name.startswith(
                ("os.O_", "posix.O_")) or ".constants.O_" in v.name) for v in (left, right)):
            return Flags((left.names if isinstance(left, Flags) else frozenset({left.name.rsplit(".", 1)[-1]}))
                         | (right.names if isinstance(right, Flags) else frozenset({right.name.rsplit(".", 1)[-1]})))
        if isinstance(op, (ast.BitOr, ast.Add)) and isinstance(left, Const) and isinstance(right, Const) and \
                isinstance(left.value, int) and isinstance(right.value, int):
            return Const(left.value | right.value if isinstance(op, ast.BitOr) else left.value + right.value)
        if isinstance(op, ast.Add) and (isinstance(left, Str) or isinstance(right, Str)) and \
                not isinstance(left, (Seq, Const)) and not isinstance(right, (Seq, Const)):
            # Text added to a value not known: the text stays (X + "/" may be "/").
            unknown = Text.opaque(TextKind.ANY, "a computed string")
            return Str((left.text if isinstance(left, Str) else unknown) + (right.text if isinstance(right, Str)
                                                                              else unknown))
        if isinstance(left, Str) or isinstance(right, Str):
            return Str(Text.opaque(TextKind.ANY, "a computed string"))
        return UNKNOWN

    def environment(self, key: Str, default: object) -> object:
        name = key.text.known
        value = self.call.env.get(name) if name is not None else None
        if value is not None and value.single is not None:
            return Str(value.single)
        if value is None and name is not None and default is not None:
            # The variable when it is set, else the default.
            unknown = Str(Text.opaque(TextKind.NONEMPTY, f"${name}", variable=name))
            return _alternatives([unknown, default]) if isinstance(default, Str) else \
                Str(Text.opaque(TextKind.ANY, f"${name}", variable=name))
        # The caller's variable, not set by the command: shown, it is an environment value shown.
        return Str(Text.opaque(TextKind.ANY, f"${name or 'variable'}", variable=name if value is None else None))

    # Calls ---------------------------------------------------------------------------------------

    def call_(self, node: ast.Call, scope: dict) -> object:
        changed = self.list_change(node, scope)
        if changed is not None:
            return changed
        function = self.expr(node.func, scope)
        args = []
        for arg in node.args:
            if isinstance(arg, ast.Starred):
                self.coverage.visit(arg)
                inner = self.expr(arg.value, scope)
                args.extend(inner.items if isinstance(inner, Seq) else [UNKNOWN])
            else:
                args.append(self.expr(arg, scope))
        keywords = {k.arg: self.expr(k.value, scope) for k in node.keywords if k.arg is not None}
        for k in node.keywords:
            if k.arg is None:                           # f(**d): the dict's values go in too
                spread = _constant_dict(self.expr(k.value, scope))
                if isinstance(spread, Obj):
                    keywords.update({key: value for key, value in spread.entries})
                else:
                    self.escape(_callee(function), spread)
        if not _follows_arguments(function):
            # A callee the analysis does not follow may call a function it is given.
            for value in (*args, *keywords.values()):
                self.escape(_callee(function), value)
        saved, self.scope = self.scope, scope           # exec/eval without globals run in the caller's scope
        try:
            if any(isinstance(v, Alt) for v in (*args, *keywords.values())):
                return self.call_each(function, args, keywords)
            return self.call_value(function, args, keywords)
        finally:
            self.scope = saved

    def list_change(self, node: ast.Call, scope: dict) -> object | None:
        """``NAME.append(x)``, ``.extend(xs)``, ``.insert(i, x)`` on a known
        list: NAME is the longer list (``cmd = ["apt"]; cmd.append("install")``).
        None when the call is something else."""
        func = node.func
        if not (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                and func.attr in ("append", "extend", "insert") and not node.keywords
                and not any(isinstance(a, ast.Starred) for a in node.args)):
            return None
        current = scope.get(func.value.id)
        if not isinstance(current, Seq):
            return None
        expected = 2 if func.attr == "insert" else 1
        if len(node.args) != expected:
            return None
        self.coverage.visit(func)
        self.coverage.visit(func.value)
        values = [self.expr(a, scope) for a in node.args]
        items = list(current.items)
        if func.attr == "append":
            items.append(values[0])
        elif func.attr == "extend":
            if not isinstance(values[0], Seq):
                scope[func.value.id] = UNKNOWN
                return Const(None)
            items.extend(values[0].items)
        else:
            index = values[0].value if isinstance(values[0], Const) and isinstance(values[0].value, int) else None
            if index is None:
                scope[func.value.id] = UNKNOWN
                return Const(None)
            items.insert(index, values[1])
        scope[func.value.id] = Seq(tuple(items))
        return Const(None)

    def call_each(self, function: object, args: list, keywords: dict) -> object:
        """A call with an argument that is one of several strings: once per
        combination, each possible."""
        names = list(keywords)
        choices = [v.items if isinstance(v, Alt) else (v,) for v in (*args, *keywords.values())]
        combos = list(itertools.islice(itertools.product(*choices), self.call.limits.code_iterations + 1))
        if len(combos) > self.call.limits.code_iterations:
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
        if isinstance(function, Ref) and function.name in _PROPERTIES:
            fields = dict(zip(("fget", "fset", "fdel"), args))
            fields.update({k: v for k, v in keywords.items() if k in ("fget", "fset", "fdel")})
            return Prop(**fields)
        if isinstance(function, Ref):
            return self.library(function.name, args, keywords)
        if isinstance(function, Bound) and isinstance(function.owner, Prop):
            # @x.setter, @x.getter, @x.deleter: a copy with that function.
            field_name = {"getter": "fget", "setter": "fset", "deleter": "fdel"}.get(function.name)
            if field_name is None or len(args) != 1:
                return UNKNOWN
            return dataclasses.replace(function.owner, **{field_name: args[0]})
        if isinstance(function, Bound):
            return self.method(function.owner, function.name, args, keywords)
        if isinstance(function, Partial):
            return self.call_value(function.function, [*function.args, *args], {**dict(function.keywords), **keywords})
        if isinstance(function, Cls):
            return self.instantiate(function, args, keywords)
        if isinstance(function, Typed):
            return self.library(f"{function.label}.__call__", args, keywords)
        if isinstance(function, Inst):
            call = self._lookup(function.cls, "__call__")
            return self.method_call(function.cls, function, call, args, keywords) if isinstance(call, Func) \
                else UNKNOWN
        return UNKNOWN

    def invoke(self, function: Func, args: list, keywords: dict) -> object:
        node = function.node
        if node in self.calling:
            return UNKNOWN                   # recursion: the body is being analyzed already
        if len(self.calling) >= self.call.limits.depth:
            self.call_too_deep()
            return UNKNOWN
        self.entered.add(id(node))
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
        self.returns.append([])
        exited = self.exited
        try:
            if isinstance(node, ast.Lambda):
                return self.expr(node.body, local)
            self.block(node.body, local)
            return _returned(self.returns[-1], Const(None))
        except _Exit as exit_:
            if exit_.kind == "raise":
                raise
            return _returned(self.returns[-1], None) if exit_.kind == "return" else UNKNOWN
        finally:
            self.returns.pop()
            self.calling.pop()
            self.exited = exited
            if not isinstance(node, ast.Lambda):
                self.write_back(node, function.scope, local)

    def write_back(self, node: ast.FunctionDef | ast.AsyncFunctionDef, scope: dict, local: dict) -> None:
        """``global x`` / ``nonlocal x``: what the function assigned to x is
        the module's (or the enclosing function's) x after the call; on a
        call that may not run, either value."""
        for statement in _own_statements(node.body):
            if not isinstance(statement, (ast.Global, ast.Nonlocal)):
                continue
            target = self.module_scope if isinstance(statement, ast.Global) and self.module_scope is not None \
                else scope
            for name in statement.names:
                if name not in local:
                    continue
                old = target.get(name, _ABSENT)
                target[name] = local[name] if not self.possible or old is _ABSENT or old is local[name] else \
                    _alternatives([old, local[name]])

    def call_too_deep(self) -> None:
        """Calls nested past Limits.depth are not followed: what they do is not inspected."""
        if not self.coverage.stopped:
            self.coverage.stopped = True
            self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.BUDGET_EXCEEDED, f"{self.origin}: calls nested more than {self.call.limits.depth} deep"),
                reach=Reach.POSSIBLE))

    def arg(self, args: list, keywords: dict, index: int | None, *names: str) -> object:
        if index is not None and index < len(args):
            return args[index]
        for name in names:
            if name in keywords:
                return keywords[name]
        return None

    def library(self, name: str, args: list, keywords: dict) -> object:
        name = name.removeprefix("builtins.") if name.startswith("builtins.") and name.count(".") == 1 else name
        result = self.dynamic(name, args, keywords)
        if result is _NOT_MODELED:
            result = self.files(name, args, keywords)
        if result is _NOT_MODELED:
            result = self.modeled(name, args, keywords)
        if result is _NOT_MODELED:
            spec = self.code.function(self.LANGUAGE, name)
            if spec is not None:
                return self.policy_call(name, spec, args, keywords)
            self.unmodeled(name)
            if name not in _NON_CALLING:
                # Not followed: it may call a function it is given (json.dumps(default=f), foo.run(f));
                # a safe function does nothing with a module it is given (importlib.reload(os)).
                modules = not self.safe_call(name)
                for value in (*args, *keywords.values()):
                    self.escape(name, value, modules=modules)
            return UNKNOWN
        for key in _CALLBACK_KEYWORDS & keywords.keys():
            # A modeled function that calls what it is given here (preexec_fn, onerror).
            self.call_maybe(keywords[key], 3 if key in ("onerror", "onexc") else 0)
        return result

    def dynamic(self, name: str, args: list, keywords: dict) -> object:
        """Names looked up at run time, and functions that call what they are given."""
        first = args[0] if args else None
        if name == "getattr":
            attr = args[1] if len(args) > 1 else None
            if isinstance(attr, Str) and attr.text.known is not None:
                return self.attribute(first, attr.text.known)
            self.report_dynamic("getattr with a computed name")
            return UNKNOWN
        if name in ("setattr", "delattr"):
            attr = args[1] if len(args) > 1 else None
            known = attr.text.known if isinstance(attr, Str) else None
            if isinstance(first, Ref):
                self.report_dynamic(f"{name} on {first.name}, which changes what its functions do")
            elif isinstance(first, Inst) and known is not None:
                if name == "setattr":
                    first.attrs[known] = args[2] if len(args) > 2 else UNKNOWN
                else:
                    first.attrs.pop(known, None)
            elif name == "setattr" and len(args) > 2:
                self.escape("setattr", args[2])
            return Const(None)
        if name in ("vars", "globals", "locals"):
            if name == "vars" and first is not None:
                return Dyn(first, f"vars({first.name if isinstance(first, Ref) else '...'})")
            return Dyn(self.scope if self.scope is not None else {}, f"{name}()")
        if name in ("__import__", "importlib.import_module"):
            module = first.text.known if isinstance(first, Str) else None
            if module is None:
                self.report_dynamic(f"{name} of a computed module")
                return UNKNOWN
            if name == "importlib.import_module" and module.startswith("."):
                package = self.arg(args, keywords, 1, "package")
                module = (package.text.known or "") + module if isinstance(package, Str) else module
            self.module_used(module)
            fromlist = self.arg(args, keywords, 3, "fromlist")
            top = name == "__import__" and not (isinstance(fromlist, Seq) and fromlist.items)
            result = module.split(".")[0] if top else module
            self.modules.add(result)
            return Ref(result)
        if name == "breakpoint":
            self.report_dynamic("breakpoint(), which calls the hook PYTHONBREAKPOINT names")
            return UNKNOWN
        if name == "help":
            self.report_api("help")
            return UNKNOWN
        if name == "super":
            if self.methods:
                cls, instance = self.methods[-1]
                return Super(cls, instance)
            return UNKNOWN
        if name in ("map", "filter"):
            function, iterables = first, args[1:]
            if iterables and all(isinstance(i, Seq) for i in iterables) and \
                    max(len(i.items) for i in iterables) <= self.call.limits.code_iterations:
                rows = list(zip(*(i.items for i in iterables)))
                results = [self.call_value(function, list(row), {}) for row in rows] \
                    if function is not None and not (isinstance(function, Const) and function.value is None) else []
                return Seq(tuple(results)) if name == "map" else Seq(tuple(row[0] for row in rows))
            self.call_maybe(function, max(len(iterables), 1))
            return UNKNOWN
        if name in ("sorted", "min", "max", "functools.reduce", "list.sort"):
            key = keywords.get("key") if name != "functools.reduce" else first
            if key is not None and not (isinstance(key, Const) and key.value is None):
                items = first.items if name != "functools.reduce" and isinstance(first, Seq) else None
                if items is not None and len(items) <= self.call.limits.code_iterations:
                    for item in items:
                        self.call_value(key, [item], {})
                else:
                    self.call_maybe(key, 2 if name == "functools.reduce" else 1)
            return UNKNOWN
        if name == "functools.partial":
            return Partial(first, tuple(args[1:]), tuple(keywords.items())) if first is not None else UNKNOWN
        if name in ("threading.Thread", "multiprocessing.Process", "threading.Timer", "asyncio.to_thread",
                    "atexit.register", "signal.signal"):
            # The function runs (when the thread starts, at exit, on the signal: assumed it does).
            if name == "threading.Timer":
                target, given = self.arg(args, keywords, 1, "function"), self.arg(args, keywords, 2, "args")
            elif name in ("asyncio.to_thread", "atexit.register"):
                target, given = first, Seq(tuple(args[1:]))
            elif name == "signal.signal":
                target, given = self.arg(args, keywords, 1, "handler"), None
            else:
                target, given = keywords.get("target"), keywords.get("args")
                if target is None and len(args) > 1:
                    target = args[1]
            if target is not None and not (isinstance(target, (Const, Ref)) and
                                           (isinstance(target, Const) or target.name.startswith("signal."))):
                if isinstance(given, Seq) and name != "signal.signal":
                    self.call_value(target, list(given.items), {})
                else:
                    self.call_maybe(target, 2 if name == "signal.signal" else 0)
            return first if name == "atexit.register" else UNKNOWN
        return _NOT_MODELED

    def call_maybe(self, function: object, count: int) -> None:
        """``function`` may be called with ``count`` unknown arguments."""
        if function is None:
            return
        self.possible += 1
        try:
            self.call_value(function, [UNKNOWN] * count, {})
        except _Exit:
            pass
        finally:
            self.possible -= 1

    def files(self, name: str, args: list, keywords: dict) -> object:
        """File functions that need more than a path: descriptors, links, archives."""
        first = self.arg(args, keywords, 0, "path", "file", "src", "filename")
        if name in ("os.open", "io.FileIO"):
            flags = self.arg(args, keywords, 1, "flags", "mode")
            return self.open_flags(first, flags, name)
        if name in ("os.write", "os.writev", "os.pwrite", "os.ftruncate", "os.fdopen", "os.read", "os.pread",
                    "os.close", "os.fsync", "os.fstat", "os.lseek", "os.dup", "os.sendfile"):
            if isinstance(first, Handle):
                if name in ("os.write", "os.pwrite", "os.writev"):
                    data = args[1] if len(args) > 1 else UNKNOWN
                    first.written.append(data if name != "os.writev" else UNKNOWN)
                elif name == "os.ftruncate":
                    first.written.append(UNKNOWN)
                elif name == "os.close":
                    self.close(first)
                elif name == "os.fdopen":
                    return first
                return UNKNOWN
            if isinstance(first, Reader):
                if name == "os.fdopen":
                    return first
                return self.content(first.text) if name in ("os.read", "os.pread") else UNKNOWN
            if name in ("os.write", "os.writev", "os.pwrite", "os.ftruncate", "os.sendfile"):
                # A descriptor the analysis did not see opened (0, 1, 2 or one from elsewhere).
                # Like the shell's >&$fd: a write to a file that is not known.
                if not (isinstance(first, Const) and first.value in (1, 2)):
                    self.add(Action.WRITE, Text.opaque(TextKind.ANY, "a descriptor opened elsewhere"),
                             clobbers=False, content=Value.opaque(TextKind.ANY, "data"))
            return UNKNOWN
        if name in ("os.symlink", "os.link"):
            source, destination = first, self.arg(args, keywords, 1, "dst")
            self.link(source, destination, symbolic=name == "os.symlink")
            return Const(None)
        if name in ("os.mkfifo", "os.mknod"):
            if isinstance(first, (Str, PathV)):
                self.add(Action.CREATE, first.text, created=FileKind.FILE)
            else:
                self.unknown_target(f"{name} of a computed path")
            return Const(None)
        if name in ("pty.spawn", "os.startfile"):
            argv = first if first is not None else UNKNOWN
            command = argv if isinstance(argv, Seq) else Seq((argv,))
            return self.subprocess(command, {}, shell=Const(False))
        if name in ("shutil.make_archive", "shutil.unpack_archive"):
            if name == "shutil.make_archive":
                base, root = first, self.arg(args, keywords, 2, "root_dir")
                self.add(Action.READ, root.text if isinstance(root, (Str, PathV)) else self.cwd or Text.literal("."),
                         recursive=True)
                text = base.text if isinstance(base, (Str, PathV)) else Text.opaque(TextKind.ANY, "a computed path")
                self.add(Action.WRITE, text + Text.opaque(TextKind.SAFE, ".archive"),
                         content=Value.opaque(TextKind.ANY, "an archive"))
            else:
                folder = self.arg(args, keywords, 1, "extract_dir")
                if isinstance(first, (Str, PathV)):
                    self.add(Action.READ, first.text)
                text = folder.text if isinstance(folder, (Str, PathV)) else self.cwd or Text.literal(".")
                self.add(Action.WRITE, text, recursive=True, content=Value.opaque(TextKind.ANY, "unpacked files"))
            return UNKNOWN
        if name in ("logging.FileHandler", "logging.handlers.RotatingFileHandler",
                    "logging.handlers.TimedRotatingFileHandler", "logging.handlers.WatchedFileHandler",
                    "logging.basicConfig"):
            target = keywords.get("filename") if name == "logging.basicConfig" else first
            if target is not None:
                mode = self.arg(args, keywords, None if name == "logging.basicConfig" else 1, "filemode", "mode")
                self._log_file(target, mode)
            return UNKNOWN
        if name.startswith("logging.") and not name.startswith(("logging.handlers.", "logging.config.")):
            return UNKNOWN                     # loggers, levels, formatters: messages only
        if name in ("os.environ.update", "os.environ.setdefault", "os.putenv", "os.environ.pop", "os.unsetenv",
                    "os.environ.clear"):
            self.set_environ(name, args)
            return UNKNOWN
        return _NOT_MODELED

    def _log_file(self, target: object, mode: object) -> None:
        handle = self.open(target, mode if mode is not None else Str(Text.literal("a")))
        if isinstance(handle, Handle):
            handle.written.append(Str(Text.opaque(TextKind.ANY, "log messages")))

    def open_flags(self, path: object, flags: object, name: str) -> object:
        """os.open(path, flags): a read with O_RDONLY alone, a write with
        O_WRONLY/O_RDWR (truncating with O_TRUNC, appending with O_APPEND);
        what os.write sends through the descriptor is the content."""
        if name == "io.FileIO":
            return self.open(path, flags if isinstance(flags, Str) else Str(Text.literal("r")))
        names = flags.names if isinstance(flags, Flags) else \
            frozenset({flags.name.rsplit(".", 1)[-1]}) if isinstance(flags, Ref) else None
        if names is None:
            if isinstance(flags, Const) and flags.value == 0:
                names = frozenset({"O_RDONLY"})
            else:
                # Flags not known: it reads, and may write what os.write sends.
                text = path.text if isinstance(path, (Str, PathV)) else Text.opaque(TextKind.ANY, "a computed path")
                self.add(Action.READ, text)
                handle = Handle(text, "r+", reach=Reach.POSSIBLE)
                self.handles.append(handle)
                return handle
        if not names & _WRITE_FLAGS:
            return self.open(path, Str(Text.literal("r")))
        mode = "a" if "O_APPEND" in names else "w" if "O_TRUNC" in names else \
            "x" if "O_EXCL" in names and "O_CREAT" in names else "r+"
        if mode == "r+" and "O_RDWR" not in names:
            # O_WRONLY without O_TRUNC: changes part of the file; nothing is read.
            text = path.text if isinstance(path, (Str, PathV)) else Text.opaque(TextKind.ANY, "a computed path")
            handle = Handle(text, "r+", reach=self.reach)
            self.handles.append(handle)
            return handle
        if "O_RDWR" in names and mode in ("a", "w"):
            mode += "+"
        return self.open(path, Str(Text.literal(mode)))

    def link(self, source: object, destination: object, *, symbolic: bool) -> None:
        if not isinstance(destination, (Str, PathV)):
            self.unknown_target("a link at a computed path")
            return
        from ..core.paths import link_destination
        link_text = self.path(destination.text)
        if isinstance(source, (Str, PathV)):
            pointed_text = link_destination(link_text, source.text, symbolic, "\\/" if self.windows else "/") \
                if symbolic else self.path(source.text)
            pointed = self.call.paths.resolve(pointed_text)
        else:
            pointed = None
        if isinstance(pointed, FsPath):
            self.effects.append(Effect(Action.CREATE, self.call.paths.target(link_text), created=FileKind.FILE,
                                       link=pointed, reach=self.reach))
        else:
            # Points somewhere not known: anything written through it may land anywhere.
            self.effects.append(Effect(Action.WRITE, self.call.paths.target(link_text),
                                       Value.opaque(TextKind.ANY, "a link to a computed path"), reach=self.reach))

    def set_environ(self, name: str, args: list) -> None:
        """os.environ changes: what child processes then get."""
        if name in ("os.environ.clear",):
            self.report_api(name)
            return
        pairs: list[tuple[object, object]] = []
        first = args[0] if args else None
        if name == "os.environ.update":
            if isinstance(first, Obj):
                pairs = [(Str(Text.literal(k)), v) for k, v in first.entries]
            else:
                self.report_dynamic("os.environ.update with computed names")
                return
        elif name in ("os.environ.pop", "os.unsetenv"):
            pairs = [(first, None)]
        else:
            pairs = [(first, args[1] if len(args) > 1 else Str(Text.literal("")))]
        for key, value in pairs:
            known = key.text.known if isinstance(key, Str) else None
            if known is None:
                self.report_dynamic(f"{name} with a computed name")
                continue
            if value is None:
                self.environ.pop(known, None)
            else:
                self.environ[known] = self.text(value, f"${known}")

    def modeled(self, name: str, args: list, keywords: dict) -> object:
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
        if name in ("timeit.timeit", "timeit.repeat", "timeit.Timer"):
            # stmt and setup: Python code or callables. Code runs in timeit's own namespace, setup first:
            # what setup imports or assigns, stmt uses (setup="import os").
            setup, stmt = self.arg(args, keywords, 1, "setup"), first if args else keywords.get("stmt")
            if isinstance(setup, (Str, Code)) and isinstance(stmt, (Str, Code)) and \
                    setup.text.known is not None and stmt.text.known is not None:
                self.python(setup.text.known + "\n" + stmt.text.known, "timed code", None)
                return UNKNOWN
            for value in (setup, stmt):
                if value is None:
                    continue
                if isinstance(value, (Str, Code)) and value.text.known is not None:
                    self.python(value.text.known, "timed code", None)
                elif isinstance(value, (Str, Code)):
                    self.unavailable("code it times (" + value.text.describe() + ")")
                else:
                    self.escape(name, value)
            return UNKNOWN
        if name in _TEMPFILE:
            return self.tempfile(name, args, keywords)
        if name in ("exec", "eval", "builtins.exec", "builtins.eval"):
            source = first
            if isinstance(source, (Str, Code)) and source.text.known is not None:
                # Without globals (exec(code)), the code runs with the caller's names and may add to them;
                # with them (exec(code, {})), it starts from those, which are not followed: from none.
                given = len(args) > 1 or "globals" in keywords or "locals" in keywords
                self.python(source.text.known, "evaluated code", None if given else self.scope)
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
        if name in ("os.path.expanduser",) and isinstance(first, (Str, PathV)):
            return Str(self.expanduser(first.text))
        if name in ("os.path.dirname", "os.path.basename", "posixpath.dirname", "posixpath.basename",
                    "ntpath.dirname", "ntpath.basename") and isinstance(first, (Str, PathV)):
            split = _path_split(first.text, self.windows or name.startswith("ntpath"))
            if split is None:
                return Str(Text.opaque(TextKind.ANY, f"{name.rsplit('.', 1)[1]} of {first.text.describe()}"))
            return Str(split[0] if name.endswith("dirname") else split[1])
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
            if self.missing(source) and not tree:
                pass                     # the source is missing: shutil.copy raises, nothing is written
            elif isinstance(destination, (Str, PathV)):
                # The copy holds what the source holds (credentials.write of a copied secret).
                copied = Value.of(self.content(source.text).text) if isinstance(source, (Str, PathV)) and not tree \
                    else Value.opaque(TextKind.ANY, "copied data")
                self.add(Action.WRITE, destination.text, recursive=tree, content=copied)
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
        elif name == "print" and isinstance(keywords.get("file"), Handle):
            # print(..., file=f): the words, joined by sep and ended by end, are written to f.
            sep, end = keywords.get("sep", Str(Text.literal(" "))), keywords.get("end", Str(Text.literal("\n")))
            pieces: list = []
            for index, arg in enumerate(args):
                if index:
                    pieces.append(sep)
                pieces.append(arg)
            pieces.append(end)
            texts = [p.text if isinstance(p, Str) else Text.opaque(TextKind.ANY, "printed value") for p in pieces]
            self.method(keywords["file"], "write", [Str(concat(texts, self.call.limits.value_bytes, "printed text"))], {})
        elif name == "dict" and len(args) == 1 and isinstance(args[0], Ref) and args[0].name == "os.environ":
            return Inherited(tuple(keywords.items()))
        elif name == "print" and (keywords.get("file") is None or keywords.get("file") == Ref("sys.stdout")):
            # What the program shows: its standard output (credentials.read, environment values shown).
            sep, end = keywords.get("sep", Str(Text.literal(" "))), keywords.get("end", Str(Text.literal("\n")))
            for index, arg in enumerate(args):
                if index:
                    self.printed.append(self.text(sep, "a separator"))
                self.printed.append(self.text(arg, "a printed value"))
            self.printed.append(self.text(end, "a line end"))
        elif name in ("sys.stdout.write", "sys.stdout.writelines") and args:
            items = args[0].items if name.endswith("writelines") and isinstance(args[0], Seq) else args[:1]
            self.printed.extend(self.text(item, "written text") for item in items)
        elif name in ("print", "len", "repr", "list", "tuple"):
            return Seq(tuple(args)) if name in ("list", "tuple") and args and isinstance(args[0], Seq) else UNKNOWN
        else:
            return _NOT_MODELED
        return UNKNOWN

    def method(self, owner: object, name: str, args: list, keywords: dict) -> object:
        if isinstance(owner, (Inst, Super)):
            instance = owner if isinstance(owner, Inst) else owner.instance
            cls = owner.cls
            function = instance.attrs.get(name) if isinstance(instance, Inst) and isinstance(owner, Inst) else None
            if function is not None:
                return self.call_value(function, args, keywords)
            found = self._lookup(cls, name, after=cls if isinstance(owner, Super) else None)
            if isinstance(found, Func):
                owning = next((c for c in _classes(cls) if c.names.get(name) is found), cls)
                return self.method_call(owning, instance, found, args, keywords)
            return UNKNOWN
        if isinstance(owner, Dyn):
            if name == "get" and args:
                return self.namespace_item(owner, args[0])
            if name in ("update", "setdefault", "__setitem__", "pop", "clear"):
                self.report_dynamic(f"{owner.what}.{name}, which changes names at run time")
            return UNKNOWN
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
            elif name in ("exists", "is_file", "is_dir", "stat", "lstat", "iterdir", "is_symlink", "owner", "group",
                          "readlink", "is_socket", "is_fifo", "is_block_device", "is_char_device", "is_junction",
                          "walk"):
                self.add(Action.LIST, owner.text, recursive=name == "walk")
            elif name in ("glob", "rglob"):
                pattern = first.text if isinstance(first, Str) else Text.opaque(TextKind.ANY, "a pattern")
                self.add(Action.SEARCH, self.join([owner.text, pattern]), recursive=name == "rglob")
            elif name == "open":
                mode = self.arg(args, keywords, 0, "mode")
                return self.open(owner, mode if mode is not None else Str(Text.literal("r")))
            elif name in ("joinpath",):
                return PathV(self.join([owner.text, *(self.text(a, "a path part") for a in args)]))
            elif name == "expanduser":
                return PathV(self.expanduser(owner.text))
            elif name in ("resolve", "absolute"):
                return owner
            elif name in ("symlink_to", "hardlink_to"):
                self.link(first, owner, symbolic=name == "symlink_to")
            elif name == "link_to":
                self.link(owner, first, symbolic=False)
            elif name in ("with_name", "with_suffix", "with_stem", "relative_to"):
                return PathV(Text.opaque(TextKind.ANY, "a computed path"))
            elif name not in _PURE_PATH_METHODS:
                self.report_api(f"pathlib.Path.{name}")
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
        # Its source is the file: what is shown of it may hold the file's secrets (credentials.read).
        source = path.known if isinstance(path, FsPath) else None
        return Str(Text.opaque(TextKind.ANY, f"content of {text.describe()}", source), text.describe())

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

    def tempfile(self, name: str, args: list, keywords: dict) -> object:
        """tempfile: a new file or folder named PREFIX + random + SUFFIX in
        ``dir`` (by default $TMPDIR, else /tmp). NamedTemporaryFile and
        TemporaryFile return a file opened for writing; TemporaryDirectory
        removes only what it made."""
        directory_index, suffix_index = _TEMPFILE[name]
        directory = self.arg(args, keywords, directory_index, "dir")
        if directory is None or (isinstance(directory, Const) and directory.value is None):
            tmp = self.call.env.get("TMPDIR") if not self.windows else None
            folder = tmp.single if tmp is not None and tmp.single is not None else \
                Text.literal("/tmp") if not self.windows else Text.opaque(TextKind.ANY, "the temporary directory")
        else:
            folder = self.text(directory, "a directory")
        suffix = self.arg(args, keywords, suffix_index, "suffix")
        prefix = self.arg(args, keywords, suffix_index + 1, "prefix")
        part = (self.text(prefix, "a prefix") if prefix is not None and not isinstance(prefix, Const) else
                Text.literal("tmp")) + Text.opaque(TextKind.SAFE, "random characters") + \
            (self.text(suffix, "a suffix") if suffix is not None and not isinstance(suffix, Const) else Text.literal(""))
        path = self.join([folder, part])
        if name in ("tempfile.mkdtemp", "tempfile.TemporaryDirectory"):
            self.add(Action.CREATE, path, created=FileKind.DIRECTORY)
            return Str(path)
        if name == "tempfile.mkstemp":
            self.add(Action.CREATE, path, created=FileKind.FILE)
            return Seq((UNKNOWN, Str(path)))
        return self.open(Str(path), Str(Text.literal("w+b")))

    def python(self, source: str, what: str, scope: dict | None = None) -> None:
        if self.depth >= self.call.limits.depth:
            self.coverage.stopped = True
            self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.BUDGET_EXCEEDED,
                                                                     f"{self.origin}: {what}"), reach=self.reach))
            return
        inner = PythonAnalysis(self.call, origin=self.origin, depth=self.depth + 1)
        inner.cwd = self.cwd
        inner.possible = 1 if self.reach is Reach.POSSIBLE else 0
        if not inner.run(source, scope):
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
        given = keywords.get("env")
        saved = self.child_env, self.child_overrides
        self.child_env = _child_env(given)
        self.child_overrides = _env_entries(given.entries) if isinstance(given, Inherited) else ()
        try:
            return self._subprocess(command, keywords, shell=shell)
        finally:
            self.child_env, self.child_overrides = saved

    def _subprocess(self, command: object, keywords: dict, *, shell: object) -> object:
        if isinstance(command, Alt) or isinstance(command, Seq) and any(isinstance(w, Alt) for w in command.items):
            # A command with a few alternatives (a word that is "/" or "build"): each may run.
            choices = list(command.items) if isinstance(command, Alt) else _seq_choices(command)
            if choices is not None:
                self.possible += 1
                try:
                    for choice in choices:
                        self.subprocess(choice, keywords, shell=shell)
                finally:
                    self.possible -= 1
                return UNKNOWN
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
                built = None if code is None or self.windows else _shell_with_variables(code)
                if built is not None:
                    # The rest of the command is known: run it with each unknown piece a variable.
                    script, values = built
                    run = self.shell_run(script, folder, stdin_value, False)
                    self.add_run(dataclasses.replace(run, env=run.env + values))
                return UNKNOWN
            self.add_run(self.shell_run(code.known, folder, stdin_value, certain))
            return UNKNOWN
        words = [command] if isinstance(command, (Str, PathV)) else list(command.items) \
            if isinstance(command, Seq) else None
        if not words:
            if words is None:
                self.unresolved("a command built at run time")
            return UNKNOWN
        if self.windows and len(words) == 1 and isinstance(words[0], Str) and words[0].text.known is not None:
            # A Windows command line: the program parses it itself, like cmd would.
            self.add_run(self.shell_run(words[0].text.known, folder, stdin_value, certain))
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
            self.add_run(self.shell_run(line, folder, stdin_value, certain))
            return UNKNOWN
        run = argv_run(tuple(args), stdin=stdin_value, directory=folder)
        positional = tuple(split_empty(v, self.call.limits) for v in run.positional)   # "x" + unknown may be "x"
        self.add_run(CodeRun(run.code, run.stdin, certain, run.language, positional, run.env))
        return UNKNOWN

    def add_run(self, run: CodeRun) -> None:
        """A child process: it gets the variables the code set in os.environ,
        or only those of ``env=`` when the call gives them."""
        if self.child_env is not None:
            self.runs.append(dataclasses.replace(run, env=self.child_env + run.env, clean_env=True))
            return
        if self.child_overrides:
            run = dataclasses.replace(run, env=self.child_overrides + run.env)
        if self.environ:
            given = dict(run.env)
            env = tuple((k, Value.of(v)) for k, v in self.environ.items() if k not in given) + run.env
            run = dataclasses.replace(run, env=env)
        self.runs.append(run)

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


def _child_env(value: object) -> tuple[tuple[str, Value], ...] | None:
    """``env={...}``: the child's whole environment, when its keys are
    known (values may not be); None when not given or not known (the child
    then inherits, as without env=)."""
    value = _constant_dict(value)
    if not isinstance(value, Obj):
        return None
    return _env_entries(value.entries)


def _env_entries(entries: tuple) -> tuple[tuple[str, Value], ...]:
    return tuple((key, Value.of(item.text) if isinstance(item, (Str, PathV)) else
                  Value.opaque(TextKind.ANY, f"${key}")) for key, item in entries)


def _path_split(text: Text, windows: bool) -> tuple[Text, Text] | None:
    """(dirname, basename) of a path text, as ``os.path.split``; None when
    the text after its last separator is not known (or it has none and is
    not known)."""
    separators = "\\/" if windows else "/"
    segments = list(text.segments)
    if text.known is not None:
        known = text.known
        cut = max(known.rfind(c) for c in separators)
        if cut < 0:
            return Text.literal(""), text
        head = known[:cut + 1]
        stripped = head.rstrip(separators)
        root = len(stripped) == 0 or windows and len(stripped) == 2 and stripped[1] == ":"
        return Text.literal(head if root else stripped), Text.literal(known[cut + 1:])
    if not segments or not isinstance(segments[-1], str):
        return None
    last = segments[-1]
    cut = max(last.rfind(c) for c in separators)
    if cut < 0:
        return None
    head = Text((*segments[:-1], last[:cut]))
    return head, Text.literal(last[cut + 1:])


def _constant_dict(value: object) -> object:
    """A dict of constants evaluates to its JSON text (as ``json=`` sends
    it); as ``**kwargs`` it is the dict again: ``Obj`` of its entries."""
    known = value.text.known if isinstance(value, Str) else None
    if known is None or not known.startswith("{"):
        return value
    try:
        loaded = json.loads(known)
    except ValueError:
        return value
    if not isinstance(loaded, dict):
        return value
    return Obj(tuple((key, Str(Text.literal(item)) if isinstance(item, str) else
                      Const(item) if item is None or isinstance(item, (bool, int, float)) else UNKNOWN)
                     for key, item in loaded.items()))


def _truth(value: object) -> bool | None:
    """Whether a value is true, when known (Python's and JavaScript's rules
    agree on these: "" and 0 are false, a non-empty string is true)."""
    if isinstance(value, Const):
        return bool(value.value)
    if isinstance(value, (Str, PathV)) and value.text.known is not None:
        return bool(value.text.known)
    return None


def _chosen(value: object, stop: bool) -> object | None:
    """An operand of unknown truth as ``a or b`` (``stop`` True) gives it:
    only when it is true, so not empty. ``a and b`` gives it only when it is
    false: nothing a later call can use (None)."""
    if not stop:
        return None
    if isinstance(value, Str) and value.text.known is None:
        segments = value.text.segments
        if len(segments) == 1 and isinstance(segments[0], Opaque):
            return Str(Text((dataclasses.replace(segments[0], kind=TextKind.NONEMPTY),)))
        return value
    if value is UNKNOWN:
        return Str(Text.opaque(TextKind.NONEMPTY, "a value that is set"))
    return value


def _returned(values: list, fallthrough: object) -> object:
    """What a call returns: any of its returns that ran (one in a branch may
    or may not), and ``fallthrough`` when the body can end without one. None
    goes when there are other values: passed on it fails (``os.remove(None)``
    raises, ``if p:`` is false), so only the others can do something."""
    values = list(values) + ([fallthrough] if fallthrough is not None else [])
    if not values:
        return Const(None)
    kept = [v for v in values if v != Const(None)]
    return _alternatives(kept or values)


def _seq_choices(command: Seq) -> list[Seq] | None:
    """The argument lists a list with alternative words stands for (None: too many)."""
    choices: list[tuple] = [()]
    for word in command.items:
        options = word.items if isinstance(word, Alt) else (word,)
        choices = [(*c, o) for c in choices for o in options]
        if len(choices) > _ALTERNATIVES:
            return None
    return [Seq(c) for c in choices]


def _empty_pieces(text: Text, limits) -> list[Text]:  # type: ignore[no-untyped-def]
    """The path with one or more of its unknown pieces empty, when it has
    other text too (an empty path names nothing)."""
    if not any(isinstance(s, Opaque) and s.kind is TextKind.ANY for s in text.segments) or len(text.segments) < 2:
        return []
    out = []
    for option in split_empty(Value.of(text), limits):
        if any(isinstance(s, Opaque) and s.kind is TextKind.ANY for s in text.segments) and option.segments \
                and len(option.segments) < len(text.segments):
            out.append(option)
    return out


def _shell_with_variables(code: Text) -> tuple[str, tuple[tuple[str, Value], ...]] | None:
    """POSIX shell code with unknown pieces (``f"rm -rf {x}/*"``): each piece
    becomes a variable the code expands where the piece is, None when the code
    is all unknown. Inside single quotes the quotes are closed around it."""
    script: list[str] = []
    values: list[tuple[str, Value]] = []
    quote = ""
    escaped = False
    for segment in code.segments:
        if isinstance(segment, Opaque):
            name = f"__CI_PIECE{len(values)}"
            values.append((name, Value((Text((segment,)),))))
            script.append(f"'\"${{{name}}}\"'" if quote == "'" else f"${{{name}}}")
            escaped = False
            continue
        piece = Text((segment,)).known
        if piece is None:                       # a glob of known text
            return None
        for char in piece:
            if escaped:
                escaped = False
            elif quote == "'":
                quote = "" if char == "'" else quote
            elif char == "\\":
                escaped = True
            elif char in "'\"" and quote in ("", char):
                quote = char if quote == "" else ""
        script.append(piece)
    if not values or not "".join(script).strip(" ${}_CIPEC0123456789"):
        return None
    return "".join(script), tuple(values)


_PURE_PATH_METHODS = frozenset({"as_posix", "as_uri", "is_absolute", "is_relative_to", "match", "full_match",
                                "is_reserved", "parts", "joinpath", "with_segments", "__str__", "__fspath__",
                                "is_mount", "samefile", "exists", "is_file", "is_dir", "is_symlink"})


def _classes(cls: Cls) -> list[Cls]:
    out: list[Cls] = []

    def walk(c: Cls) -> None:
        if c not in out and len(out) < 32:
            out.append(c)
            for base in c.bases:
                walk(base)
    walk(cls)
    return out


def _matches(value: object, expected: object) -> bool | None:
    """Whether an argument equals a policy's ``when``; None: not known."""
    if isinstance(value, Const):
        return value.value == expected and type(value.value) is type(expected) or (
            isinstance(expected, (int, float)) and not isinstance(expected, bool) and value.value == expected)
    if isinstance(value, Str) and value.text.known is not None:
        return value.text.known == expected if isinstance(expected, str) else False
    return None


def _arity(value: object) -> int:
    """How many positional arguments a call of ``value`` takes (no defaults)."""
    function = value
    skip = 0
    if isinstance(value, Bound) and isinstance(value.owner, Inst):
        member = value.owner.attrs.get(value.name)
        function, skip = (member, 0) if member is not None else (None, 1)
        if function is None:
            cls = value.owner.cls
            function = next((c.names[value.name] for c in (cls, *cls.bases) if value.name in c.names), None)
    elif isinstance(value, Cls):
        function, skip = value.names.get("__init__"), 1
    elif isinstance(value, Inst):
        function, skip = value.cls.names.get("__call__"), 1
    if not isinstance(function, Func):
        return 0
    parameters = getattr(function.node, "args", None)
    if not isinstance(parameters, ast.arguments):
        return 4                       # JavaScript: extra arguments are ignored
    positional = parameters.posonlyargs + parameters.args
    return max(len(positional) - len(parameters.defaults) - skip, 0)


def _callee(function: object) -> str:
    if isinstance(function, Ref):
        return function.name
    if isinstance(function, Bound):
        return f"a method ({function.name})"
    return "a function the analysis does not follow"


def _follows_arguments(function: object) -> bool:
    """Whether the analysis follows what a call does with its arguments: a
    function defined here, one modeled to call what it is given, or one that
    never calls what it is given."""
    if isinstance(function, (Func, Cls, Partial, Super)):
        return True
    if isinstance(function, Bound):
        return isinstance(function.owner, (Inst, Super, Str, Handle, Reader))
    if isinstance(function, Inst):
        return True
    if isinstance(function, Ref):
        return True                    # library() judges it: modeled, or its arguments escape
    return False


_CALLBACK_KEYWORDS = frozenset({"preexec_fn", "onerror", "onexc", "copy_function", "ignore", "object_hook",
                                "default", "key", "target", "callback", "filter"})
_DATA_NAMES = frozenset({"os.environ", "os.environb", "os.sep", "os.altsep", "os.extsep", "os.linesep",
                         "os.pathsep", "os.curdir", "os.pardir", "os.devnull", "os.name", "sys.argv", "sys.path",
                         "sys.platform", "sys.version", "sys.version_info", "sys.maxsize", "sys.byteorder",
                         "sys.stdin", "sys.stdout", "sys.stderr", "sys.modules", "sys.flags", "sys.prefix",
                         "sys.executable", "sys.implementation", "sys.float_info"})


def _is_data(name: str) -> bool:
    """A constant or a data object, not a function: os.O_RDONLY, subprocess.PIPE,
    signal.SIGTERM, sys.argv."""
    last = name.rsplit(".", 1)[-1]
    return name in _DATA_NAMES or (last.isupper() and len(last) > 1) or name.startswith(
        ("sys.stdout.", "sys.stderr.", "sys.stdin.", "os.environ."))


_HIGHER_ORDER = frozenset({"map", "filter", "sorted", "min", "max", "functools.reduce", "functools.partial",
                           "threading.Thread", "multiprocessing.Process", "threading.Timer", "asyncio.to_thread",
                           "atexit.register", "signal.signal", "getattr", "setattr", "delattr", "vars"})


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


def _relevant_node(node: ast.AST) -> bool:
    """What the analysis must process: statements and expressions (not
    operators, contexts, or the containers between them)."""
    return isinstance(node, (ast.stmt, ast.expr))


def _larger_than(tree: ast.AST, nodes: int) -> bool:
    """Whether ``tree`` has more than ``nodes`` nodes (Load and Store marks not counted)."""
    count = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.expr_context):
            count += 1
            if count > nodes:
                return True
    return False


def _own_statements(body: list[ast.stmt]) -> list[ast.stmt]:
    """A function's statements, nested blocks included, without the
    functions and classes it defines (their global statements are theirs)."""
    found, stack = [], list(body)
    while stack:
        statement = stack.pop()
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        found.append(statement)
        for child in ast.iter_child_nodes(statement):
            if isinstance(child, ast.stmt):
                stack.append(child)
            elif isinstance(child, ast.excepthandler) or type(child).__name__ == "match_case":
                stack.extend(c for c in ast.iter_child_nodes(child) if isinstance(c, ast.stmt))
    return found
