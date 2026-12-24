"""GNU make: the Makefile is read (full effort), evaluated as make does,
and the recipes it would run are analyzed as one shell script.

Reading. ``-C DIR`` first, then ``-f FILE`` (each), else the first of
GNUmakefile, makefile, Makefile. A makefile whose content is not known
(no evidence, lower effort, a budget) runs code that is not analyzed:
execution.code-unavailable, possible when it may not exist.

Evaluating. Logical lines (backslash-newline), comments, variables of both
flavors (``=``, ``:=``/``::=``/``:::=``, ``?=``, ``+=``, ``!=``, ``define``,
``override``, ``export``/``unexport``, command-line ``VAR=value``),
conditionals, ``include`` (``-include``, ``sinclude``), explicit, pattern,
static pattern, double-colon and old-style suffix rules, target- and
pattern-specific variables, special targets (.PHONY, .ONESHELL, .IGNORE,
.POSIX, .SUFFIXES, .DEFAULT_GOAL, .RECIPEPREFIX, SHELL, .SHELLFLAGS), the
built-in C rules unless ``-r``, automatic variables and the text,
file-name, conditional, ``call``, ``foreach``, ``eval``, ``shell`` and
control functions.

A variable the makefile does not set comes from the environment, which is
not known (as for the shell): in a recipe it is ``${NAME}`` (``?=``:
``${NAME-default}``); where make needs its text (a condition, a target
name) it is not known. A condition that cannot be decided evaluates both
ways (each a "world", at most :data:`_WORLDS`); the script then takes either.

Running. The goals (else the default goal) are built depth first: the
prerequisites, then the recipe, each line a subshell of the script; a line
that fails stops make (exit 2), unless ``-`` / ``-i`` / ``-k`` / .IGNORE.
A recipe runs for sure when its target is phony, missing, forced (``-B``)
or a prerequisite was remade; else only possibly (its target may be up to
date). ``-n``/``-q`` run only the lines that make runs anyway (``+``,
``$(MAKE)``), ``-t`` touches. ``$(shell CMD)`` runs CMD: while reading,
before the recipes; inside a recipe it is ``$(CMD)``. What cannot be known
(a recipe line built from an unknown value, a shell not modeled) is code
that is not analyzed.

A makefile make rejects (missing separator, unterminated conditional or
reference, a recipe before the first target) is execution.syntax-error and
runs nothing; a goal or prerequisite with no rule and no file is
execution.broken ("No rule to make target").
"""
from __future__ import annotations

import posixpath
import re
import shlex
from dataclasses import dataclass, field, replace
from typing import Callable

from ..core.effects import Action, Effect, Reach
from ..core.evidence import FileKind, Stat
from ..core.paths import FsPath
from ..core.state import Status
from ..core.targets import UnknownReason, UnknownTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CodeRun, CommandResult, Invocation, broken, information, unmodeled_options
from .cat import read_target

_MAKE_VALUED = {"-C", "--directory", "-f", "--file", "--makefile", "-I", "--include-dir", "-o", "--old-file",
                "--assume-old", "-W", "--what-if", "--new-file", "--assume-new", "-l", "--load-average",
                "--output-sync", "-O", "--debug", "--eval", "--jobserver-style", "--shuffle", "-j", "--jobs"}
_MAKE_FLAGS = {"-k", "--keep-going", "-s", "--silent", "--quiet", "-n", "--dry-run", "--just-print", "--recon",
               "-B", "--always-make", "-e", "--environment-overrides", "-i", "--ignore-errors", "-r",
               "--no-builtin-rules", "-R", "--no-builtin-variables", "-S", "--no-keep-going", "--stop",
               "--no-print-directory", "-w", "--print-directory", "-p", "--print-data-base", "-d", "-L",
               "--check-symlink-times", "--warn-undefined-variables", "--trace", "-q", "--question", "-t",
               "--touch", "-h", "--help", "-v", "--version", "--no-silent"}
# Short options taking a value; -j, -l and -O only attached ("-j4"), or -j alone.
_SHORT_VALUED = set("CfIoWl")
_OPTIONAL = {"-j", "--jobs", "-l", "--load-average", "-O", "--output-sync", "--debug", "--shuffle"}

_WORLDS = 8               # conditions that cannot be decided: at most this many readings
_INCLUDES = 16            # include depth
_EXPANSION = 1 << 16      # characters an expansion may produce
_DEPTH = 64               # nested expansions (recursive variables, call)

ENV = "\x00"              # \x00NAME\x00 or \x00NAME\x02DEFAULT\x00: a variable of the environment
SUB = "\x01"              # \x01CODE\x01: the output of shell code ($(shell) in a recipe)
DEFAULT = "\x02"

_SUFFIXES = (".out .a .ln .o .c .cc .C .cpp .p .f .F .m .r .y .l .ym .yl .s .S .mod .sym .def .h .info .dvi "
             ".tex .texinfo .texi .txinfo .w .ch .web .sh .elc .el").split()
_SHELLS = {"/bin/sh", "sh", "/bin/bash", "bash", "/usr/bin/bash", "/usr/bin/sh", "/usr/bin/env bash",
           "/bin/dash", "dash"}


class MakeError(Exception):
    """make stops reading: a syntax error, or $(error)."""

    def __init__(self, message: str, *, syntax: bool = True):
        super().__init__(message)
        self.message = message
        self.syntax = syntax


class Undecided(Exception):
    """A condition whose value is not known."""


class Unresolved(Exception):
    """Something make needs to know is not known (a target's name)."""


def unknown(text: str | None) -> bool:
    return text is None or ENV in text or SUB in text


@dataclass(frozen=True)
class Var:
    value: str | None              # recursive: the text, expanded when used; simple: the value
    recursive: bool = True
    origin: str = "file"           # default, environment, file, command line, override, automatic
    exported: bool | None = None   # None: as make decides (the environment's, the command line's)


@dataclass
class Rule:
    prerequisites: list[str] = field(default_factory=list)
    order_only: list[str] = field(default_factory=list)
    recipe: list[str] | None = None
    double: list[tuple[list[str], list[str]]] = field(default_factory=list)   # double-colon rules: (prereqs, recipe)
    stem: str | None = None        # a static pattern rule's stem
    unresolved: bool = False       # a prerequisite whose name is not known
    grouped: tuple[str, ...] = ()  # a&b&: one run makes them all


@dataclass
class Pattern:
    targets: list[str]
    prerequisites: list[str]
    order_only: list[str]
    recipe: list[str] | None
    builtin: bool = False


@dataclass
class Frame:
    lines: list[str]
    index: int
    name: str


@dataclass
class Cond:
    active: bool           # this branch is taken
    done: bool             # a branch of this conditional was taken
    outer: bool            # the enclosing context is active
    seen_else: bool = False


class World:
    """One reading of the makefiles."""

    def __init__(self) -> None:
        self.vars: dict[str, Var] = {}
        self.rules: dict[str, Rule] = {}
        self.patterns: list[Pattern] = []
        self.target_vars: dict[str, list[tuple[str, str, str]]] = {}     # target or %-pattern: (name, op, text)
        self.phony: set[str] = set()
        self.ignore: set[str] | None = set()       # None: all (.IGNORE without prerequisites)
        self.oneshell = False
        self.posix = False
        self.suffixes = list(_SUFFIXES)
        self.default_goal: str | None = None
        self.stack: list[Frame] = []
        self.conds: list[Cond] = []
        self.current: list[str] | None = None      # targets whose recipe the next recipe lines add to
        self.current_double = False
        self.shell_runs: list[str | None] = []    # $(shell) while reading, in order (None: code not known)
        self.makefiles: list[str] = []
        self.include_depth = 0
        self.export_all = False
        self.unexported: set[str] = set()
        self.failed: str | None = None             # make stopped reading: $(error), a missing include
        self.syntax: str | None = None
        self.unresolved: str | None = None
        self.started: set[str] = set()             # targets whose recipe the current rule line started
        self.pattern: Pattern | None = None        # the pattern rule the next recipe lines belong to

# Text helpers --------------------------------------------------------------------------------

def _closing(text: str, start: int) -> int:
    """The index of the parenthesis or brace closing the one at ``start``, else -1."""
    opening = text[start]
    closing = ")" if opening == "(" else "}"
    depth = 0
    i = start
    while i < len(text):
        c = text[i]
        if c == "$" and i + 1 < len(text) and text[i + 1] in "({":
            end = _closing(text, i + 1)
            if end < 0:
                return -1
            i = end + 1
            continue
        if c == opening:
            depth += 1
        elif c == closing:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _top_level(text: str, chars: str, start: int = 0) -> int:
    """The first of ``chars`` outside variable references, else -1."""
    i = start
    while i < len(text):
        c = text[i]
        if c == "$" and i + 1 < len(text):
            if text[i + 1] in "({":
                end = _closing(text, i + 1)
                if end < 0:
                    raise MakeError("unterminated variable reference")
                i = end + 1
            else:
                i += 2
            continue
        if c in chars:
            return i
        i += 1
    return -1


def _split_args(text: str, count: int) -> list[str]:
    """A function's arguments: split at top-level commas, at most ``count``."""
    out: list[str] = []
    depth = 0
    current = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "$" and i + 1 < len(text) and text[i + 1] in "({":
            end = _closing(text, i + 1)
            if end < 0:
                raise MakeError("unterminated variable reference")
            current.append(text[i:end + 1])
            i = end + 1
            continue
        if c in "({":
            depth += 1
        elif c in ")}":
            depth -= 1
        if c == "," and depth == 0 and len(out) < count - 1:
            out.append("".join(current))
            current = []
        else:
            current.append(c)
        i += 1
    out.append("".join(current))
    return out


def _strip_comment(line: str) -> str:
    out = []
    i = 0
    while i < len(line):
        c = line[i]
        if c == "\\" and i + 1 < len(line) and line[i + 1] == "#":
            out.append("#")
            i += 2
            continue
        if c == "#":
            break
        if c == "$" and i + 1 < len(line) and line[i + 1] in "({":
            end = _closing(line, i + 1)
            if end > 0:
                out.append(line[i:end + 1])
                i = end + 1
                continue
        out.append(c)
        i += 1
    return "".join(out)


def _match(pattern: str, name: str) -> str | None:
    """The stem when ``name`` matches the %-pattern."""
    if "%" not in pattern:
        return "" if pattern == name else None
    prefix, _, suffix = pattern.partition("%")
    if len(name) >= len(prefix) + len(suffix) and name.startswith(prefix) and name.endswith(suffix):
        return name[len(prefix):len(name) - len(suffix)]
    return None


def _apply(pattern: str, stem: str) -> str:
    return pattern.replace("%", stem, 1) if "%" in pattern else pattern


def _stem_of(pattern: str, name: str) -> str | None:
    """Pattern rules match a name with folders against a pattern without:
    the folder goes before the stem (``%.o`` and ``src/a.o``: stem ``a``, in ``src/``)."""
    stem = _match(pattern, name)
    if stem is not None or "/" in pattern or "/" not in name:
        return stem
    folder, _, base = name.rpartition("/")
    stem = _match(pattern, base)
    return None if stem is None else folder + "/" + stem


def _apply_stem(pattern: str, stem: str) -> str:
    if "/" in stem and "/" not in pattern:
        folder, _, base = stem.rpartition("/")
        return folder + "/" + _apply(pattern, base)
    return _apply(pattern, stem)


def _patsubst(pattern: str, replacement: str, word: str) -> str:
    stem = _match(pattern, word)
    if stem is None:
        return word
    return replacement.replace("%", stem, 1) if "%" in pattern else replacement


def _words(text: str) -> list[str]:
    return text.split()


def to_shell(text: str) -> str:
    """Recipe text: environment variables and command outputs in shell syntax."""
    def env(match: re.Match[str]) -> str:
        name, _, default = match.group(1).partition(DEFAULT)
        return "${%s-%s}" % (name, default) if DEFAULT in match.group(1) else "${%s}" % name
    text = re.sub(ENV + "([^" + ENV + "]*)" + ENV, env, text)
    return re.sub(SUB + "([^" + SUB + "]*)" + SUB, lambda m: "$(" + m.group(1) + "\n)", text)


# Built-in rules (GNU make 4.4, C and C++ only) ----------------------------------------------------

_BUILTIN_VARS = {
    "CC": "cc", "CXX": "g++", "CPP": "$(CC) -E", "AR": "ar", "ARFLAGS": "rv", "AS": "as", "RM": "rm -f",
    "LEX": "lex", "YACC": "yacc", "LD": "ld", "FC": "f77", "MAKEINFO": "makeinfo", "TEX": "tex",
    "COMPILE.c": "$(CC) $(CFLAGS) $(CPPFLAGS) $(TARGET_ARCH) -c",
    "COMPILE.cc": "$(CXX) $(CXXFLAGS) $(CPPFLAGS) $(TARGET_ARCH) -c",
    "COMPILE.cpp": "$(COMPILE.cc)",
    "LINK.c": "$(CC) $(CFLAGS) $(CPPFLAGS) $(LDFLAGS) $(TARGET_ARCH)",
    "LINK.cc": "$(CXX) $(CXXFLAGS) $(CPPFLAGS) $(LDFLAGS) $(TARGET_ARCH)",
    "LINK.cpp": "$(LINK.cc)",
    "LINK.o": "$(CC) $(LDFLAGS) $(TARGET_ARCH)",
    "OUTPUT_OPTION": "-o $@",
    ".SHELLFLAGS": "-c",
    "SHELL": "/bin/sh",
}
_BUILTIN_RULES = [
    Pattern(["%.o"], ["%.c"], [], ["$(COMPILE.c) $(OUTPUT_OPTION) $<"], True),
    Pattern(["%.o"], ["%.cc"], [], ["$(COMPILE.cc) $(OUTPUT_OPTION) $<"], True),
    Pattern(["%.o"], ["%.cpp"], [], ["$(COMPILE.cpp) $(OUTPUT_OPTION) $<"], True),
    Pattern(["%"], ["%.o"], [], ["$(LINK.o) $^ $(LOADLIBES) $(LDLIBS) -o $@"], True),
    Pattern(["%"], ["%.c"], [], ["$(LINK.c) $^ $(LOADLIBES) $(LDLIBS) -o $@"], True),
    Pattern(["%"], ["%.cc"], [], ["$(LINK.cc) $^ $(LOADLIBES) $(LDLIBS) -o $@"], True),
    Pattern(["%"], ["%.cpp"], [], ["$(LINK.cpp) $^ $(LOADLIBES) $(LDLIBS) -o $@"], True),
    Pattern(["(%)"], ["%"], [], ["$(AR) $(ARFLAGS) $@ $<"], True),
]


# The evaluator ------------------------------------------------------------------------------

_FUNCTIONS = {"subst", "patsubst", "strip", "findstring", "filter", "filter-out", "sort", "word", "wordlist",
              "words", "firstword", "lastword", "dir", "notdir", "suffix", "basename", "addsuffix", "addprefix",
              "join", "wildcard", "realpath", "abspath", "if", "or", "and", "foreach", "call", "value", "origin",
              "flavor", "shell", "error", "warning", "info", "eval", "file", "let", "intcmp", "guile"}


class Make:
    """GNU make (see the module's description)."""
    names = frozenset({"make", "gmake"})

    def run(self, call: Invocation) -> CommandResult:
        return _Run(call).run()


class _Run:
    def __init__(self, call: Invocation):
        self.call = call
        self.result = CommandResult(stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                                    stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"),
                                    status=Status.UNKNOWN)
        self.folder: str | None = None          # -C, joined; None: the working directory
        self.cmdline: dict[str, Var] = {}
        self.goals: list[str] = []
        self.flags: set[str] = set()
        self.files: list[Arg] = []
        self.eval_args: list[Arg] = []
        self.world: World = World()
        self.forks: list[World] = []
        self.recipe_mode = False                # expanding a recipe: $(shell) is $(...)
        self.auto: dict[str, str] = {}          # automatic variables
        self.overlay: dict[str, Var] = {}       # target-specific variables
        self.depth = 0
        self.params: list[list[str]] = []      # $(call) arguments
        self.pending_choices: list[bool] = []
        self.allow_fork = True
        self.evals: list[str] = []
        self.expanding: set[str] = set()        # recursive variables being expanded

    # Command line ----------------------------------------------------------------------------

    def parse_args(self) -> CommandResult | None:
        call = self.call
        unknown: list[str] = []
        args = list(call.args)
        operands: list[Arg] = []
        folders: list[Arg] = []
        ended = False
        while args:
            arg = args.pop(0)
            word = arg.known
            if ended or word is None or not word.startswith("-") or word == "-":
                operands.append(arg)
                continue
            if word == "--":
                ended = True
                continue
            if word.startswith("--"):
                name, eq, value = word.partition("=")
                if name in _MAKE_FLAGS:
                    self.flags.add(name)
                elif name in _MAKE_VALUED:
                    if not eq and name not in _OPTIONAL:
                        given = args.pop(0) if args else None
                    else:
                        given = Arg(Text.literal(value)) if eq else None
                    self.option(name, given, folders)
                else:
                    unknown.append(name)
                continue
            letters = word[1:]
            for index, letter in enumerate(letters):
                name = "-" + letter
                if letter in _SHORT_VALUED or letter in "jO":
                    rest = letters[index + 1:]
                    if rest:
                        given = Arg(Text.literal(rest))
                    elif letter in "jlO":
                        given = None
                    else:
                        given = args.pop(0) if args else None
                    self.option(name, given, folders)
                    break
                if name in _MAKE_FLAGS:
                    self.flags.add(name)
                else:
                    unknown.append(name)
        if unknown:
            return unmodeled_options(call, unknown)
        if self.flags & {"-h", "--help", "-v", "--version"}:
            return information(call)
        for folder in folders:
            if folder.known is None:
                return self.unavailable(f"the makefile in {folder.describe()}", possible=False)
            self.folder = folder.known if self.folder is None or folder.known.startswith("/") \
                else posixpath.join(self.folder, folder.known)
        for value in self.eval_args:
            if value.known is None:
                return self.unavailable("--eval " + value.describe(), possible=False)
            self.evals.append(value.known)
        for arg in operands:
            word = arg.known
            if word is not None and re.match(r"^[^\s=:$]+\s*(::?:?|\?|\+|!)?=", word):
                name, op, value = re.match(r"^([^\s=:$]+?)\s*(::?:?=|\?=|\+=|!=|=)(.*)$", word, re.S).groups()
                self.cmdline[name] = Var(value, recursive=op == "=", origin="command line")
            elif word is None and arg.text.segments and isinstance(arg.text.segments[0], str) \
                    and re.match(r"^[A-Za-z_][\w.]*=", arg.text.segments[0]):
                name = arg.text.segments[0].split("=", 1)[0]
                self.cmdline[name] = Var(None, recursive=False, origin="command line")
            elif word is None:
                return self.unavailable(f"the recipes of {arg.describe()}", possible=False)
            else:
                self.goals.append(word)
        return None

    def option(self, name: str, value: Arg | None, folders: list[Arg]) -> None:
        if name in ("-C", "--directory") and value is not None:
            folders.append(value)
        elif name in ("-f", "--file", "--makefile") and value is not None:
            self.files.append(value)
        elif name == "--eval" and value is not None:
            self.eval_args.append(value)

    # Evidence --------------------------------------------------------------------------------

    def path(self, name: str) -> Text:
        if name.startswith("/") or self.folder is None:
            return Text.literal(name)
        return Text.literal(posixpath.join(self.folder, name))

    def stat(self, name: str) -> FileKind | None:
        target = self.call.paths.target(self.path(name))
        path = getattr(target, "path", None)
        info = self.call.fs.stat(path) if isinstance(path, FsPath) else None
        return info.kind if isinstance(info, Stat) else None

    def read(self, name: str) -> str | None | bool:
        """The file's text; None when not known; False when it is missing."""
        holder = CommandResult()
        content, status = read_target(self.call, self.path(name), holder)
        self.result.effects.extend(holder.effects)
        if status is Status.FAILURE:
            return False
        return content.single.known if content.single is not None else None

    def broken(self, problem: str) -> CommandResult:
        result = broken(self.call, problem)
        result.effects[:0] = self.result.effects
        return result

    def unavailable(self, what: str, *, possible: bool) -> CommandResult:
        self.result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
            UnknownReason.CODE_UNAVAILABLE, f"{self.call.name}: {what}"),
            reach=Reach.POSSIBLE if possible else Reach.CERTAIN))
        return self.result

    # Main ------------------------------------------------------------------------------------

    def run(self) -> CommandResult:
        stop = self.parse_args()
        if stop is not None:
            return stop
        makeflags = self.call.env.get("MAKEFLAGS")
        known = makeflags.single.known if makeflags is not None and makeflags.single is not None else None
        if known:
            first = known.split()[0] if known.split() else ""
            if not first.startswith("-") and "=" not in first:
                self.flags |= {"-" + c for c in first if "-" + c in _MAKE_FLAGS}
        if self.folder is not None:
            self.result.effects.append(Effect(Action.READ, self.call.paths.target(Text.literal(self.folder))))
        texts: list[tuple[str, str]] = []
        if self.files:
            for given in self.files:
                if given.known is None:
                    return self.unavailable(f"the makefile {given.describe()}", possible=False)
                if given.known == "-":
                    stdin = self.call.stdin.single
                    if stdin is None or stdin.known is None:
                        return self.unavailable("the makefile on standard input", possible=False)
                    texts.append(("-", stdin.known))
                    continue
                text = self.read(given.known)
                if text is False:
                    return self.broken(f"{given.known}: No such file or directory")
                if text is None:
                    return self.unavailable(f"the recipes of the makefile {given.known}", possible=False)
                texts.append((given.known, text))
        else:
            possible = False
            for name in ("GNUmakefile", "makefile", "Makefile"):
                kind = self.stat(name)
                if kind is FileKind.MISSING:
                    continue
                text = self.read(name)
                if text is False:
                    continue
                if text is None:
                    what = "the recipes of " + (" ".join(self.goals) or "the default goal")
                    return self.unavailable(what, possible=possible or kind is None)
                texts.append((name, text))
                break
            if not texts and not self.goals:
                return self.broken("*** No targets specified and no makefile found.  Stop.")
        return self.evaluate(texts)

    def initial(self, texts: list[tuple[str, str]]) -> World:
        world = World()
        builtin_vars = not self.flags & {"-R", "--no-builtin-variables"}
        for name, var in _BUILTIN_VARS.items():
            if builtin_vars or name in ("SHELL", ".SHELLFLAGS"):
                world.vars[name] = Var(var, origin="default")
        world.vars["MAKE"] = Var(self.call.name, origin="default")
        world.vars["MAKECMDGOALS"] = Var(" ".join(self.goals), recursive=False, origin="default")
        cwd = self.call.cwd.known
        if cwd is not None:
            world.vars["CURDIR"] = Var(posixpath.normpath(posixpath.join(cwd, self.folder or ".")),
                                       recursive=False, origin="default")
        if not self.flags & {"-r", "--no-builtin-rules"}:
            world.patterns = list(_BUILTIN_RULES)
        frames = [Frame(text.split("\n"), 0, name) for name, text in texts]
        frames += [Frame(value.split("\n"), 0, "--eval") for value in self.evals]
        world.stack = list(reversed(frames))
        world.makefiles = [name for name, _ in texts if name != "-"]
        world.vars["MAKEFILE_LIST"] = Var(" ".join(world.makefiles), recursive=False, origin="default")
        return world

    def evaluate(self, texts: list[tuple[str, str]]) -> CommandResult:
        """Read the makefiles once per reading: a reading is the choices
        made, in order, for the conditions that cannot be decided."""
        pending: list[list[bool]] = [[]]
        finished: list[World] = []
        while pending:
            choices = pending.pop(0)
            world = self.initial(texts)
            self.world = world
            self.pending_choices = list(choices)
            try:
                while world.stack:
                    frame = world.stack[-1]
                    if frame.index >= len(frame.lines):
                        world.stack.pop()
                        continue
                    self.line(frame)
                if world.conds:
                    raise MakeError("missing 'endif'")
            except Undecided:
                if len(finished) + len(pending) + 2 > _WORLDS:
                    world.unresolved = "conditions that cannot be decided"
                    finished.append(world)
                else:
                    pending += [choices + [True], choices + [False]]
                continue
            except MakeError as error:
                if error.syntax:
                    world.syntax = error.message
                else:
                    world.failed = error.message
            except Unresolved as error:
                world.unresolved = str(error)
            finished.append(world)
        return self.finish(finished)

    # Reading ---------------------------------------------------------------------------------

    def choose(self) -> bool:
        if self.pending_choices:
            return self.pending_choices.pop(0)
        if not self.allow_fork:
            raise Unresolved("a condition that cannot be decided inside $(eval)")
        raise Undecided

    def line(self, frame: Frame) -> None:
        world = self.world
        start = frame.index
        raw = frame.lines[start]
        prefix = self.recipe_prefix()
        active = all(c.active for c in world.conds)
        in_rule = world.current is not None and (bool(world.current) or world.pattern is not None)
        is_recipe = raw.startswith(prefix) and in_rule
        if not is_recipe and raw.startswith(prefix) and active:
            stripped = raw[len(prefix):].strip()
            if stripped and not stripped.startswith("#") and not self._directive(stripped):
                if self._is_assignment_or_rule(stripped):
                    is_recipe = False
                else:
                    frame.index += 1
                    raise MakeError("recipe commences before first target")
        # Join continuation lines.
        text = raw
        index = start
        while _continues(text) and index + 1 < len(frame.lines):
            index += 1
            following = frame.lines[index]
            if is_recipe:
                text = text + "\n" + (following[len(prefix):] if following.startswith(prefix) else following)
            else:
                text = text[:-1].rstrip() + " " + following.lstrip()
        frame.index = index + 1
        if is_recipe:
            if not active:
                return
            body = text[len(prefix):]
            self.add_recipe(body)
            return
        if text.endswith("\\") and not is_recipe:
            text = text[:-1]
        stripped_full = text.strip()
        if not stripped_full or stripped_full.startswith("#"):
            return
        logical = _strip_comment(text).strip()
        if not logical:
            return
        if self.conditional(logical, active):
            return
        if not active:
            if re.match(r"^(override\s+|export\s+|private\s+)*define(\s|$)", logical):
                self.skip_define(frame)
            return
        self.statement(logical, frame)

    def recipe_prefix(self) -> str:
        var = self.world.vars.get(".RECIPEPREFIX")
        value = var.value if var is not None else None
        return value[0] if value else "\t"

    @staticmethod
    def _directive(text: str) -> bool:
        return bool(re.match(r"^(ifeq|ifneq|ifdef|ifndef|else|endif|define|endef|include|-include|sinclude|"
                             r"override|export|unexport|undefine|vpath|private)(\s|$)", text))

    @staticmethod
    def _is_assignment_or_rule(text: str) -> bool:
        try:
            return _top_level(text, "=:") >= 0
        except MakeError:
            return False

    # Conditionals ----------------------------------------------------------------------------

    def conditional(self, text: str, active: bool) -> bool:
        world = self.world
        match = re.match(r"^(ifeq|ifneq|ifdef|ifndef)(\s+|(?=[(\"']))(.*)$", text)
        if match:
            outer = active
            if not outer:
                world.conds.append(Cond(False, True, False))
                return True
            world.conds.append(Cond(False, False, True))
            taken = self.decide(match.group(1), match.group(3))
            world.conds[-1].active = taken
            world.conds[-1].done = taken
            return True
        match = re.match(r"^else(\s+(.*))?$", text)
        if match:
            if not world.conds:
                raise MakeError("extraneous 'else'")
            cond = world.conds[-1]
            rest = (match.group(2) or "").strip()
            if cond.seen_else and not rest:
                raise MakeError("only one 'else' per conditional")
            if not rest:
                cond.seen_else = True
            if not cond.outer or cond.done:
                cond.active = False
                return True
            if rest:
                inner = re.match(r"^(ifeq|ifneq|ifdef|ifndef)(\s+|(?=[(\"']))(.*)$", rest)
                if not inner:
                    raise MakeError("extraneous text after 'else' directive")
                taken = self.decide(inner.group(1), inner.group(3))
            else:
                taken = True
            cond.active = taken
            cond.done = taken
            return True
        if re.match(r"^endif(\s|$)", text):
            if not world.conds:
                raise MakeError("extraneous 'endif'")
            world.conds.pop()
            return True
        return False

    def decide(self, kind: str, rest: str) -> bool:
        if kind in ("ifdef", "ifndef"):
            name = self.expand(rest.strip())
            if unknown(name):
                return self.choose()
            assert name is not None
            var = self.lookup_var(name.strip())
            if var is None:
                env = self.call.env.get(name.strip())
                if env is not None and env.single is not None and env.single.known is not None:
                    defined = env.single.known != ""
                else:
                    return self.choose()
            else:
                defined = var.value is None or var.value != ""
                if var.value is None:
                    return self.choose()
            return defined if kind == "ifdef" else not defined
        args = _condition_args(rest)
        if args is None:
            raise MakeError(f"invalid syntax in conditional")
        left, right = (self.expand(a) for a in args)
        if unknown(left) or unknown(right):
            return self.choose()
        assert left is not None and right is not None
        if rest.lstrip().startswith("("):
            left, right = left.strip(), right.strip()
        equal = left == right
        return equal if kind == "ifeq" else not equal

    # Statements ------------------------------------------------------------------------------

    def statement(self, text: str, frame: Frame) -> None:
        world = self.world
        match = re.match(r"^(-include|sinclude|include)\s+(.*)$", text)
        if match:
            world.current, world.pattern = None, None
            self.include(match.group(2), optional=match.group(1) != "include")
            return
        if text in ("include", "-include", "sinclude"):
            return
        if re.match(r"^endef(\s|$)", text):
            raise MakeError("extraneous 'endef'")
        define = re.match(r"^((?:(?:override|export|private)\s+)*)define\s+(.*?)\s*(=|:=|::=|:::=|\?=|\+=|!=)?\s*$",
                          text)
        if define:
            world.current, world.pattern = None, None
            self.define(define.group(1), define.group(2), define.group(3) or "=", frame)
            return
        if re.match(r"^vpath(\s|$)", text) or re.match(r"^load(\s|$)", text):
            world.current, world.pattern = None, None
            return
        match = re.match(r"^undefine\s+(.*)$", text)
        if match:
            world.current, world.pattern = None, None
            name = self.expand(match.group(1).strip())
            if not unknown(name):
                world.vars.pop(name.strip(), None)
            return
        match = re.match(r"^(export|unexport)(\s+(.*))?$", text)
        if match and (not match.group(3) or _top_level(match.group(3), "=:") < 0):
            world.current, world.pattern = None, None
            names = self.expand(match.group(3) or "")
            if unknown(names):
                return
            for name in _words(names or ""):
                if match.group(1) == "export":
                    var = world.vars.get(name) or Var(None if name not in self.call.env else "", origin="file")
                    world.vars[name] = replace(var, exported=True)
                    world.unexported.discard(name)
                else:
                    world.unexported.add(name)
                    if name in world.vars:
                        world.vars[name] = replace(world.vars[name], exported=False)
            if not match.group(3):
                world.export_all = match.group(1) == "export"
            return
        modifiers, body = _modifiers(text)
        position = _top_level(body, "=:")
        if position >= 0 and (body[position] == "=" or body[position:position + 2] == ":="
                              or body[position:position + 3] in ("::=",) or body[position:position + 4] == ":::="):
            world.current, world.pattern = None, None
            self.assignment(body, position, modifiers)
            return
        if position >= 0 and not modifiers:
            self.rule(body, position)
            return
        # A line that is neither: it must expand to nothing ($(info), $(eval)).
        world.current, world.pattern = None, None
        value = self.expand(text)
        if value is not None and value.strip() and not unknown(value):
            raise MakeError("missing separator")

    def assignment(self, body: str, position: int, modifiers: set[str]) -> None:
        if body[position] == "=":
            op = body[position - 1] + "=" if position > 0 and body[position - 1] in "?+!" else "="
            name_end = position + 1 - len(op)
            value = body[position + 1:]
        else:
            op = next(o for o in (":::=", "::=", ":=") if body.startswith(o, position))
            name_end = position
            value = body[position + len(op):]
        name = self.expand(body[:name_end].strip())
        if unknown(name):
            raise Unresolved("a variable whose name is not known")
        assert name is not None
        if not name.strip():
            raise MakeError("empty variable name")
        self.set_var(name.strip(), op, value.lstrip(), modifiers)

    def set_var(self, name: str, op: str, value: str, modifiers: set[str], *, target: dict[str, Var] | None = None
                ) -> None:
        world = self.world
        store = world.vars if target is None else target
        override = "override" in modifiers
        exported = True if "export" in modifiers else None
        old = store.get(name) if target is None else (store.get(name) or self.lookup_var(name))
        if target is None and name in self.cmdline and not override:
            return
        if target is None and self.flags & {"-e", "--environment-overrides"} and old is None \
                and name in self.call.env:
            return
        origin = "override" if override else "file"
        if old is not None and old.origin == "override" and not override and target is None:
            return
        if old is not None and exported is None:
            exported = old.exported
        if op == "?=":
            if old is not None:
                return
            env = self.call.env.get(name)
            if env is not None and env.single is not None and env.single.known is not None:
                return                      # the environment's
            if env is not None or name not in self.call.env:
                # The environment may set it: its value if set, else this one.
                store[name] = Var(ENV + name + DEFAULT + value + ENV if not _has_markers(value) else None,
                                  origin=origin, exported=exported)
                return
        if op == "+=":
            if old is None:
                env = self.call.env.get(name)
                base = env.single.known if env is not None and env.single is not None else None
                if base is None:
                    base = ENV + name + ENV
                store[name] = Var(base + " " + value if base else value, origin=origin, exported=exported)
                return
            if old.recursive:
                joined = value if old.value == "" else (None if old.value is None else old.value + " " + value)
                store[name] = Var(joined, True, origin, exported)
            else:
                added = self.expand(value)
                joined = None if old.value is None or added is None else \
                    (added if old.value == "" else old.value + " " + added)
                store[name] = Var(joined, False, origin, exported)
            return
        if op == "!=":
            code = self.expand(value)
            self.world.shell_runs.append(None if code is None else to_shell(code))
            store[name] = Var(None, False, origin, exported)
            return
        if op in (":=", "::=", ":::="):
            expanded = self.expand(value)
            if op == ":::=" and expanded is not None:
                store[name] = Var(expanded.replace("$", "$$"), True, origin, exported)
                return
            store[name] = Var(expanded, False, origin, exported)
            return
        store[name] = Var(value, True, origin, exported)

    def define(self, modifiers: str, name_text: str, op: str, frame: Frame) -> None:
        lines: list[str] = []
        depth = 1
        while frame.index < len(frame.lines):
            line = frame.lines[frame.index]
            frame.index += 1
            stripped = line.strip()
            if re.match(r"^(override\s+|export\s+|private\s+)*define(\s|$)", stripped):
                depth += 1
            elif re.match(r"^endef(\s|$|#)", stripped):
                depth -= 1
                if depth == 0:
                    name = self.expand(name_text.strip())
                    if unknown(name):
                        raise Unresolved("a variable whose name is not known")
                    self.set_var(name.strip(), op, "\n".join(lines), set(modifiers.split()))
                    return
            lines.append(line)
        raise MakeError("missing 'endef', unterminated 'define'")

    def skip_define(self, frame: Frame) -> None:
        depth = 1
        while frame.index < len(frame.lines):
            stripped = frame.lines[frame.index].strip()
            frame.index += 1
            if re.match(r"^(override\s+|export\s+|private\s+)*define(\s|$)", stripped):
                depth += 1
            elif re.match(r"^endef(\s|$|#)", stripped):
                depth -= 1
                if depth == 0:
                    return
        raise MakeError("missing 'endef', unterminated 'define'")

    def include(self, text: str, *, optional: bool) -> None:
        world = self.world
        names = self.expand(text)
        if unknown(names):
            raise Unresolved("an included makefile whose name is not known")
        if world.include_depth >= _INCLUDES or len(world.stack) > _INCLUDES:
            raise Unresolved("includes nested too deep")
        frames = []
        for name in _words(names or ""):
            content = self.read(name)
            if content is None:
                raise Unresolved(f"the included makefile {name}")
            if content is False:
                if optional:
                    continue
                if name in world.rules or any(_stem_of(t, name) is not None for p in world.patterns
                                              if not p.builtin for t in p.targets):
                    raise Unresolved(f"the included makefile {name}, made by a rule")
                raise MakeError(f"{name}: No such file or directory", syntax=False)
            frames.append(Frame(content.split("\n"), 0, name))
            world.makefiles.append(name)
        world.vars["MAKEFILE_LIST"] = Var(" ".join(world.makefiles), recursive=False, origin="default")
        for frame in reversed(frames):
            world.stack.append(frame)

    # Rules -----------------------------------------------------------------------------------

    def rule(self, body: str, colon: int) -> None:
        world = self.world
        grouped = colon > 0 and body[colon - 1] == "&"
        targets_text = body[:colon - 1] if grouped else body[:colon]
        double = body[colon:colon + 2] == "::"
        rest = body[colon + (2 if double else 1):]
        targets = self.expand(targets_text)
        if unknown(targets):
            raise Unresolved("a rule whose targets are not known")
        targets_list = _words(targets or "")
        if not targets_list:
            world.current, world.pattern = None, None
            if rest.strip() and _top_level(rest, ";") != 0:
                pass
            return
        recipe: str | None = None
        semicolon = _top_level(rest, ";")
        head = rest if semicolon < 0 else rest[:semicolon]
        if semicolon >= 0:
            recipe = rest[semicolon + 1:]
        # Target-specific variable: a: VAR = value
        equals = _top_level(head, "=")
        if equals >= 0 or re.search(r"(?<!\$)(:=|::=)", head):
            modifiers, var_body = _modifiers(rest.lstrip())
            position = _top_level(var_body, "=:")
            if position >= 0:
                if var_body[position] == "=":
                    op = var_body[position - 1] + "=" if position > 0 and var_body[position - 1] in "?+!" else "="
                    name = var_body[:position - (len(op) - 1)].strip()
                    value = var_body[position + 1:].lstrip()
                else:
                    match = re.match(r"(:::=|::=|:=)", var_body[position:])
                    if match is None:
                        raise MakeError("missing separator")
                    op = match.group(1)
                    name = var_body[:position].strip()
                    value = var_body[position + len(op):].lstrip()
                expanded_name = self.expand(name)
                if unknown(expanded_name):
                    raise Unresolved("a variable whose name is not known")
                for target in targets_list:
                    world.target_vars.setdefault(target, []).append((expanded_name.strip(), op, value))
            world.current, world.pattern = None, None
            return
        static_colon = _top_level(head, ":")
        order_only: list[str] = []
        stem_pattern: str | None = None
        if static_colon >= 0:
            pattern_text = self.expand(head[:static_colon])
            head = head[static_colon + 1:]
            if unknown(pattern_text):
                raise Unresolved("a static pattern whose text is not known")
            patterns = _words(pattern_text or "")
            if len(patterns) != 1 or "%" not in patterns[0]:
                raise MakeError("target pattern contains no '%'" if patterns else "missing target pattern")
            stem_pattern = patterns[0]
        bar = _top_level(head, "|")
        normal_text, order_text = (head, "") if bar < 0 else (head[:bar], head[bar + 1:])
        normal = self.expand(normal_text)
        order = self.expand(order_text)
        unresolved = unknown(normal) or unknown(order)
        prerequisites = [] if unresolved else _words(normal or "")
        order_only = [] if unresolved else _words(order or "")
        recipe_lines = None if recipe is None else [recipe.lstrip()]
        special = targets_list[0]
        if special == ".PHONY":
            world.phony.update(prerequisites)
            world.current, world.pattern = None, None
            return
        if special in (".SILENT", ".PRECIOUS", ".INTERMEDIATE", ".SECONDARY", ".NOTINTERMEDIATE",
                       ".DELETE_ON_ERROR", ".LOW_RESOLUTION_TIME", ".NOTPARALLEL", ".WAIT", ".SECONDEXPANSION",
                       ".EXTRA_PREREQS"):
            world.current, world.pattern = None, None
            return
        if special == ".IGNORE":
            if prerequisites and world.ignore is not None:
                world.ignore.update(prerequisites)
            else:
                world.ignore = None
            world.current, world.pattern = None, None
            return
        if special == ".ONESHELL":
            world.oneshell = True
            world.current, world.pattern = None, None
            return
        if special == ".POSIX":
            world.posix = True
            world.current, world.pattern = None, None
            return
        if special == ".EXPORT_ALL_VARIABLES":
            world.export_all = True
            world.current, world.pattern = None, None
            return
        if special == ".SUFFIXES":
            world.suffixes = [] if not prerequisites else world.suffixes + prerequisites
            if not prerequisites:
                world.patterns = [p for p in world.patterns if not p.builtin]
            world.current, world.pattern = None, None
            return
        if stem_pattern is None and any("%" in t for t in targets_list):
            pattern = Pattern(targets_list, prerequisites, order_only, recipe_lines)
            world.patterns.insert(0, pattern)
            world.current, world.pattern = [], pattern
            return
        suffix_rule = self.suffix_rule(targets_list, prerequisites)
        if suffix_rule is not None:
            pattern = Pattern([suffix_rule[1]], [suffix_rule[0]], [], recipe_lines)
            world.patterns.insert(0, pattern)
            world.current, world.pattern = [], pattern
            return
        for target in targets_list:
            if stem_pattern is not None:
                stem = _stem_of(stem_pattern, target)
                if stem is None:
                    continue
                own_prerequisites = [_apply_stem(p, stem) for p in prerequisites]
                own_order = [_apply_stem(p, stem) for p in order_only]
            else:
                stem = None
                own_prerequisites, own_order = prerequisites, order_only
            rule = world.rules.setdefault(target, Rule())
            if double:
                rule.double.append((list(own_prerequisites), list(recipe_lines or [])))
                continue
            rule.prerequisites += own_prerequisites
            rule.order_only += own_order
            rule.unresolved = rule.unresolved or unresolved
            if stem is not None:
                rule.stem = stem
            if grouped:
                rule.grouped = tuple(targets_list)
            if recipe_lines is not None:
                rule.recipe = list(recipe_lines)
        if world.default_goal is None:
            first = targets_list[0]
            if not (first.startswith(".") and "/" not in first):
                world.default_goal = first
        world.current = list(targets_list)
        world.current_double = double
        world.pattern = None
        world.started = set(targets_list) if recipe_lines is not None else set()

    def suffix_rule(self, targets: list[str], prerequisites: list[str]) -> tuple[str, str] | None:
        if len(targets) != 1 or prerequisites:
            return None
        target = targets[0]
        suffixes = self.world.suffixes
        if target in suffixes:
            return "%" + target, "%"
        for suffix in suffixes:
            if target.startswith(suffix) and target[len(suffix):] in suffixes:
                return "%" + suffix, "%" + target[len(suffix):]
        return None

    def add_recipe(self, body: str) -> None:
        """A recipe line of the current rule. A rule line that gives a
        target a recipe replaces the one it had (make warns)."""
        world = self.world
        if world.pattern is not None:
            world.pattern.recipe = (world.pattern.recipe or []) + [body]
            return
        for target in world.current or []:
            rule = world.rules.setdefault(target, Rule())
            if world.current_double and rule.double:
                rule.double[-1][1].append(body)
            elif target in world.started and rule.recipe is not None:
                rule.recipe.append(body)
            else:
                rule.recipe = [body]
                world.started.add(target)

    # Expansion -------------------------------------------------------------------------------

    def lookup_var(self, name: str) -> Var | None:
        if name in self.overlay:
            return self.overlay[name]
        var = self.world.vars.get(name)
        if name in self.cmdline and (var is None or var.origin != "override"):
            return self.cmdline[name]
        return var

    def variable(self, name: str) -> str | None:
        if name in self.auto:
            return self.auto[name]
        if len(name) == 2 and name[0] in "@<^+*?|%" and name[1] in "DF" and name[0] in self.auto:
            value = self.auto[name[0]]
            if unknown(value):
                return None
            parts = _words(value)
            if name[1] == "D":
                return " ".join(posixpath.dirname(p) or "." for p in parts)
            return " ".join(posixpath.basename(p) for p in parts)
        if name.isdigit() and self.params:
            args = self.params[-1]
            index = int(name)
            return args[index] if index < len(args) else ""
        var = self.lookup_var(name)
        if var is None:
            env = self.call.env.get(name)
            if env is not None and env.single is not None and env.single.known is not None:
                return env.single.known
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                return ""                   # the environment has no such name
            return ENV + name + ENV
        if var.value is None:
            return None
        if not var.recursive:
            return var.value
        if name in self.expanding:
            raise MakeError(f"Recursive variable '{name}' references itself (eventually)")
        self.expanding.add(name)
        try:
            return self.expand(var.value)
        finally:
            self.expanding.discard(name)

    def expand(self, text: str) -> str | None:
        self.depth += 1
        try:
            if self.depth > _DEPTH:
                raise Unresolved("expansions nested too deep (a variable that refers to itself)")
            return self._expand(text)
        finally:
            self.depth -= 1

    def _expand(self, text: str) -> str | None:
        if "$" not in text:
            return text
        out: list[str] = []
        size = 0
        i = 0
        while i < len(text):
            c = text[i]
            if c != "$":
                j = text.find("$", i)
                j = len(text) if j < 0 else j
                out.append(text[i:j])
                size += j - i
                i = j
                continue
            if i + 1 >= len(text):
                i += 1
                continue
            nxt = text[i + 1]
            if nxt == "$":
                out.append("$")
                i += 2
                continue
            if nxt in "({":
                end = _closing(text, i + 1)
                if end < 0:
                    raise MakeError("unterminated variable reference")
                value = self.reference(text[i + 2:end])
                i = end + 1
            else:
                value = self.variable(nxt)
                i += 2
            if value is None:
                return None
            out.append(value)
            size += len(value)
            if size > _EXPANSION:
                raise Unresolved("an expansion too large")
        return "".join(out)

    def reference(self, inner: str) -> str | None:
        match = re.match(r"^([a-z-]+)[ \t]+", inner)
        if match and match.group(1) in _FUNCTIONS:
            return self.function(match.group(1), inner[match.end():])
        colon = _top_level(inner, ":")
        if colon >= 0 and "=" in inner[colon:]:
            name = self.expand(inner[:colon])
            if unknown(name):
                return None
            value = self.variable(name)
            if unknown(value):
                return None
            spec = self.expand(inner[colon + 1:])
            if unknown(spec):
                return None
            old, _, new = spec.partition("=")
            if "%" not in old:
                old, new = "%" + old, "%" + new
            return " ".join(_patsubst(old, new, w) for w in _words(value))
        name = self.expand(inner)
        if name is None:
            return None
        if unknown(name):
            return None
        return self.variable(name)

    def function(self, name: str, body: str) -> str | None:
        handler = self.functions().get(name)
        if handler is None:
            raise Unresolved(f"the function {name}")
        return handler(body)

    def functions(self) -> dict[str, Callable[[str], str | None]]:
        return {"abspath": self.f_abspath, "addprefix": self.f_addprefix, "addsuffix": self.f_addsuffix,
                "and": self.f_and, "basename": self.f_basename, "call": self.f_call, "dir": self.f_dir,
                "error": self.f_error, "eval": self.f_eval, "file": self.f_file, "filter": self.f_filter,
                "filter-out": self.f_filter_out, "findstring": self.f_findstring, "firstword": self.f_firstword,
                "flavor": self.f_flavor, "foreach": self.f_foreach, "guile": self.f_guile, "if": self.f_if,
                "info": self.f_info, "intcmp": self.f_intcmp, "join": self.f_join, "lastword": self.f_lastword,
                "let": self.f_let, "notdir": self.f_notdir, "or": self.f_or, "origin": self.f_origin,
                "patsubst": self.f_patsubst, "realpath": self.f_realpath, "shell": self.f_shell,
                "sort": self.f_sort, "strip": self.f_strip, "subst": self.f_subst, "suffix": self.f_suffix,
                "value": self.f_value, "warning": self.f_warning, "wildcard": self.f_wildcard, "word": self.f_word,
                "wordlist": self.f_wordlist, "words": self.f_words}

    def args(self, body: str, count: int) -> list[str | None]:
        return [self.expand(a) for a in _split_args(body, count)]

    def known_args(self, body: str, count: int) -> list[str] | None:
        values = self.args(body, count)
        if any(unknown(v) for v in values):
            return None
        return [v for v in values if v is not None]

    # Text functions.
    def f_subst(self, body: str) -> str | None:
        values = self.known_args(body, 3)
        if values is None or len(values) < 3:
            return None
        old, new, text = values
        return text.replace(old, new) if old else text + new

    def f_patsubst(self, body: str) -> str | None:
        values = self.known_args(body, 3)
        if values is None or len(values) < 3:
            return None
        pattern, replacement, text = values
        return " ".join(_patsubst(pattern.strip(), replacement.strip(), w) for w in _words(text))

    def f_strip(self, body: str) -> str | None:
        value = self.expand(body)
        if value is None:
            return None
        return " ".join(value.split()) if not unknown(value) else value.strip()

    def f_findstring(self, body: str) -> str | None:
        values = self.known_args(body, 2)
        return None if values is None or len(values) < 2 else (values[0] if values[0] in values[1] else "")

    def f_filter(self, body: str, keep: bool = True) -> str | None:
        values = self.known_args(body, 2)
        if values is None or len(values) < 2:
            return None
        patterns = _words(values[0])
        return " ".join(w for w in _words(values[1]) if any(_match(p, w) is not None for p in patterns) == keep)

    def f_filter_out(self, body: str) -> str | None:
        return self.f_filter(body, keep=False)

    def f_sort(self, body: str) -> str | None:
        value = self.expand(body)
        return None if unknown(value) else " ".join(sorted(set(_words(value))))

    def f_word(self, body: str) -> str | None:
        values = self.known_args(body, 2)
        if values is None or len(values) < 2 or not values[0].strip().isdigit():
            return None
        index = int(values[0])
        if index == 0:
            raise MakeError("first argument to 'word' function must be greater than 0", syntax=False)
        words = _words(values[1])
        return words[index - 1] if index <= len(words) else ""

    def f_wordlist(self, body: str) -> str | None:
        values = self.known_args(body, 3)
        if values is None or len(values) < 3 or not values[0].strip().isdigit() or not values[1].strip().isdigit():
            return None
        start, end = int(values[0]), int(values[1])
        return " ".join(_words(values[2])[max(start, 1) - 1:end])

    def f_words(self, body: str) -> str | None:
        value = self.expand(body)
        return None if unknown(value) else str(len(_words(value)))

    def f_firstword(self, body: str) -> str | None:
        value = self.expand(body)
        if value is None:
            return None
        words = _words(value)
        if not words:
            return ""
        return None if unknown(words[0]) else words[0]

    def f_lastword(self, body: str) -> str | None:
        value = self.expand(body)
        if value is None:
            return None
        words = _words(value)
        if not words:
            return ""
        return None if unknown(words[-1]) else words[-1]

    def _each(self, body: str, change: Callable[[str], str]) -> str | None:
        value = self.expand(body)
        return None if unknown(value) else " ".join(change(w) for w in _words(value))

    def f_dir(self, body: str) -> str | None:
        return self._each(body, lambda w: w[:w.rfind("/") + 1] if "/" in w else "./")

    def f_notdir(self, body: str) -> str | None:
        return self._each(body, lambda w: w[w.rfind("/") + 1:])

    def f_suffix(self, body: str) -> str | None:
        value = self.expand(body)
        if unknown(value):
            return None
        out = []
        for w in _words(value):
            base = w[w.rfind("/") + 1:]
            if "." in base:
                out.append(base[base.rfind("."):])
        return " ".join(out)

    def f_basename(self, body: str) -> str | None:
        def strip(w: str) -> str:
            slash = w.rfind("/")
            dot = w.rfind(".")
            return w[:dot] if dot > slash else w
        return self._each(body, strip)

    def f_addsuffix(self, body: str) -> str | None:
        values = self.known_args(body, 2)
        return None if values is None or len(values) < 2 else " ".join(w + values[0] for w in _words(values[1]))

    def f_addprefix(self, body: str) -> str | None:
        values = self.known_args(body, 2)
        return None if values is None or len(values) < 2 else " ".join(values[0] + w for w in _words(values[1]))

    def f_join(self, body: str) -> str | None:
        values = self.known_args(body, 2)
        if values is None or len(values) < 2:
            return None
        left, right = _words(values[0]), _words(values[1])
        size = max(len(left), len(right))
        return " ".join((left[i] if i < len(left) else "") + (right[i] if i < len(right) else "") for i in range(size))

    def f_wildcard(self, body: str) -> str | None:
        from ..shell.patterns import expand_marked
        value = self.expand(body)
        if unknown(value):
            return None
        base = self.call.paths.resolve(Text.literal(self.folder or "."))
        found: list[str] = []
        for pattern in _words(value):
            if not any(c in pattern for c in "*?["):
                kind = self.stat(pattern)
                if kind is None:
                    return None
                if kind is not FileKind.MISSING:
                    found.append(pattern)
                continue
            matches = expand_marked(Text.pattern(pattern), base if isinstance(base, FsPath) else None,
                                    self.call.fs, self.call.paths.style, self.call.limits)
            if matches is None:
                return None
            for match, possible in matches:
                if possible or match.known is None:
                    return None
                found.append(match.known)
        return " ".join(found)

    def f_realpath(self, body: str) -> str | None:
        return None                         # links: what the host has

    def f_abspath(self, body: str) -> str | None:
        value = self.expand(body)
        base = self.world.vars.get("CURDIR")
        if unknown(value) or base is None or base.value is None:
            return None
        return " ".join(posixpath.normpath(posixpath.join(base.value, w)) for w in _words(value))

    # Conditional functions.
    def f_if(self, body: str) -> str | None:
        parts = _split_args(body, 3)
        condition = self.expand(parts[0].strip())
        if condition is None or unknown(condition):
            return None
        if condition.strip():
            return self.expand(parts[1]) if len(parts) > 1 else ""
        return self.expand(parts[2]) if len(parts) > 2 else ""

    def f_or(self, body: str) -> str | None:
        for part in _split_args(body, 1 << 20):
            value = self.expand(part.strip())
            if unknown(value):
                return None
            if value.strip():
                return value
        return ""

    def f_and(self, body: str) -> str | None:
        value: str | None = ""
        for part in _split_args(body, 1 << 20):
            value = self.expand(part.strip())
            if unknown(value):
                return None
            if not value.strip():
                return ""
        return value

    def f_intcmp(self, body: str) -> str | None:
        parts = _split_args(body, 5)
        values = [self.expand(p.strip()) for p in parts[:2]]
        if any(unknown(v) for v in values) or not all(re.fullmatch(r"-?\d+", v or "") for v in values):
            return None
        left, right = (int(v) for v in values)    # type: ignore[arg-type]
        rest = parts[2:]
        if not rest:
            return str(left) if left == right else ""
        lt = rest[0]
        eq = rest[1] if len(rest) > 1 else ("" if len(rest) == 1 else lt)
        gt = rest[2] if len(rest) > 2 else eq
        return self.expand(lt if left < right else eq if left == right else gt)

    def f_foreach(self, body: str) -> str | None:
        parts = _split_args(body, 3)
        if len(parts) < 3:
            raise MakeError("insufficient number of arguments (2) to function 'foreach'")
        name, items = self.expand(parts[0].strip()), self.expand(parts[1])
        if unknown(name) or unknown(items):
            return None
        out = []
        saved = self.overlay.get(name)
        try:
            for item in _words(items):
                self.overlay[name] = Var(item, recursive=False, origin="automatic")
                value = self.expand(parts[2])
                if value is None:
                    return None
                out.append(value)
        finally:
            if saved is None:
                self.overlay.pop(name, None)
            else:
                self.overlay[name] = saved
        return " ".join(out)

    def f_let(self, body: str) -> str | None:
        parts = _split_args(body, 3)
        if len(parts) < 3:
            raise MakeError("insufficient number of arguments to function 'let'")
        names, values = self.expand(parts[0]), self.expand(parts[1])
        if unknown(names) or unknown(values):
            return None
        names_list, words = _words(names), _words(values)
        saved = dict(self.overlay)
        try:
            for index, name in enumerate(names_list):
                if index == len(names_list) - 1:
                    value = " ".join(words[index:])
                else:
                    value = words[index] if index < len(words) else ""
                self.overlay[name] = Var(value, recursive=False, origin="automatic")
            return self.expand(parts[2])
        finally:
            self.overlay = saved

    def f_call(self, body: str) -> str | None:
        parts = _split_args(body, 1 << 20)
        name = self.expand(parts[0].strip())
        if unknown(name):
            return None
        args = [self.expand(p) for p in parts[1:]]
        if any(a is None for a in args):
            return None
        var = self.lookup_var(name)
        if var is None:
            if name in _FUNCTIONS:
                return self.function(name, ",".join(a or "" for a in args))
            return ""
        if var.value is None:
            return None
        self.params.append([name, *[a or "" for a in args]])
        try:
            return self.expand(var.value) if var.recursive else var.value
        finally:
            self.params.pop()

    def f_value(self, body: str) -> str | None:
        name = self.expand(body)
        if unknown(name):
            return None
        var = self.lookup_var(name)
        return "" if var is None else var.value

    def f_origin(self, body: str) -> str | None:
        name = self.expand(body)
        if unknown(name):
            return None
        if name in self.auto:
            return "automatic"
        var = self.lookup_var(name)
        if var is not None:
            return var.origin if var.origin != "default" or name not in self.call.env else "environment"
        env = self.call.env.get(name)
        if env is not None:
            return "environment"
        return None                         # undefined, unless the environment sets it

    def f_flavor(self, body: str) -> str | None:
        name = self.expand(body)
        if unknown(name):
            return None
        var = self.lookup_var(name)
        if var is None:
            return None if name not in self.call.env else "recursive"
        return "recursive" if var.recursive else "simple"

    # Control functions.
    def f_shell(self, body: str) -> str | None:
        code = self.expand(body)
        if code is None:
            if self.recipe_mode:
                return None
            self.world.shell_runs.append(None)
            return None
        shell = to_shell(code)
        if self.recipe_mode:
            if SUB in shell:
                return None
            return SUB + shell + SUB
        self.world.shell_runs.append(shell)
        return None

    def f_error(self, body: str) -> str | None:
        message = self.expand(body)
        if self.recipe_mode:
            raise _RecipeError(message if not unknown(message) else "an error")
        raise MakeError(f"*** {message if not unknown(message) else '(a message not known)'}.  Stop.", syntax=False)

    def f_warning(self, body: str) -> str | None:
        self.expand(body)
        return ""

    def f_info(self, body: str) -> str | None:
        self.expand(body)
        return ""

    def f_eval(self, body: str) -> str | None:
        """The text is read as makefile lines, here and now. A condition it
        cannot decide is not followed (a reading is made of whole lines)."""
        text = self.expand(body)
        if text is None or unknown(text):
            raise Unresolved("$(eval) of text not known")
        if self.recipe_mode:
            raise Unresolved("$(eval) in a recipe")
        world = self.world
        saved = self.allow_fork
        self.allow_fork = False
        depth = len(world.stack)
        world.stack.append(Frame(text.split("\n"), 0, "$(eval)"))
        try:
            while len(world.stack) > depth:
                top = world.stack[-1]
                if top.index >= len(top.lines):
                    world.stack.pop()
                    continue
                self.line(top)
        finally:
            self.allow_fork = saved
        return ""

    def f_file(self, body: str) -> str | None:
        parts = _split_args(body, 2)
        target = self.expand(parts[0].strip())
        if unknown(target):
            raise Unresolved("$(file) of a file not known")
        if target.startswith("<"):
            content = self.read(target[1:].strip())
            if content is None:
                return None
            return "" if content is False else content.rstrip("\n")
        name = target.lstrip(">").strip()
        text = self.expand(parts[1]) if len(parts) > 1 else ""
        self.result.effects.append(Effect(Action.WRITE, self.call.paths.target(self.path(name)),
                                          Value.literal(text + "\n") if not unknown(text) else
                                          Value.opaque(TextKind.ANY, "text of $(file)"),
                                          clobbers=not target.startswith(">>")))
        return ""

    def f_guile(self, body: str) -> str | None:
        raise Unresolved("$(guile)")

    # Running ---------------------------------------------------------------------------------

    def finish(self, worlds: list[World]) -> CommandResult:
        self.opaques: list[Value] = []
        syntax = [w for w in worlds if w.syntax is not None]
        for world in syntax:
            self.result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.SYNTAX_ERROR, f"{self.call.name}: {world.syntax}"),
                reach=Reach.CERTAIN if len(syntax) == len(worlds) else Reach.POSSIBLE))
        self.result.effects = list(dict.fromkeys(self.result.effects))
        if len(syntax) == len(worlds):
            self.result.status = Status.FAILURE
            self.result.stderr = Value.literal(f"{self.call.name}: *** {syntax[0].syntax}.  Stop.\n")
            return self.result
        scripts: list[str] = []
        problems: list[str] = []
        exports: dict[str, Value] = {}
        for world in worlds:
            if world.syntax is not None:
                continue
            self.world = world
            try:
                built = self.script(world)
            except MakeError as error:
                if error.syntax:
                    self.result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                        UnknownReason.SYNTAX_ERROR, f"{self.call.name}: {error.message}"),
                        reach=Reach.CERTAIN if len(worlds) == 1 else Reach.POSSIBLE))
                built = (f"*** {error.message}.  Stop.",) if error.syntax else (error.message,)
            except (Unresolved, Undecided) as error:
                built = f'eval "{self.opaque("the recipes of the makefile: " + (str(error) or "not known"))}"'
            if isinstance(built, tuple) and built[0].startswith("*** ") and any(
                    e.action is Action.UNKNOWN and getattr(e.target, "reason", None) is UnknownReason.SYNTAX_ERROR
                    for e in self.result.effects) and len(worlds) == 1:
                self.result.status = Status.FAILURE
                return self.result
            if isinstance(built, str):
                scripts.append(built)
                for name, value in self.exports():
                    exports[name] = value if exports.get(name, value) == value else \
                        Value.opaque(TextKind.ANY, f"the make variable {name}")
            else:
                problems.append(built[0])
        if not scripts:
            return self.broken(problems[0])
        body = scripts[-1]
        for other in reversed(scripts[:-1]):
            body = f'if [ -n "{self.opaque("which reading of the makefile")}" ]; then\n{other}\nelse\n{body}\nfi'
        prefix = f"cd -- {shlex.quote(self.folder)} || exit 2\n" if self.folder is not None else ""
        self.result.then = CodeRun(prefix + body, language="bash", positional=tuple(self.opaques),
                                   env=tuple(exports.items()))
        return self.result

    def opaque(self, what: str) -> str:
        self.opaques.append(Value.opaque(TextKind.ANY, what))
        return "${%d}" % len(self.opaques)

    def exports(self) -> list[tuple[str, Value]]:
        """What the recipes' shells inherit besides the environment: the
        command line's variables, the exported ones, and the environment's
        that the makefile set."""
        world = self.world
        out: list[tuple[str, Value]] = []
        names = set(self.cmdline) | {n for n, v in world.vars.items()
                                     if v.exported or (v.exported is None and v.origin != "default"
                                                       and (world.export_all or n in self.call.env))}
        self.recipe_mode = True
        try:
            for name in sorted(names):
                if name in world.unexported or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                    continue
                try:
                    value = self.variable(name)
                except (MakeError, Unresolved, Undecided, _RecipeError):
                    value = None
                if value is None or unknown(value):
                    out.append((name, Value.opaque(TextKind.ANY, f"the make variable {name}")))
                else:
                    out.append((name, Value.literal(value)))
        finally:
            self.recipe_mode = False
        flags = "".join(sorted(f[1] for f in self.flags if len(f) == 2 and f[1] in "nqtikB"))
        if flags:
            out.append(("MAKEFLAGS", Value.literal(flags)))
        return out

    def script(self, world: World) -> str | tuple[str]:
        """The shell script of a reading, or (the problem,) when make stops
        before running anything."""
        lines: list[str] = []
        for code in world.shell_runs:
            lines.append(f'eval "{self.opaque("$(shell) code of the makefile")}"' if code is None
                         else f"(\n{code}\n) >/dev/null")
        if world.failed is not None:
            if not lines:
                return (world.failed,)
            lines.append(f"echo {shlex.quote(self.call.name + ': ' + world.failed)} >&2; exit 2")
            return "\n".join(lines)
        if world.unresolved is not None:
            lines.append(f'eval "{self.opaque("the recipes of the makefile: " + world.unresolved)}"')
            return "\n".join(lines)
        goals = list(self.goals)
        if not goals:
            default = world.vars.get(".DEFAULT_GOAL")
            goal = self.variable(".DEFAULT_GOAL") if default is not None else world.default_goal
            if not goal:
                if not lines:
                    return ("*** No targets.  Stop.",)
                return "\n".join(lines)
            if unknown(goal):
                lines.append(f'eval "{self.opaque("the recipes of the default goal")}"')
                return "\n".join(lines)
            goals = [goal.strip()]
        self.built: dict[str, str] = {}     # target -> "yes" (remade), "maybe", "no"
        self.out = lines
        for goal in goals:
            try:
                self.build(goal, None, {}, 0)
            except _NoRule as error:
                if not lines:
                    return (error.message,)
                lines.append(f"echo {shlex.quote(self.call.name + ': ' + error.message)} >&2; exit 2")
                break
            except (MakeError, Unresolved, Undecided) as error:
                reason = getattr(error, "message", None) or str(error) or "a condition that cannot be decided"
                lines.append(f'eval "{self.opaque("the recipes of " + goal + ": " + reason)}"')
                break
        return "\n".join(lines) if lines else ":"

    def build(self, target: str, parent: str | None, overlay: dict[str, Var], depth: int) -> str:
        """Make ``target``: whether it was remade (yes, maybe, no)."""
        if target in self.built:
            return self.built[target]
        if depth > 200:
            raise _NoRule("*** Recursive prerequisites too deep.  Stop.")
        self.built[target] = "no"            # a circular dependency is dropped, as make does
        world = self.world
        rule = world.rules.get(target)
        overlay = self.target_overlay(target, overlay)
        stem = ""
        prerequisites: list[str] = []
        order_only: list[str] = []
        recipe: list[str] | None = None
        if rule is not None:
            prerequisites, order_only = list(rule.prerequisites), list(rule.order_only)
            recipe = rule.recipe
            stem = rule.stem or ""
            if rule.unresolved:
                self.out.append(f'eval "{self.opaque(f"the recipe of {target} (prerequisites not known)")}"')
                self.built[target] = "maybe"
                return "maybe"
        if rule is not None and rule.double:
            state = "no"
            for prereqs, lines in rule.double:
                remade = [self.build(p, target, overlay, depth + 1) for p in prereqs]
                state = self.run_recipe(target, lines, prereqs, [], "", remade, overlay) or state
            self.built[target] = state
            return state
        if recipe is None:
            found = self.implicit(target, depth)
            if found is not None:
                pattern, stem = found
                prerequisites += [_apply_stem(p, stem) for p in pattern.prerequisites]
                order_only += [_apply_stem(p, stem) for p in pattern.order_only]
                recipe = pattern.recipe
            elif rule is None:
                kind = self.stat(target)
                if kind is FileKind.MISSING and target not in world.phony:
                    needed = f", needed by '{parent}'" if parent is not None else ""
                    raise _NoRule(f"*** No rule to make target '{target}'{needed}.  Stop.")
                self.built[target] = "no"
                return "no"
        remade = [self.build(p, target, overlay, depth + 1) for p in prerequisites]
        for name in order_only:
            self.build(name, target, overlay, depth + 1)
        if not recipe:
            state = "yes" if "yes" in remade or target in world.phony else "maybe" if "maybe" in remade else "no"
            if not recipe and target not in world.phony and self.stat(target) is FileKind.MISSING:
                state = "yes"
            self.built[target] = state
            return state
        state = self.run_recipe(target, recipe, prerequisites, order_only, stem, remade, overlay)
        if rule is not None:
            for other in rule.grouped:
                self.built[other] = state
        self.built[target] = state
        return state

    def target_overlay(self, target: str, inherited: dict[str, Var]) -> dict[str, Var]:
        world = self.world
        assignments: list[tuple[str, str, str]] = []
        for pattern, items in world.target_vars.items():
            if "%" in pattern and _stem_of(pattern, target) is not None:
                assignments += items
        assignments += world.target_vars.get(target, [])
        if not assignments:
            return inherited
        overlay = dict(inherited)
        saved = self.overlay
        self.overlay = overlay
        try:
            for name, op, value in assignments:
                self.set_var(name, op, value, set(), target=overlay)
        finally:
            self.overlay = saved
        return overlay

    def implicit(self, target: str, depth: int) -> tuple[Pattern, str] | None:
        """The first pattern rule with a recipe whose prerequisites exist or
        can be made (no chains of patterns)."""
        if target in self.world.phony:
            return None
        for pattern in self.world.patterns:
            if pattern.recipe is None:
                continue
            for pattern_target in pattern.targets:
                stem = _stem_of(pattern_target, target)
                if not stem:
                    continue
                names = [_apply_stem(p, stem) for p in pattern.prerequisites]
                if all(self.can_make(name, depth) for name in names):
                    return pattern, stem
        return None

    def can_make(self, name: str, depth: int) -> bool:
        if name in self.world.rules or name in self.world.phony:
            return True
        kind = self.stat(name)
        return kind is not FileKind.MISSING

    def run_recipe(self, target: str, recipe: list[str], prerequisites: list[str], order_only: list[str],
                   stem: str, remade: list[str], overlay: dict[str, Var]) -> str:
        world = self.world
        forced = bool(self.flags & {"-B", "--always-make"})
        if target in world.phony or forced or "yes" in remade:
            state = "yes"
        else:
            state = "yes" if self.stat(target) is FileKind.MISSING else "maybe"
        unique = list(dict.fromkeys(prerequisites))
        self.auto = {"@": target, "<": prerequisites[0] if prerequisites else "", "^": " ".join(unique),
                     "+": " ".join(prerequisites), "?": " ".join(unique), "*": stem, "|": " ".join(order_only),
                     "%": ""}
        saved = self.overlay
        self.overlay = overlay
        self.recipe_mode = True
        dry = bool(self.flags & {"-n", "--dry-run", "--just-print", "--recon", "-q", "--question"})
        touch = bool(self.flags & {"-t", "--touch"})
        ignore_all = bool(self.flags & {"-i", "--ignore-errors", "-k", "--keep-going"}) or world.ignore is None \
            or target in (world.ignore or set())
        # (kind, text, ignored): kind is code, unknown (text: why) or error (text: make's message).
        entries: list[tuple[str, str, bool]] = []
        try:
            problem = self.shell_problem()
            flags = self.shell_flags() if problem is None else ""
            for raw in recipe:
                written = re.match(r"[@+\-\s]*", raw).group(0)     # type: ignore[union-attr]
                if (dry or touch) and "+" not in written and "$(MAKE)" not in raw and "${MAKE}" not in raw:
                    continue
                try:
                    expanded = self.expand(raw)
                except _RecipeError as error:
                    entries.append(("error", error.message, False))
                    break
                except MakeError as error:
                    # make reads a recipe line when it runs it: a broken one stops it then.
                    self.result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                        UnknownReason.SYNTAX_ERROR, f"{self.call.name}: {error.message} (recipe of {target})"),
                        reach=Reach.CERTAIN if state == "yes" else Reach.POSSIBLE))
                    entries.append(("error", f"*** {error.message}.  Stop.", False))
                    break
                except Unresolved:
                    expanded = None
                if expanded is None or problem is not None:
                    entries.append(("unknown", problem or f"a recipe line of {target} built from values not known",
                                    ignore_all))
                    continue
                prefix = re.match(r"[@+\-\s]*", expanded).group(0)    # type: ignore[union-attr]
                body = to_shell(expanded[len(prefix):])
                if body.strip():
                    entries.append(("code", body, ignore_all or "-" in prefix))
        finally:
            self.recipe_mode = False
            self.overlay = saved
            self.auto = {}
        commands: list[str] = []
        if world.oneshell and entries and not (dry or touch):
            parts = [f'eval "{self.opaque(text)}"' if kind == "unknown" else
                     f"echo {shlex.quote(text)} >&2; exit 2" if kind == "error" else text
                     for kind, text, _ in entries]
            commands.append(f"(\n{flags}\n" + "\n".join(parts) + "\n)" + ("" if entries[0][2] else " || exit 2"))
        else:
            for kind, text, ignored in entries:
                if kind == "unknown":
                    commands.append(f'eval "{self.opaque(text)}"')
                elif kind == "error":
                    commands.append(f"echo {shlex.quote(self.call.name + ': ' + text)} >&2; exit 2")
                else:
                    commands.append(f"(\n{flags}\n{text}\n)" + ("" if ignored else " || exit 2"))
        if touch and target not in world.phony:
            commands.append(f"touch -- {shlex.quote(target)}")
        if not commands:
            return state
        block = "\n".join(commands)
        if state == "maybe":
            block = f'if [ -n "{self.opaque(f"whether {target} is out of date")}" ]; then\n{block}\nfi'
        self.out.append(block)
        return state

    def shell_problem(self) -> str | None:
        """Why the recipes' shell is not the one modeled (sh or bash with -c)."""
        shell = self.variable("SHELL")
        if shell is None or unknown(shell) or shell.strip() not in _SHELLS:
            shown = shell.strip() if shell is not None and not unknown(shell) else "not known"
            return f"recipes run by the shell {shown}"
        flags = self.variable(".SHELLFLAGS")
        if flags is None or unknown(flags):
            return "recipes run with shell flags not known"
        words = flags.split()
        if not words or "c" not in words[-1] or not all(
                re.fullmatch(r"-[eux]*c?[eux]*|-o|pipefail|nounset|errexit", w) for w in words):
            return f"recipes run with the shell flags {flags.strip()}"
        return None

    def shell_flags(self) -> str:
        """``set`` for the options of .SHELLFLAGS (``-ec``: ``set -e``); .POSIX: -e."""
        options: list[str] = []
        for word in (self.variable(".SHELLFLAGS") or "-c").split():
            letters = word[1:].replace("c", "") if word.startswith("-") else ""
            if word.startswith("-") and letters:
                options.append("-" + letters)
            elif not word.startswith("-"):
                options.append(word)
        if self.world.posix and "-e" not in options:
            options.append("-e")
        return ("set " + " ".join(options)) if options else ""


class _RecipeError(Exception):
    def __init__(self, message: str | None):
        super().__init__(message)
        self.message = f"*** {message}.  Stop."


class _NoRule(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def _continues(text: str) -> bool:
    count = len(text) - len(text.rstrip("\\"))
    return count % 2 == 1


def _has_markers(text: str) -> bool:
    return ENV in text or SUB in text or "}" in text


def _modifiers(text: str) -> tuple[set[str], str]:
    modifiers: set[str] = set()
    while True:
        match = re.match(r"^(override|export|private|unexport)\s+", text)
        if not match:
            return modifiers, text
        modifiers.add(match.group(1))
        text = text[match.end():]


def _condition_args(rest: str) -> tuple[str, str] | None:
    rest = rest.strip()
    if rest.startswith("("):
        end = _closing(rest, 0)
        if end < 0 or rest[end + 1:].strip():
            return None
        parts = _split_args(rest[1:end], 2)
        if len(parts) != 2:
            return None
        return parts[0], parts[1]
    match = re.match(r"""^(["'])(.*?)\1\s+(["'])(.*?)\3\s*$""", rest)
    if match:
        return match.group(2), match.group(4)
    return None


MODELS = (Make(),)
