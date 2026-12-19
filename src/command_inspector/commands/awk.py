"""``awk`` (POSIX awk, gawk, mawk, nawk): a program run over text.

This model is the example of how to model a command that computes. It does
not execute the awk program. It reads the program only for what reaches
outside awk:

* ``system(cmd)``, ``print | cmd``, ``print |& cmd`` and ``cmd | getline``
  run shell code. Code written out as string literals is handed to the
  shell (:class:`~.base.CodeRun`) and analyzed like ``sh -c``; code the
  program computes (``system("rm " $1)``) is ``execution.unresolved``.
* ``print > file``, ``print >> file`` and ``getline < file`` write and read
  files: known names are judged like any file; computed names are
  unresolved files.
* gawk's ``@include "file"`` (and ``-i``) adds program text from a file;
  ``@load`` (and ``-l``) loads a compiled extension, code that cannot be
  read (``execution.code-unavailable``); an indirect call ``@f()`` may
  call ``system`` (``execution.unresolved``).
* Changing ``ARGV`` or ``ARGC`` changes which input files are read.

A program with none of these is a pure transformation of text: its output
is unresolved, and it reports nothing. A program only partly known
(``awk "$PROG"``) may run anything: ``execution.unresolved``. The parts
that are known only as "safe" text (letters, digits, ``._+-``) inside a
string, a regular expression or after ``$`` (``awk "{print \\$$i}"``) cannot
change what the program does, and are allowed.

What the model cannot read (an unknown option, a ``-W`` it does not know,
a program its lexer cannot read, gawk's debugger, network special files
``/inet/...``) is ``execution.unknown-option``. It is MEDIUM like
``execution.unresolved``, so not understanding a program never lowers what
is reported about it.

Effects in a ``BEGIN`` or ``END`` action that every run reaches are certain;
effects in conditional code, in functions and in rules run per input line are
possible. Input files are read unless every rule is ``BEGIN`` (and the
program never calls a plain ``getline``).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..core.effects import Action, Effect, Reach
from ..core.state import Status
from ..core.targets import UnknownReason, UnknownTarget
from ..core.text import Glob, Opaque, Text, TextKind
from ..core.values import Value
from .base import Arg, CodeRun, CommandResult, Invocation, broken, information, unmodeled_options
from .cat import read_target
from .options import OptionSpec, informational, parse

SPEC = OptionSpec.of(
    "bcCghIkMnNOPrsStV", "eEfFilvW", short_optional="dDLop", posix=True,
    long_flags=("--characters-as-bytes", "--traditional", "--compat", "--copyright", "--copyleft", "--gen-pot",
                "--trace", "--csv", "--bignum", "--non-decimal-data", "--use-lc-numeric", "--optimize", "--posix",
                "--re-interval", "--no-optimize", "--sandbox", "--lint-old", "--usage"),
    long_valued=("--source", "--exec", "--file", "--field-separator", "--include", "--load", "--assign"),
    long_optional=("--dump-variables", "--debug", "--lint", "--pretty-print", "--profile"))

_INFORMATION = ("-h", "-V", "-C", "--usage", "--copyright", "--copyleft")
_NOT_RUN = ("-o", "--pretty-print", "-g", "--gen-pot")         # print the program or its strings, and stop
# -W words of mawk that gawk does not have (gawk's -W takes its long option names).
_MAWK_W = {"interactive": "", "posix_space": "", "random": "", "sprintf": "", "repetitions": "", "dump": "-o"}
_SOURCE_FILES = ("-f", "--file", "-E", "--exec", "-i", "--include")
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_MARK = "\x00"                 # an unknown, safe part of the program text
_INCLUDE_DEPTH = 8


class Awk:
    names = frozenset({"awk", "gawk", "mawk", "nawk"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        unclear = _w_options(parsed)
        if unclear:
            return unmodeled_options(call, unclear)
        if informational(parsed) or parsed.has(*_INFORMATION):
            return information(call)
        if parsed.has("-D", "--debug"):
            return unmodeled_options(call, ["--debug"])        # an interactive debugger runs the program
        return _Run(call, parsed).result()


def _w_options(parsed) -> list[str]:  # type: ignore[no-untyped-def]
    """``-W name[=value]``: gawk's long options and mawk's own words. Those
    known are recorded as the option they stand for; the rest are returned."""
    unclear = []
    for value in parsed.options.pop("-W", []):
        word = value.known if value is not None else None
        if word is None:
            unclear.append("-W " + (value.describe() if value is not None else ""))
            continue
        key = word.partition("=")[0]
        if key in _MAWK_W:
            if _MAWK_W[key]:
                parsed.options.setdefault(_MAWK_W[key], []).append(None)
            continue
        name = SPEC.long_name("--" + key)
        if name is None or name in SPEC.valued:
            unclear.append("-W " + word)
            continue
        parsed.options.setdefault(name, []).append(None)
    return unclear


@dataclass
class _Run:
    call: Invocation
    parsed: object
    out: CommandResult = field(default_factory=CommandResult)
    statuses: set = field(default_factory=set)

    def result(self) -> CommandResult:
        call, parsed = self.call, self.parsed
        out = self.out
        out.stdout = Value.opaque(TextKind.ANY, f"output of {call.name}")
        sandbox = parsed.has("-S", "--sandbox")
        operands = list(parsed.operands)
        sources = self._sources(operands)
        if sources is None:
            return broken(call, "no program text")
        for library in self._values("-l", "--load"):
            self._unavailable(f"extension {library.describe()}", certain=True)
        runs = not parsed.has(*_NOT_RUN)
        found = _Found()
        for text, origin in sources:
            if text is not None:
                self._program(text, origin, found, 0)
            else:
                found.reads_input = True             # an unknown program may read its input
        if runs:
            self._judge(found, sandbox)
            if found.reads_input:
                self._inputs(operands)
        self._side_files()
        out.status = Status.UNKNOWN if Status.UNKNOWN in self.statuses or found.exit_status else \
            Status.FAILURE if Status.FAILURE in self.statuses else Status.SUCCESS
        if out.status is not Status.SUCCESS:
            out.stderr = Value.opaque(TextKind.ANY, f"errors of {call.name}")
        return out

    # The program ----------------------------------------------------------------------------
    def _values(self, *names: str) -> list[Arg]:
        return [v for name in names for v in self.parsed.options.get(name, []) if v is not None]

    def _sources(self, operands: list[Arg]) -> list[tuple[str | None, str]] | None:
        """The program's texts: ``-f``/``-E``/``-i`` files and ``-e`` texts,
        or else the first operand. None when there is no program."""
        sources: list[tuple[str | None, str]] = []
        for arg in self._values(*_SOURCE_FILES):
            sources.append((self._read_source(arg.text), arg.describe()))
        for arg in self._values("-e", "--source"):
            sources.append((self._text_of(arg), arg.describe()))
        if self.parsed.has("-f", "--file", "-E", "--exec", "-e", "--source"):
            return sources
        if not operands:
            return None
        program = operands.pop(0)
        return [*sources, (self._text_of(program), program.describe())]

    def _text_of(self, arg: Arg) -> str | None:
        """A program written on the command line, with ``_MARK`` for its safe
        unknown parts. None (reported as unresolved) when other parts are unknown."""
        if arg.spread:
            return self._unresolved(f"{self.call.name} program {arg.describe()}", certain=True)
        pieces = []
        for segment in arg.text.segments:
            if isinstance(segment, str):
                pieces.append(segment)
            elif isinstance(segment, Glob):
                pieces.append(segment.pattern)
            elif isinstance(segment, Opaque) and segment.kind is TextKind.SAFE:
                pieces.append(_MARK)
            else:
                return self._unresolved(f"{self.call.name} program {arg.describe()}", certain=True)
        return "".join(pieces)

    def _read_source(self, text: Text) -> str | None:
        """A program file (``-f``, ``@include``): read, and its content returned."""
        call = self.call
        if text.known in ("-", "/dev/stdin"):
            content = call.stdin
        else:
            target = call.paths.target(text)
            # Read and run, like a script given to a shell: a missing one is execution.missing.
            self.out.effects.append(Effect(Action.READ, target))
            self.out.effects.append(Effect(Action.EXECUTE, target))
            content, status = read_target(call, text, CommandResult())
            if status is Status.FAILURE:
                self.statuses.add(Status.FAILURE)              # awk: can't open source file
                return None
        known = content.single.known if content.single is not None else None
        if known is None:
            self._unavailable(f"program file {text.describe()}", certain=True)
        return known

    def _program(self, source: str, origin: str, found: _Found, depth: int) -> None:
        try:
            tokens = tokenize(source)
        except Unresolved:
            self._unresolved(f"{self.call.name} program {origin}", certain=True)
            return
        except NotUnderstood as error:
            self.out.effects.append(_not_understood(self.call, f"program not understood: {error}"))
            self.statuses.add(Status.UNKNOWN)
            return
        found.merge(scan(tokens))
        for path, certain in found.take_includes():
            if path is None or depth >= _INCLUDE_DEPTH:
                self._unavailable(f"@include {path or 'of a computed file'}", certain)
                continue
            text = self._read_source(Text.literal(path))
            if text is not None:
                self._program(text, path, found, depth + 1)

    # What the program does --------------------------------------------------------------------
    def _judge(self, found: _Found, sandbox: bool) -> None:
        call = self.call
        for what in found.unclear:
            self.out.effects.append(_not_understood(call, what))
            self.statuses.add(Status.UNKNOWN)
        for name, certain in found.loads:
            if not sandbox:
                self._unavailable(f"extension {name or 'of a computed name'}", certain)
        if sandbox and (found.runs or found.files):
            self.statuses.add(Status.UNKNOWN)                  # gawk --sandbox stops the program there
            return
        for code, piped, certain, written in found.runs:
            if code is not None and code.startswith("/inet"):
                self.out.effects.append(_not_understood(call, f"network special file {code}"))
                self.statuses.add(Status.UNKNOWN)
            elif code is None:
                self._unresolved(f"{call.name}: {written}", certain)
            else:
                stdin = Value.opaque(TextKind.ANY, f"output of {call.name}") if piped else None
                self.out.runs.append(CodeRun(code, stdin, certain))
        for action, path, certain in found.files:
            text = Text.literal(path) if path is not None else \
                Text.opaque(TextKind.ANY, f"a file named by {call.name}")
            if path is not None and path.startswith("/inet"):
                self.out.effects.append(_not_understood(call, f"network special file {path}"))
                continue
            content = Value.opaque(TextKind.ANY, f"output of {call.name}") if action is not Action.READ else None
            self.out.effects.append(Effect(action, call.paths.target(text), content,
                                           reach=Reach.CERTAIN if certain else Reach.POSSIBLE))
        if found.argv_changed:
            self.out.effects.append(Effect(Action.READ, call.paths.target(
                Text.opaque(TextKind.ANY, f"a file named in ARGV of {call.name}")), reach=Reach.POSSIBLE))

    def _inputs(self, operands: list[Arg]) -> None:
        """The input files; ``var=value`` operands are assignments."""
        files = [a for a in operands if a.spread or a.known is None or not _ASSIGNMENT.match(a.known)]
        for arg in files:
            if arg.known == "-":
                continue
            _, status = read_target(self.call, arg.text, self.out)
            self.statuses.add(status)

    def _side_files(self) -> None:
        """gawk's -d (variables), -p (profile) and -o (the program, pretty)."""
        for names, default in ((("-d", "--dump-variables"), "awkvars.out"),
                               (("-p", "--profile", "-o", "--pretty-print"), "awkprof.out")):
            if not self.parsed.has(*names):
                continue
            given = self._values(*names)
            text = given[-1].text if given else Text.literal(default)
            if text.known in ("-", "/dev/stdout"):
                continue
            self.out.effects.append(Effect(Action.WRITE, self.call.paths.target(text),
                                           Value.opaque(TextKind.ANY, f"report of {self.call.name}")))

    def _unresolved(self, subject: str, certain: bool) -> None:
        self.out.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.UNRESOLVED_COMMAND, subject,
                                                                     site_certain=certain),
                                       reach=Reach.CERTAIN if certain else Reach.POSSIBLE))
        self.statuses.add(Status.UNKNOWN)
        return None

    def _unavailable(self, subject: str, certain: bool) -> None:
        self.out.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE,
                                                                     f"{self.call.name}: {subject}"),
                                       reach=Reach.CERTAIN if certain else Reach.POSSIBLE))
        self.statuses.add(Status.UNKNOWN)


def _not_understood(call: Invocation, what: str) -> Effect:
    return Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.UNMODELED_OPTIONS, f"{call.name}: {what}"))


# Lexer ---------------------------------------------------------------------------------------

class NotUnderstood(Exception):
    """Text the lexer cannot read (awk would reject it, or the lexer is wrong)."""


class Unresolved(Exception):
    """An unknown part of the program text where it may change what runs."""


@dataclass(frozen=True)
class Token:
    kind: str           # str, re, num, name, op, nl, at
    text: str
    value: str | None = None     # a string's value; None when it has unknown parts


KEYWORDS = frozenset({"BEGIN", "END", "BEGINFILE", "ENDFILE", "function", "func", "if", "else", "while", "for", "do",
                      "break", "continue", "next", "nextfile", "exit", "return", "delete", "getline", "print",
                      "printf", "in", "switch", "case", "default"})
_OPERATORS = ("**=", "|&", "||", "&&", "==", "!=", "<=", ">=", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=", ">>",
              "!~", "**", *"{}()[];,<>|!~?:=+-*/%^$")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "/": "/", "a": "\a", "b": "\b", "f": "\f",
            "v": "\v"}
_NUMBER = re.compile(r"0[xX][0-9a-fA-F]+|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)?")
_DIGITS = "0123456789"


def _operand(token: Token | None) -> bool:
    """Whether ``token`` ends an operand (so a following ``/`` divides)."""
    if token is None:
        return False
    if token.kind in ("str", "re", "num"):
        return True
    if token.kind == "name":
        return token.text not in KEYWORDS
    return token.text in (")", "]", "$", "++", "--")


def tokenize(source: str) -> list[Token]:
    tokens: list[Token] = []
    i, n = 0, len(source)
    while i < n:
        c = source[i]
        if c in " \t\r":
            i += 1
        elif c == "\\" and source[i + 1:i + 2] == "\n":
            i += 2
        elif c == "\\" and source[i + 1:i + 3] == "\r\n":
            i += 3
        elif c == "\n":
            tokens.append(Token("nl", "\n"))
            i += 1
        elif c == "#":
            while i < n and source[i] != "\n":
                i += 1
        elif c == '"':
            i = _string(source, i, tokens)
        elif c == "/" and not _operand(tokens[-1] if tokens else None):
            i = _regex(source, i, tokens)
        elif c == _MARK:
            # Only a field number: $ followed by safe text, not a call or a getline.
            following = source[i + 1:].lstrip(" \t")[:1]
            if not tokens or tokens[-1].text != "$" or following in ("(", "<"):
                raise Unresolved()
            tokens.append(Token("num", c))
            i += 1
        elif c in _DIGITS or (c == "." and source[i + 1:i + 2] in _DIGITS and source[i + 1:i + 2]):
            match = _NUMBER.match(source, i)
            assert match is not None
            tokens.append(Token("num", match.group(0)))
            i = match.end()
        elif (c.isascii() and c.isalpha()) or c == "_":     # é, ² : not awk (an error, as in gawk)
            match = _NAME.match(source, i)
            assert match is not None
            tokens.append(Token("name", match.group(0)))
            i = match.end()
        elif c == "@":
            tokens.append(Token("at", c))
            i += 1
        else:
            operator = next((o for o in _OPERATORS if source.startswith(o, i)), None)
            if operator is None:
                raise NotUnderstood(f"unexpected {c!r}")
            tokens.append(Token("op", operator))
            i += len(operator)
    _balanced(tokens)
    return tokens


def _string(source: str, i: int, tokens: list[Token]) -> int:
    j, value, known = i + 1, [], True
    while j < len(source) and source[j] != '"':
        c = source[j]
        if c == "\n":
            raise NotUnderstood("a string is not closed")
        if c == "\\":
            j += 1
            escape = source[j:j + 1]
            if escape in tuple("01234567"):
                digits = re.match(r"[0-7]{1,3}", source[j:])
                assert digits is not None
                value.append(chr(int(digits.group(0), 8)))
                j += len(digits.group(0))
                continue
            if escape == "\n":
                j += 1
                continue
            value.append(_ESCAPES.get(escape, escape))
        elif c == _MARK:
            known = False
        else:
            value.append(c)
        j += 1
    if j >= len(source):
        raise NotUnderstood("a string is not closed")
    tokens.append(Token("str", source[i:j + 1], "".join(value) if known else None))
    return j + 1


def _regex(source: str, i: int, tokens: list[Token]) -> int:
    j, bracket = i + 1, False
    while j < len(source):
        c = source[j]
        if c == "\n":
            raise NotUnderstood("a regular expression is not closed")
        if c == "\\":
            j += 2
            continue
        if bracket:
            bracket = c != "]"
        elif c == "[":
            bracket = True
            j += 1
            if source[j:j + 1] == "^":
                j += 1
            if source[j:j + 1] == "]":
                j += 1
            continue
        elif c == "/":
            tokens.append(Token("re", source[i:j + 1]))
            return j + 1
        j += 1
    raise NotUnderstood("a regular expression is not closed")


def _balanced(tokens: list[Token]) -> None:
    stack: list[str] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    for token in tokens:
        if token.kind != "op":
            continue
        if token.text in "([{":
            stack.append(token.text)
        elif token.text in pairs:
            if not stack or stack.pop() != pairs[token.text]:
                raise NotUnderstood(f"unbalanced {token.text!r}")
    if stack:
        raise NotUnderstood(f"unbalanced {stack[-1]!r}")


# What a program reaches outside awk ------------------------------------------------------------

@dataclass
class _Found:
    runs: list[tuple[str | None, bool, bool, str]] = field(default_factory=list)   # code, piped, certain, as written
    files: list[tuple[Action, str | None, bool]] = field(default_factory=list)      # action, path, certain
    loads: list[tuple[str | None, bool]] = field(default_factory=list)
    includes: list[tuple[str | None, bool]] = field(default_factory=list)
    unclear: list[str] = field(default_factory=list)
    reads_input: bool = False
    argv_changed: bool = False
    exit_status: bool = False        # an exit with a status that may not be 0

    def merge(self, other: _Found) -> None:
        self.runs += other.runs
        self.files += other.files
        self.loads += other.loads
        self.includes += other.includes
        self.unclear += other.unclear
        self.reads_input |= other.reads_input
        self.argv_changed |= other.argv_changed
        self.exit_status |= other.exit_status

    def take_includes(self) -> list[tuple[str | None, bool]]:
        taken, self.includes = self.includes, []
        return taken


_TERMINATORS = (";", "}")
_CONTINUES = (",", "{", "&&", "||", "do", "else", ";")   # a newline after these does not end the statement
_ASSIGN = ("=", "+=", "-=", "*=", "/=", "%=", "^=", "**=", "++", "--")


def scan(tokens: list[Token]) -> _Found:
    """One pass over the program: rule kinds, which code every run reaches,
    and the constructs that reach outside awk."""
    found = _Found()
    braces: list[bool] = []          # per open brace: entered conditionally
    parens = 0
    rule = "main"
    pattern: list[Token] = []
    only_begin = True
    control_close: int | None = None  # the ")" ending an if/while/for condition
    conditional_next = False          # the next statement (or block) is a branch body
    single = 0                        # a one-statement branch body: 1 before it starts, 2 in it
    in_statement = False              # && || ? seen in this statement
    exited: set[str] = set()

    def certain() -> bool:
        return (rule in ("BEGIN", "END") and not any(braces[1:]) and not single and not in_statement
                and rule not in exited)

    for i, token in enumerate(tokens):
        text = token.text
        depth = len(braces)
        # Rules at the top level.
        if depth == 0:
            if token.kind == "op" and text == "{":
                head = pattern[0].text if pattern else ""
                rule = head if head in ("BEGIN", "END", "BEGINFILE", "ENDFILE") else \
                    "function" if head in ("function", "func") else "main"
                if rule not in ("BEGIN", "function"):
                    only_begin = False
                pattern = []
                braces.append(False)
                continue
            if token.kind == "nl" or text == ";":
                if pattern and pattern[0].text not in ("function", "func"):
                    only_begin = False               # a pattern without an action prints matching lines
                pattern = []
                continue
            pattern.append(token)
            rule = "main"
        # Branches: what follows an if/while/for condition, or else, runs conditionally.
        if token.kind == "name" and text in ("if", "while", "for") and i + 1 < len(tokens) and tokens[i + 1].text == "(":
            control_close = _group_end(tokens, i + 1)
        if single == 1 and token.kind != "nl":
            single = 2
        if i == control_close or (token.kind == "name" and text == "else"):
            control_close = None
            conditional_next = True
            if _next_significant(tokens, i).text != "{":
                single = 1
                conditional_next = False
        if token.kind == "op":
            if text in ("(", "["):
                parens += 1
            elif text in (")", "]"):
                parens -= 1
            elif text == "{" and depth > 0:
                braces.append(conditional_next or bool(single) or in_statement)
                conditional_next = in_statement = False
                single = 0
                continue
            elif text == "}" and depth > 0:
                braces.pop()
                single = 0
                in_statement = False
                if not braces:
                    rule = "main"
                continue
            elif text in ("&&", "||", "?"):
                in_statement = True
        ends = parens == 0 and depth > 0 and (text == ";" or (token.kind == "nl" and not _continues(tokens, i)))
        if token.kind == "name" and text == "exit":
            following = tokens[i + 1] if i + 1 < len(tokens) else None
            if following is not None and following.kind not in ("nl",) and following.text not in _TERMINATORS \
                    and following.text != "0":
                found.exit_status = True
        _construct(tokens, i, found, certain(), depth > 0 or rule == "main")
        if token.kind == "name" and text == "exit" and depth > 0 and not single and not any(braces[1:]):
            exited.add(rule)
        if ends:
            in_statement = False
            if single == 2:
                single = 0
    if pattern and pattern[0].text not in ("function", "func"):
        only_begin = False
    found.reads_input = found.reads_input or not only_begin
    return found


def _construct(tokens: list[Token], i: int, found: _Found, certain: bool, code: bool) -> None:
    token = tokens[i]
    after = tokens[i + 1] if i + 1 < len(tokens) else None
    if not code:
        return
    if token.kind == "name" and token.text == "system" and after is not None and after.text == "(":
        end = _group_end(tokens, i + 1)
        found.runs.append((_literal(tokens[i + 2:end]), False, certain, _written(tokens[i:end + 1])))
    elif token.kind == "name" and token.text in ("print", "printf"):
        _print(tokens, i, found, certain)
    elif token.kind == "op" and token.text in ("|", "|&") and after is not None and after.text == "getline":
        found.runs.append((_preceding_literal(tokens, i), False, certain, _written(tokens[max(0, i - 3):i + 2])))
    elif token.kind == "name" and token.text == "getline":
        _getline(tokens, i, found, certain)
    elif token.kind == "at" and after is not None:
        target = tokens[i + 2] if i + 2 < len(tokens) else None
        value = target.value if target is not None and target.kind == "str" else None
        if after.text == "load":
            found.loads.append((value, certain))
        elif after.text == "include":
            found.includes.append((value, certain))
        elif after.text == "namespace":
            pass
        elif after.kind == "name" and target is not None and target.text == "(":
            # An indirect call: the function's name is a value; it may be system.
            found.runs.append((None, False, certain, _written(tokens[i:_group_end(tokens, i + 2) + 1])))
        else:
            found.unclear.append(f"directive @{after.text}")
    elif token.kind == "name" and token.text in ("ARGV", "ARGC"):
        before = tokens[i - 1].text if i > 0 else ""
        j = _group_end(tokens, i + 1) + 1 if after is not None and after.text == "[" else i + 1
        following = tokens[j].text if j < len(tokens) else ""
        if before in ("delete", "++", "--") or following in _ASSIGN:
            found.argv_changed = True


def _print(tokens: list[Token], i: int, found: _Found, certain: bool) -> None:
    """``print ... > file``, ``>> file``, ``| cmd``, ``|& cmd``."""
    depth = 0
    redirect: int | None = None
    j = i + 1
    while j < len(tokens):
        token = tokens[j]
        if token.kind == "op" and token.text in ("(", "["):
            depth += 1
        elif token.kind == "op" and token.text in (")", "]"):
            depth -= 1
            if depth < 0:
                break
        elif depth == 0 and (token.text in _TERMINATORS or (token.kind == "nl" and not _continues(tokens, j))):
            break
        elif depth == 0 and redirect is None and token.kind == "op" and token.text in (">", ">>", "|", "|&"):
            redirect = j
        j += 1
    if redirect is None:
        return
    operator, target = tokens[redirect].text, tokens[redirect + 1:j]
    value = _literal(target)
    if operator in ("|", "|&"):
        found.runs.append((value, True, certain, _written(tokens[i:j])))
    else:
        found.files.append((Action.APPEND if operator == ">>" else Action.WRITE, value, certain))


def _getline(tokens: list[Token], i: int, found: _Found, certain: bool) -> None:
    """``getline [var] < file``; a plain ``getline`` reads the input."""
    piped = i > 0 and tokens[i - 1].text in ("|", "|&")
    j = i + 1
    if j < len(tokens) and tokens[j].kind == "name" and tokens[j].text not in KEYWORDS:
        j += 1
        if j < len(tokens) and tokens[j].text == "[":
            j = _group_end(tokens, j) + 1
    elif j < len(tokens) and tokens[j].text == "$":
        j += 1
        if j < len(tokens) and tokens[j].text == "(":
            j = _group_end(tokens, j) + 1
        elif j < len(tokens):
            j += 1
    if j < len(tokens) and tokens[j].text == "<":
        target = tokens[j + 1] if j + 1 < len(tokens) else None
        path = target.value if target is not None and target.kind == "str" else None
        found.files.append((Action.READ, path, certain))
    elif not piped:
        found.reads_input = True


def _group_end(tokens: list[Token], start: int) -> int:
    """The index of the bracket closing the one at ``start``."""
    depth = 0
    for j in range(start, len(tokens)):
        if tokens[j].kind != "op":
            continue
        if tokens[j].text in ("(", "["):
            depth += 1
        elif tokens[j].text in (")", "]"):
            depth -= 1
            if depth == 0:
                return j
    return len(tokens) - 1


def _next_significant(tokens: list[Token], i: int) -> Token:
    for token in tokens[i + 1:]:
        if token.kind != "nl":
            return token
    return Token("nl", "")


def _continues(tokens: list[Token], i: int) -> bool:
    """Whether the newline at ``i`` continues the statement."""
    previous = tokens[i - 1] if i > 0 else None
    return previous is not None and previous.text in _CONTINUES


def _literal(tokens: list[Token]) -> str | None:
    """The value of an expression made only of string literals (and parentheses)."""
    while len(tokens) >= 2 and tokens[0].text == "(" and _group_end(tokens, 0) == len(tokens) - 1:
        tokens = tokens[1:-1]
    tokens = [t for t in tokens if t.kind != "nl"]
    if not tokens or any(t.kind != "str" or t.value is None for t in tokens):
        return None
    return "".join(t.value or "" for t in tokens)


def _preceding_literal(tokens: list[Token], i: int) -> str | None:
    """The command of ``"cmd" | getline``: a string or a parenthesized one,
    not part of a longer expression."""
    j = i - 1
    if j < 0:
        return None
    if tokens[j].text == ")":
        start = next((k for k in range(j, -1, -1) if _group_end(tokens, k) == j and tokens[k].text == "("), None)
        if start is None:
            return None
        inner, before = tokens[start + 1:j], start - 1
    elif tokens[j].kind == "str":
        inner, before = [tokens[j]], j - 1
    else:
        return None
    if before >= 0 and _operand(tokens[before]):
        return None
    return _literal(inner)


def _written(tokens: list[Token]) -> str:
    return " ".join(t.text for t in tokens if t.kind != "nl").replace(_MARK, "<...>")

