"""GNU ``sed [OPTIONS] {SCRIPT | -e SCRIPT | -f FILE}... [FILE...]``.

The v1 contract, with awk's three outcomes (see :mod:`.awk`):

1. A pure transformation (``s/a/b/g``, ``1d``, ``-n 5p``) reads its files
   and writes text nobody can predict: no finding. ``-i`` rewrites each
   file it can read (not one evidence says is missing) (and writes ``FILE.SUFFIX``, a copy, with ``-iSUFFIX``).
2. Files and code the script names are effects: ``w FILE``, ``W FILE`` and
   ``s///w FILE`` write FILE; ``r FILE``, ``R FILE`` read it; ``e COMMAND``
   runs COMMAND, which is analyzed. ``e`` alone and ``s///e`` run the text
   being edited as a command: code that cannot be read
   (execution.unresolved), as is a script whose unknown parts may change
   its commands.
3. A script the model cannot read (a syntax error, a command it does not
   know) is an unknown option: what it does is not known.

``--sandbox`` refuses scripts with ``e``, ``r`` and ``w``.
"""
from __future__ import annotations

import re

from ..core.effects import Action, Effect, Reach
from ..core.state import Status
from ..core.targets import TerminalTarget, UnknownReason, UnknownTarget
from ..core.text import Arg, Glob, Opaque, Text, TextKind
from ..core.values import Value
from .base import CodeRun, CommandResult, Invocation, broken, information, unmodeled_options
from .cat import read_target
from .options import OptionSpec, parse

SPEC = OptionSpec.of(
    "nrEsuzb", "efl", short_optional="i",
    long_flags=("--quiet", "--silent", "--regexp-extended", "--separate", "--unbuffered", "--null-data",
                "--posix", "--sandbox", "--debug", "--follow-symlinks", "--binary"),
    long_valued=("--expression", "--file", "--line-length"), long_optional=("--in-place",))

_MARK = 0xE000           # unknown parts of a script are private-use characters from here
_SIMPLE = set("=dDgGhHnNpPxzF")


class NotUnderstood(Exception):
    pass


class Unresolved(Exception):
    pass


class _Found:
    def __init__(self) -> None:
        self.writes: list[Text] = []
        self.reads: list[tuple[Text, bool]] = []          # (file, certain)
        self.runs: list[str] = []
        self.unresolved: list[str] = []
        self.sandboxed: list[str] = []


class _Script:
    """A scanner over one script: it finds the commands that touch files or
    run code, and checks that the rest is sed it can read."""

    def __init__(self, text: str, unknown: dict[str, Opaque], found: _Found):
        self.text, self.unknown, self.found, self.at = text, unknown, found, 0

    # Characters --------------------------------------------------------------------------
    def peek(self) -> str:
        return self.text[self.at] if self.at < len(self.text) else ""

    def take(self) -> str:
        char = self.peek()
        self.at += 1
        return char

    def blanks(self) -> None:
        while self.peek() in (" ", "\t"):
            self.at += 1

    def is_unknown(self, char: str) -> bool:
        return char in self.unknown

    def rest_of_line(self) -> str:
        end = self.text.find("\n", self.at)
        end = len(self.text) if end < 0 else end
        value, self.at = self.text[self.at:end], end
        return value

    def as_text(self, value: str) -> Text:
        segments: list = []
        for char in value:
            if char in self.unknown:
                segments.append(self.unknown[char])
            elif segments and isinstance(segments[-1], str):
                segments[-1] += char
            else:
                segments.append(char)
        return Text(tuple(segments))

    # Script ------------------------------------------------------------------------------
    def scan(self) -> None:
        if self.text.startswith("#n\n") or self.text == "#n":
            self.at = 3
        while True:
            while self.peek() in (" ", "\t", "\n", ";"):
                self.at += 1
            if not self.peek():
                return
            if self.peek() == "#":
                self.rest_of_line()
                continue
            addressed = self.addresses()
            self.blanks()
            while self.peek() == "!":
                self.at += 1
                self.blanks()
            command = self.take()
            if not command:
                raise NotUnderstood("missing command")
            if self.is_unknown(command):
                raise Unresolved("a command from an unknown value")
            self.command(command, addressed)
            self.blanks()
            if command != "{" and self.peek() not in ("", "\n", ";", "}", "#"):
                raise NotUnderstood(f"extra characters after command {command}")

    def addresses(self) -> bool:
        if not self.address():
            return False
        self.blanks()
        if self.peek() == ",":
            self.at += 1
            self.blanks()
            if self.peek() in ("+", "~"):
                self.at += 1
                self.number(required=True)
            elif not self.address():
                raise NotUnderstood("unexpected ,")
        return True

    def address(self) -> bool:
        char = self.peek()
        if char.isdigit():
            self.number(required=True)
            if self.peek() == "~":
                self.at += 1
                self.number(required=True)
            return True
        if char == "$":
            self.at += 1
            return True
        if char in ("/", "\\"):
            self.at += 1
            delimiter = self.take() if char == "\\" else "/"
            self.delimited(delimiter)
            while self.peek() in ("I", "M"):
                self.at += 1
            return True
        if self.is_unknown(char):
            raise Unresolved("an address from an unknown value")
        return False

    def number(self, *, required: bool) -> None:
        start = self.at
        while self.peek().isdigit():
            self.at += 1
        if self.is_unknown(self.peek()):
            raise Unresolved("a number from an unknown value")
        if required and self.at == start:
            raise NotUnderstood("expected a number")

    def delimited(self, delimiter: str) -> str:
        """Text up to an unescaped ``delimiter`` (a regular expression or a
        replacement); a bracket expression may hold the delimiter."""
        if not delimiter or delimiter in ("\n", "\\"):
            raise NotUnderstood("bad delimiter")
        start = self.at
        bracket = False
        while True:
            char = self.take()
            if not char:
                raise NotUnderstood(f"unterminated `{delimiter}'")
            if self.is_unknown(char):
                part = self.unknown[char]
                if part.may_contain(delimiter) or part.may_contain("\n") or (bracket and part.may_contain("]")):
                    raise Unresolved("an unknown value may end the expression")
                continue
            if char == "\\":
                following = self.take()
                if self.is_unknown(following):
                    raise Unresolved("an unknown value after a backslash")
                if not following:
                    raise NotUnderstood("trailing backslash")
                continue
            if bracket:
                if char == "]" and self.at - 1 > bracket_start:
                    bracket = False
                elif char == "[" and self.peek() in (":", ".", "="):
                    close = self.peek() + "]"
                    end = self.text.find(close, self.at + 1)
                    if end < 0:
                        raise NotUnderstood("unterminated bracket")
                    self.at = end + 2
                continue
            if char == "[" and delimiter != "[":
                bracket = True
                if self.peek() == "^":
                    self.at += 1
                bracket_start = self.at
                if self.peek() == "]":
                    self.at += 1
                continue
            if char == "\n" and delimiter != "\n":
                raise NotUnderstood("newline in an expression")
            if char == delimiter:
                return self.text[start:self.at - 1]

    def command(self, command: str, addressed: bool) -> None:
        found = self.found
        if command in "{}" or command in _SIMPLE:
            return
        if command == ":":
            self.blanks()
            label = re.match(r"[^;\n]*", self.text[self.at:])
            assert label is not None
            if not label.group(0).strip():
                raise NotUnderstood("\":\" lacks a label")
            if any(self.is_unknown(c) for c in label.group(0)):
                raise Unresolved("a label from an unknown value")
            self.at += label.end()
            return
        if command in "btT":
            self.blanks()
            label = re.match(r"[^;\n}]*", self.text[self.at:])
            assert label is not None
            if any(self.is_unknown(c) for c in label.group(0)):
                raise Unresolved("a label from an unknown value")
            self.at += label.end()
            return
        if command in "qQlL":
            self.blanks()
            self.number(required=False)
            return
        if command == "v":
            self.blanks()
            self.rest_word()
            return
        if command in "aic":
            self.text_argument()
            return
        if command == "s":
            delimiter = self.take()
            if self.is_unknown(delimiter):
                raise Unresolved("a delimiter from an unknown value")
            self.delimited(delimiter)
            self.delimited(delimiter)
            self.substitution_flags(addressed)
            return
        if command == "y":
            delimiter = self.take()
            if self.is_unknown(delimiter):
                raise Unresolved("a delimiter from an unknown value")
            self.delimited(delimiter)
            self.delimited(delimiter)
            return
        if command in "rRwW":
            self.blanks()
            name = self.rest_of_line()
            if not name:
                raise NotUnderstood(f"missing filename in r/R/w/W commands")
            found.sandboxed.append(command)
            if command in "wW":
                found.writes.append(self.as_text(name))
            else:
                found.reads.append((self.as_text(name), not addressed))
            return
        if command == "e":
            self.blanks()
            line = self.rest_of_line()
            found.sandboxed.append(command)
            if not line:
                found.unresolved.append("e runs the text being edited as a command")
            elif any(self.is_unknown(c) for c in line):
                found.unresolved.append("e runs a command with unknown parts")
            else:
                found.runs.append(line)
            return
        raise NotUnderstood(f"unknown command: `{command}'")

    def rest_word(self) -> None:
        while self.peek() and self.peek() not in (" ", "\t", "\n", ";", "}"):
            self.at += 1

    def text_argument(self) -> None:
        """``a\\`` and the lines after it (``\\`` at a line's end continues),
        or GNU's one-line ``a TEXT``."""
        self.blanks()
        if self.peek() == "\\":
            self.at += 1
            if self.peek() == "\n":
                self.at += 1
        while True:
            line = self.rest_of_line()
            if line.endswith("\\") and self.peek() == "\n":
                self.at += 1
                continue
            return

    def substitution_flags(self, addressed: bool) -> None:
        while True:
            char = self.peek()
            if char in ("g", "p", "i", "I", "m", "M") or char.isdigit():
                self.at += 1
                continue
            if char == "e":
                self.at += 1
                self.found.sandboxed.append("e")
                self.found.unresolved.append("s///e runs the edited text as a command")
                continue
            if char == "w":
                self.at += 1
                self.blanks()
                name = self.rest_of_line()
                if not name:
                    raise NotUnderstood("missing filename in s///w")
                self.found.sandboxed.append("w")
                self.found.writes.append(self.as_text(name))
                return
            if self.is_unknown(char):
                raise Unresolved("substitution flags from an unknown value")
            if char in ("", "\n", ";", "}", "#", " ", "\t"):
                return
            raise NotUnderstood("unknown option to `s'")


def scan(source: str, unknown: dict[str, Opaque] | None = None) -> _Found:
    """The files and code one script uses; raises NotUnderstood or Unresolved."""
    found = _Found()
    _Script(source, unknown or {}, found).scan()
    return found


def _marked(text: Text, unknown: dict[str, Opaque]) -> str | None:
    """A script with each unknown part as one private-use character."""
    pieces = []
    for segment in text.segments:
        if isinstance(segment, str):
            pieces.append(segment)
        elif isinstance(segment, Glob):
            pieces.append(segment.pattern)
        else:
            mark = chr(_MARK + len(unknown))
            unknown[mark] = segment
            pieces.append(mark)
    return "".join(pieces)


class Sed:
    names = frozenset({"sed"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version"):
            return information(call)
        result = CommandResult()
        statuses: set[Status] = set()
        operands = list(parsed.operands)
        scripts: list[tuple[Text, str]] = []                   # (script, where it came from)
        expressions = [v for name in ("-e", "--expression") for v in parsed.options.get(name, []) if v is not None]
        files = [v for name in ("-f", "--file") for v in parsed.options.get(name, []) if v is not None]
        for value in expressions:
            scripts.append((value.text, value.describe()))
        for value in files:
            if value.known in ("-", "/dev/stdin"):
                content = call.stdin
            else:
                content, status = read_target(call, value.text, result)
                statuses.add(status)
                if status is Status.FAILURE:
                    return CommandResult(effects=result.effects, status=Status.FAILURE,
                                         stderr=Value.literal(f"sed: couldn't open file {value.describe()}\n"))
            if content.single is None or content.single.known is None:
                result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                    UnknownReason.CODE_UNAVAILABLE, f"sed: script file {value.describe()}")))
                statuses.add(Status.UNKNOWN)
                continue
            scripts.append((content.single, value.describe()))
        if not expressions and not files:
            if not operands:
                return broken(call, "no script specified")
            script = operands.pop(0)
            scripts.append((script.text, script.describe()))
        found = _Found()
        for text, origin in scripts:
            unknown: dict[str, Opaque] = {}
            source = _marked(text, unknown)
            try:
                _Script(source or "", unknown, found).scan()
            except NotUnderstood as error:
                return unmodeled_options(call, [f"script {origin}: {error}"])
            except Unresolved as error:
                found.unresolved.append(f"script {origin}: {error}")
        if parsed.has("--sandbox") and found.sandboxed:
            return broken(call, "e/r/w commands disabled in sandbox mode")
        in_place = parsed.has("-i", "--in-place")
        inputs = [a for a in operands if a.known != "-"]
        if in_place and not inputs:
            return broken(call, "no input files")
        readable = []
        for operand in inputs:
            _, status = read_target(call, operand.text, result)
            statuses.add(status)
            if status is not Status.FAILURE:
                readable.append(operand)
        # w files are opened (emptied) when sed starts, whatever the input.
        for name in found.writes:
            target = call.paths.target(name)
            if not isinstance(target, TerminalTarget):
                result.effects.append(Effect(Action.WRITE, target, Value.opaque(TextKind.ANY, "lines sed writes")))
        for name, certain in found.reads:
            if name.known in ("/dev/stdin", "-"):
                continue
            result.effects.append(Effect(Action.READ, call.paths.target(name),
                                         reach=Reach.CERTAIN if certain else Reach.POSSIBLE))
        for reason in found.unresolved:
            result.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.UNRESOLVED_COMMAND,
                                                                       f"sed: {reason}")))
        result.runs = [CodeRun(code, certain=False) for code in found.runs]
        if in_place:
            suffix = parsed.value("-i", "--in-place")
            # sed -i edits only a file it can read: a missing one ("can't read") is left alone.
            for operand in readable:
                target = call.paths.target(operand.text)
                if suffix is not None and suffix.known != "":
                    result.effects.append(Effect(Action.WRITE, call.paths.target(_backup(operand.text, suffix)),
                                                 Value.opaque(TextKind.ANY, f"copy of {operand.describe()}")))
                result.effects.append(Effect(Action.WRITE, target, Value.opaque(
                    TextKind.ANY, f"{operand.describe()} edited by sed")))
        else:
            result.stdout = Value.opaque(TextKind.ANY, "text edited by sed")
        result.status = Status.SUCCESS if statuses <= {Status.SUCCESS} and not found.unresolved else (
            Status.FAILURE if statuses == {Status.FAILURE} else Status.UNKNOWN)
        return result


def _backup(name: Text, suffix: Arg) -> Text:
    """``-iSUFFIX``: FILE + SUFFIX; a ``*`` in SUFFIX is FILE's base name."""
    known = suffix.known
    if known is not None and "*" in known:
        base = name.known.rsplit("/", 1)[-1] if name.known is not None else None
        if base is None:
            return Text.opaque(TextKind.NONEMPTY, f"backup of {name.describe()}")
        replaced = known.replace("*", base)
        directory = name.known.rsplit("/", 1)[0] + "/" if name.known and "/" in name.known else ""
        return Text.literal(replaced if "/" in replaced else directory + replaced)
    return name + suffix.text
