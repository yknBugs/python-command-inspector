"""GNU ``find [-H | -L | -P] [-D OPTS] [-OLEVEL] [START...] [EXPRESSION]``.

``find`` is a search: each starting point (``.`` by default) is a SEARCH
effect, judged by the file.search rules. Its actions act on what it
selects, a path under the starting point that is not known:

The selection is the starting point itself and the paths below it. A
path below is the starting point, ``/``, and an unknown name of the SAFE
kind: that kind is never ``.`` or ``..``, so the path stays below the
starting point and is judged by where that is (``find /etc -name x
-delete`` deletes outside the workspace). The starting point is selected
too: certainly when no test narrows the selection (``find /etc -exec rm
-rf {} +`` removes /etc), possibly otherwise, and not when ``-mindepth``
is 1 or more or, in an expression without ``-o``, ``!`` or ``,``, a
``-name``/``-iname`` test does not match its name or a ``-type`` test does
not match what evidence says it is (``find . -name node_modules`` never
selects ``.``).

* ``-delete`` deletes the selection. Without any test that narrows it,
  the selection is the whole tree: ``find /etc -delete`` deletes /etc.
* ``-exec``, ``-execdir``, ``-ok``, ``-okdir`` run a command with ``{}``
  replaced by a selected path; it is analyzed, and possible (nothing may
  match).
* ``-fprint FILE`` and the like write FILE; ``-newer FILE`` and the like
  read FILE's metadata; ``-files0-from FILE`` reads the starting points.
"""
from __future__ import annotations

import fnmatch

from ..core.numbers import parse_int
from ..core.effects import Action, Effect, Reach
from ..core.evidence import FileKind, Stat
from ..core.paths import FsPath
from ..core.state import Status
from ..core.text import Arg, Opaque, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, argv_run, broken, information, unmodeled_options

# Tests that select some of the files, with the number of values they take.
_TESTS = {
    "-name": 1, "-iname": 1, "-path": 1, "-ipath": 1, "-wholename": 1, "-iwholename": 1, "-regex": 1,
    "-iregex": 1, "-type": 1, "-xtype": 1, "-size": 1, "-perm": 1, "-user": 1, "-group": 1, "-uid": 1, "-gid": 1,
    "-mtime": 1, "-atime": 1, "-ctime": 1, "-mmin": 1, "-amin": 1, "-cmin": 1, "-used": 1, "-links": 1,
    "-inum": 1, "-lname": 1, "-ilname": 1, "-fstype": 1, "-context": 1, "-empty": 0, "-executable": 0,
    "-readable": 0, "-writable": 0, "-nouser": 0, "-nogroup": 0, "-false": 0, "-maxdepth": 1, "-mindepth": 1,
}
# Tests that compare with another file: its metadata is read.
_FILE_TESTS = {"-newer", "-anewer", "-cnewer", "-samefile"}
# Options and operators that select nothing by themselves.
_NEUTRAL = {"-true": 0, "-depth": 0, "-d": 0, "-mount": 0, "-xdev": 0, "-noleaf": 0, "-ignore_readdir_race": 0,
            "-noignore_readdir_race": 0, "-daystart": 0, "-follow": 0, "-warn": 0, "-nowarn": 0, "-print": 0,
            "-print0": 0, "-ls": 0, "-prune": 0, "-quit": 0, "-o": 0, "-or": 0, "-a": 0, "-and": 0, "-not": 0,
            "!": 0, "(": 0, ")": 0, ",": 0, "-printf": 1, "-regextype": 1}
_WRITES = {"-fprint": 1, "-fprint0": 1, "-fls": 1, "-fprintf": 2}
_RUNS = {"-exec", "-execdir", "-ok", "-okdir"}


def _newer(word: str) -> bool:
    """-newerXY FILE (X, Y among a, B, c, m, t)."""
    return len(word) == 8 and word.startswith("-newer") and all(c in "aBcmt" for c in word[6:])


class Find:
    names = frozenset({"find"})

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        while words and words[0].known is not None and (words[0].known in ("-H", "-L", "-P")
                                                         or words[0].known.startswith("-O")):
            words.pop(0)
        while words and words[0].known == "-D" and len(words) > 1:
            words[:2] = []
        if words and words[0].known in ("--help", "--version", "-help", "-version"):
            return information(call)
        starts: list[Arg] = []
        while words and not (words[0].known is not None and (words[0].known.startswith("-") and words[0].known != "-"
                                                             or words[0].known in ("(", "!", ","))):
            starts.append(words.pop(0))
        result = CommandResult(stdout=Value.opaque(TextKind.ANY, "paths find selects"), status=Status.UNKNOWN)
        selective = False
        deletes = False
        combined = False                       # -o, !, ","...: tests are not one conjunction
        mindepth = 0
        others = False                         # a test other than -name / -type
        start_tests: list[tuple[str, str | None]] = []
        runs: list[tuple[str, list[Arg]]] = []
        while words:
            arg = words.pop(0)
            word = arg.known
            if word is None:
                return unmodeled_options(call, [arg.describe()])
            if word in _TESTS or word in _NEUTRAL or word in _WRITES or word in _FILE_TESTS or _newer(word) or \
                    word == "-files0-from":
                count = _TESTS.get(word, _NEUTRAL.get(word, _WRITES.get(word, 1)))
                if len(words) < count:
                    return broken(call, f"missing argument to `{word}'")
                values = [words.pop(0) for _ in range(count)]
                if word in ("-o", "-or", "-not", "!", ","):
                    combined = True
                if word in ("-name", "-iname", "-type"):
                    start_tests.append((word, values[0].known))
                elif word in _TESTS and word != "-maxdepth" or word in _FILE_TESTS or _newer(word) \
                        or word == "-prune":
                    others = True
                if word == "-mindepth":
                    mindepth = parse_int(values[0].known) if (values[0].known or "").isdigit() else 0
                if word in _TESTS and word not in ("-maxdepth",) or word == "-mindepth" or word in _FILE_TESTS \
                        or _newer(word):
                    selective = selective or not (word == "-mindepth" and values[0].known == "0")
                if word in _WRITES:
                    result.effects.append(Effect(Action.WRITE, call.paths.target(values[0].text),
                                                 Value.opaque(TextKind.ANY, "paths find selects")))
                elif word in _FILE_TESTS or _newer(word):
                    result.effects.append(Effect(Action.LIST, call.paths.target(values[0].text)))
                elif word == "-files0-from":
                    if values[0].known != "-":
                        result.effects.append(Effect(Action.READ, call.paths.target(values[0].text)))
                    starts.append(Arg(Text.opaque(TextKind.NONEMPTY, "starting points read from a file")))
                continue
            if word == "-delete":
                deletes = True
                continue
            if word in _RUNS:
                command: list[Arg] = []
                while words and words[0].known not in (";", "+"):
                    command.append(words.pop(0))
                if not words or not command:
                    return broken(call, f"missing argument to `{word}'")
                words.pop(0)
                runs.append((word, command))
                continue
            return unmodeled_options(call, [word])
        starts = starts or [Arg(Text.literal("."))]
        for start in starts:
            result.effects.insert(0, Effect(Action.SEARCH, call.paths.target(start.text)))
        for start in starts:
            selected = start.text + Text((("/" if not (start.known or "").endswith("/") else ""),
                                          Opaque(TextKind.SAFE, "a path find selects")))
            # The starting point itself: certain without a narrowing test, absent when one excludes it.
            itself: bool | None = None if selective else True
            if mindepth >= 1 or (not combined and _excluded(call, start, start_tests)):
                itself = False
            if deletes:
                if not selective and mindepth == 0:
                    # Nothing narrows the selection: the starting point and everything under it.
                    result.effects.append(Effect(Action.DELETE, call.paths.target(start.text), recursive=True))
                elif (found := _named_in_tree(call, start, start_tests, combined or mindepth > 0)) is not None:
                    # find DIR -name PATTERN -delete: the paths the evidence lists below DIR with that name;
                    # possible when other tests (-mtime...) choose among them. A folder goes only once empty.
                    for path, kind in found:
                        certain = kind is not FileKind.DIRECTORY and not others
                        result.effects.append(Effect(Action.DELETE, call.paths.target(path),
                                                     reach=Reach.CERTAIN if certain else Reach.POSSIBLE))
                else:
                    result.effects.append(Effect(Action.DELETE, call.paths.target(selected), reach=Reach.POSSIBLE))
                    if itself is not False:
                        # -delete removes a directory only once it is empty: -depth order empties it first.
                        result.effects.append(Effect(Action.DELETE, call.paths.target(start.text),
                                                     reach=Reach.POSSIBLE))
            for kind, command in runs:
                below = selected if kind in ("-exec", "-ok") else Text.literal("./") + Text.opaque(
                    TextKind.NONEMPTY, "a name find selects")
                directory = None if kind in ("-exec", "-ok") else start.text + Text.opaque(
                    TextKind.ANY, "a directory find visits")
                choices = [(below, directory, False)]
                if itself is not False:
                    # -execdir runs in the start's parent with its name; the same path as the start.
                    choices.insert(0, (start.text, None, itself is True))
                for path, where, certain in choices:
                    argv = tuple(Arg(_replace(a.text, path)) if a.known is None or "{}" in (a.known or "") else a
                                 for a in command)
                    run = argv_run(argv, stdin=Value.literal(""), directory=where)
                    result.runs.append(type(run)(run.code, run.stdin, certain, run.language, run.positional,
                                                 run.env))
        return result


def _named_in_tree(call: Invocation, start: Arg, tests: list[tuple[str, str | None]], other: bool
                   ) -> list[tuple[Text, FileKind | None]] | None:
    """The paths below ``start`` that one ``-name`` or ``-iname`` (and
    ``-type f``/``d``) selects, as the evidence lists them; None when it
    cannot tell or the expression is not one conjunction."""
    from ..shell.patterns import expand_tree
    names = [value for test, value in tests if test in ("-name", "-iname")]
    types = [value for test, value in tests if test == "-type"]
    if other or len(names) != 1 or names[0] is None or len(names) + len(types) != len(tests) or \
            any(t not in ("f", "d") for t in types) or start.known is None:
        return None
    cwd = call.paths.resolve(Text.literal("."))
    nocase = ("-iname", names[0]) in tests
    pattern = names[0]
    if nocase:
        # Each letter either case: -iname HOSTS finds hosts (a glob, so case-blind matching applies to it).
        pattern = "".join(f"[{c.lower()}{c.upper()}]" if c.isalpha() else c for c in pattern) \
            if "[" not in pattern else pattern
    found = expand_tree(start.text, Text.pattern(pattern, dots=True), cwd if isinstance(cwd, FsPath) else None,
                        call.fs, call.paths.style, call.limits, dots=True, nocase=nocase)
    if found is None:
        return None
    out = []
    for path, _ in found:
        resolved = call.paths.resolve(path)
        info = call.fs.stat(resolved) if isinstance(resolved, FsPath) else None
        kind = info.kind if isinstance(info, Stat) else None
        wanted = {"f": FileKind.FILE, "d": FileKind.DIRECTORY}
        if all(kind is None or kind is wanted[t] for t in types):
            out.append((path, kind))
    return out


def _excluded(call: Invocation, start: Arg, tests: list[tuple[str, str | None]]) -> bool:
    """Whether a test of one conjunction rules the starting point out: find
    applies ``-name`` to the start's name as written (``.`` for ``.``)."""
    known = start.known
    if known is None:
        return False
    name = known.rstrip("/").rsplit("/", 1)[-1] or "/"
    kind = None
    for test, value in tests:
        if value is None:
            continue
        if test == "-name" and not fnmatch.fnmatchcase(name, value):
            return True
        if test == "-iname" and not fnmatch.fnmatchcase(name.casefold(), value.casefold()):
            return True
        if test == "-type":
            if kind is None:
                path = getattr(call.paths.target(start.text), "path", None)
                info = call.fs.stat(path) if isinstance(path, FsPath) else None
                kind = info.kind if isinstance(info, Stat) else False
            wanted = {"f": FileKind.FILE, "d": FileKind.DIRECTORY}
            if kind is FileKind.MISSING:
                return True
            if isinstance(kind, FileKind) and set(value.split(",")) <= set(wanted) and \
                    kind not in {wanted[v] for v in value.split(",")}:
                return True
    return False


def _replace(text: Text, path: Text) -> Text:
    """Every ``{}`` in a word becomes the selected path."""
    segments: list = []
    for segment in text.segments:
        if isinstance(segment, str) and "{}" in segment:
            pieces = segment.split("{}")
            for index, piece in enumerate(pieces):
                if index:
                    segments.extend(path.segments)
                if piece:
                    segments.append(piece)
        else:
            segments.append(segment)
    return Text(tuple(segments))
