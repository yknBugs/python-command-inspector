"""Programs that only read: ``ls``, ``grep``, ``rg``, ``less``, ``more``, ``wc``.

* ``ls`` lists each operand (``.`` by default), the whole tree with ``-R``.
* ``grep`` reads its files (standard input when none), every file below a
  directory with ``-r``/``-R``; ``rg`` always searches directories
  recursively and, without a path, the current directory (or a piped
  input). ``rg --files`` lists instead of reading, and ``rg --pre COMMAND``
  runs COMMAND for every file it searches.
* ``less`` and ``more`` write their input to standard output when it is
  not a terminal, as here: they read like ``cat``. ``less -o FILE`` /
  ``-O FILE`` copies a piped input to FILE.
* ``wc`` counts; the count is known when the input is.

Pattern and pattern-file options (``-e``, ``-f``) are read, never taken as
files to search.
"""
from __future__ import annotations

from ..core.effects import Action, Effect
from ..core.evidence import FileKind, Stat
from ..core.paths import FsPath
from ..core.state import Status
from ..core.targets import ProgramTarget
from ..core.text import EMPTY, Text, TextKind
from ..core.values import EMPTY_VALUE, Value
from .base import Arg, CommandResult, Invocation, decide, information, unmodeled_options
from .cat import listed_names, read_target
from .options import OptionSpec, informational, parse

LS = OptionSpec.of(
    "aAbBcCdDfFgGhHiklLmnNopqQrRsStuUvxXZ1", "ITw",
    long_flags=("--all", "--almost-all", "--author", "--escape", "--ignore-backups", "--directory", "--dired",
                "--file-type", "--full-time", "--group-directories-first", "--no-group", "--human-readable", "--si",
                "--dereference-command-line", "--dereference-command-line-symlink-to-dir", "--hide-control-chars",
                "--show-control-chars", "--inode", "--kibibytes", "--dereference", "--literal",
                "--numeric-uid-gid", "--quote-name", "--reverse", "--recursive", "--size", "--context", "--zero"),
    long_valued=("--block-size", "--format", "--hide", "--indicator-style", "--ignore", "--quoting-style", "--sort",
                 "--time-style", "--tabsize", "--width"),
    long_optional=("--classify", "--color", "--hyperlink", "--time"))
GREP = OptionSpec.of(
    "EFGPiyvwxcLloqsbHhnTZzaIrRUV0123456789", "efmABCDd",
    long_flags=("--extended-regexp", "--fixed-strings", "--basic-regexp", "--perl-regexp", "--ignore-case",
                "--no-ignore-case", "--invert-match", "--word-regexp", "--line-regexp", "--count",
                "--files-without-match", "--files-with-matches", "--only-matching", "--quiet", "--silent",
                "--no-messages", "--byte-offset", "--with-filename", "--no-filename", "--line-number",
                "--initial-tab", "--null", "--null-data", "--text", "--recursive", "--dereference-recursive",
                "--line-buffered", "--binary"),
    long_valued=("--regexp", "--file", "--max-count", "--label", "--after-context", "--before-context", "--context",
                 "--binary-files", "--devices", "--directories", "--exclude", "--exclude-from", "--exclude-dir",
                 "--include"),
    long_optional=("--color", "--colour"))
RG = OptionSpec.of(
    "abcFhHiIlLnNopPqsSuUvVwxz0", "ABCeEfgjmMrtTd",
    long_flags=("--text", "--byte-offset", "--count", "--count-matches", "--crlf", "--fixed-strings", "--follow",
                "--with-filename", "--no-filename", "--hidden", "--no-hidden", "--ignore-case", "--smart-case",
                "--case-sensitive", "--files", "--files-with-matches", "--files-without-match", "--type-list",
                "--invert-match", "--word-regexp", "--line-regexp", "--line-number", "--no-line-number",
                "--only-matching", "--pretty", "--pcre2", "--no-pcre2", "--quiet", "--search-zip", "--null",
                "--null-data", "--unrestricted", "--multiline", "--multiline-dotall", "--no-ignore",
                "--no-ignore-vcs", "--no-ignore-parent", "--no-ignore-dot", "--no-ignore-global",
                "--no-ignore-exclude", "--no-ignore-files", "--no-messages", "--no-heading", "--heading", "--stats",
                "--json", "--vimgrep", "--column", "--no-column", "--passthru", "--trim", "--binary",
                "--no-config", "--one-file-system", "--line-buffered", "--block-buffered", "--debug", "--trace",
                "--mmap", "--no-mmap", "--no-require-git", "--glob-case-insensitive", "--include-zero",
                "--max-columns-preview", "--no-unicode", "--auto-hybrid-regex", "--sort-files", "--help",
                "--version"),
    long_valued=("--after-context", "--before-context", "--context", "--regexp", "--encoding", "--file", "--glob",
                 "--iglob", "--threads", "--max-columns", "--max-count", "--max-depth", "--max-filesize",
                 "--replace", "--type", "--type-not", "--type-add", "--type-clear", "--ignore-file", "--pre",
                 "--pre-glob", "--sort", "--sortr", "--color", "--colors", "--path-separator",
                 "--context-separator", "--field-context-separator", "--field-match-separator", "--engine",
                 "--dfa-size-limit", "--regex-size-limit", "--hyperlink-format", "--generate"),
    gnu=False)
LESS = OptionSpec.of(
    "aABcCdeEfFgGiIJKLmMnNqQrRsSuUVwWX~?", "bhjkoOpPtTxyzD#",
    long_flags=("--quit-at-eof", "--QUIT-AT-EOF", "--force", "--quit-if-one-screen", "--hilite-search",
                "--HILITE-SEARCH", "--ignore-case", "--IGNORE-CASE", "--status-column", "--quit-on-intr",
                "--no-lessopen", "--long-prompt", "--LONG-PROMPT", "--line-numbers", "--LINE-NUMBERS", "--quiet",
                "--silent", "--QUIET", "--SILENT", "--raw-control-chars", "--RAW-CONTROL-CHARS",
                "--squeeze-blank-lines", "--chop-long-lines", "--underline-special", "--UNDERLINE-SPECIAL",
                "--version", "--help", "--hilite-unread", "--HILITE-UNREAD", "--no-init", "--tilde", "--mouse",
                "--no-keypad", "--no-histdups", "--save-marks", "--incsearch", "--use-color"),
    long_valued=("--buffers", "--max-back-scroll", "--jump-target", "--lesskey-file", "--log-file", "--LOG-FILE",
                 "--pattern", "--prompt", "--tag", "--tag-file", "--tabs", "--window", "--max-forw-scroll",
                 "--shift", "--color"),
    gnu=False)
MORE = OptionSpec.of("dflcpsue0123456789", "n",
                     long_flags=("--silent", "--logical", "--no-pause", "--print-over", "--clean-print", "--squeeze",
                                 "--plain", "--exit-on-eof", "--help", "--version"),
                     long_valued=("--lines",), gnu=False)
WC = OptionSpec.of("cmlLw", long_flags=("--bytes", "--chars", "--lines", "--max-line-length", "--words"),
                   long_valued=("--files0-from", "--total"))


def _stat(call: Invocation, target: object) -> Stat | None:
    path = getattr(target, "path", None)
    if not isinstance(path, FsPath) or path.has_glob:
        return None
    info = call.fs.stat(path)
    return info if isinstance(info, Stat) else None


def _combine(statuses: list[Status]) -> Status:
    if all(s is Status.SUCCESS for s in statuses):
        return Status.SUCCESS
    if all(s is Status.FAILURE for s in statuses):
        return Status.FAILURE
    return Status.UNKNOWN


def _listing(call: Invocation, parsed) -> Value | None:  # type: ignore[no-untyped-def]
    """``ls [-1aA] [DIR]``: the names the evidence lists, one per line (as
    ls prints them to a pipe); None for other options or when it cannot tell."""
    options = set(parsed.options)
    if parsed.ambiguous or not options <= {"-1", "-a", "-A", "--all", "--almost-all"} or len(parsed.operands) > 1:
        return None
    operand = parsed.operands[0].text if parsed.operands else Text.literal(".")
    path = call.paths.resolve(operand)
    if not isinstance(path, FsPath):
        return None
    info = call.fs.stat(path)
    if not isinstance(info, Stat) or info.kind is not FileKind.DIRECTORY:
        return None
    names = call.fs.list(path)
    if not isinstance(names, tuple):
        return None
    shown = [n for n in names if options & {"-a", "-A", "--all", "--almost-all"} or not n.startswith(".")]
    if options & {"-a", "--all"}:
        shown = [".", "..", *shown]
    return Value.literal("".join(f"{n}\n" for n in sorted(shown)))


class Ls:
    names = frozenset({"ls"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, LS)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        result = CommandResult()
        recursive = decide(call, parsed, result, recursive=("-R", "--recursive"))["recursive"]
        if parsed.has("-d", "--directory"):
            recursive = False
        statuses = []
        for operand in parsed.operands or [Arg(Text.literal("."))]:
            target = call.paths.target(operand.text)
            result.effects.append(Effect(Action.LIST, target, recursive=recursive))
            info = _stat(call, target)
            statuses.append(Status.UNKNOWN if info is None else
                            Status.FAILURE if info.kind is FileKind.MISSING else Status.SUCCESS)
        result.status = _combine(statuses)
        result.stdout = _listing(call, parsed) or Value.opaque(TextKind.ANY, "directory listing")
        if result.status is not Status.SUCCESS:
            result.stderr = Value.opaque(TextKind.ANY, "ls error")
        return result


class Grep:
    names = frozenset({"grep", "egrep", "fgrep"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, GREP)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed) or parsed.has("-V"):
            return information(call)
        result = CommandResult()
        recursive = decide(call, parsed, result,
                           recursive=("-r", "-R", "--recursive", "--dereference-recursive"))["recursive"]
        directories = parsed.value("-d", "--directories")
        if directories is not None and directories.known == "recurse":
            recursive = True
        operands = list(parsed.operands)
        patterns = parsed.options.get("-e", []) + parsed.options.get("--regexp", [])
        pattern_files = [a for a in parsed.options.get("-f", []) + parsed.options.get("--file", []) if a is not None]
        if not patterns and not pattern_files:
            if not operands:
                return _usage(call, "grep")
            operands = operands[1:]          # the first operand is the pattern
        for name in pattern_files + [a for a in parsed.options.get("--exclude-from", []) if a is not None]:
            if name.known != "-":
                read_target(call, name.text, result)
        statuses = _search(call, result, operands, recursive, default_here=bool(recursive))
        result.status = Status.UNKNOWN if Status.SUCCESS in statuses or Status.UNKNOWN in statuses \
            else _combine(statuses)
        # -q prints nothing: only the status says whether a line matched.
        quiet = parsed.has("-q", "--quiet", "--silent")
        result.stdout = EMPTY_VALUE if quiet else Value.opaque(TextKind.ANY, "matching lines")
        return result


class Rg:
    names = frozenset({"rg"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, RG)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-V", "--version", "-h", "--help", "--type-list") or parsed.value("--generate") is not None:
            return information(call)
        result = CommandResult()
        for command in parsed.options.get("--pre", []):
            if command is not None and command.known != "":
                # rg runs it for every file it searches, with the file name as its argument.
                path = call.paths.resolve(command.text) if command.known is None or "/" in command.known else None
                name = (command.known or "preprocessor").rsplit("/", 1)[-1]
                result.effects.append(Effect(Action.EXECUTE, ProgramTarget(name, path, False, (),
                                                                           written=command.text.describe())))
        operands = list(parsed.operands)
        patterns = parsed.options.get("-e", []) + parsed.options.get("--regexp", [])
        pattern_files = [a for a in parsed.options.get("-f", []) + parsed.options.get("--file", []) if a is not None]
        listing = parsed.has("--files")
        if not listing and not patterns and not pattern_files:
            if not operands:
                return _usage(call, "rg")
            operands = operands[1:]
        for name in pattern_files + [a for a in parsed.options.get("--ignore-file", []) if a is not None]:
            if name.known != "-":
                read_target(call, name.text, result)
        if listing:
            for operand in operands or [Arg(Text.literal("."))]:
                result.effects.append(Effect(Action.LIST, call.paths.target(operand.text), recursive=True))
            result.status = Status.UNKNOWN
            result.stdout = Value.opaque(TextKind.ANY, "file names")
            return result
        here = not operands and not call.piped
        statuses = _search(call, result, operands, True, default_here=here)
        result.status = Status.UNKNOWN if Status.FAILURE not in statuses or len(set(statuses)) > 1 \
            else Status.FAILURE
        quiet = parsed.has("-q", "--quiet")
        result.stdout = EMPTY_VALUE if quiet else Value.opaque(TextKind.ANY, "matching lines")
        return result


def _search(call: Invocation, result: CommandResult, operands: list[Arg], recursive: bool | None, *,
            default_here: bool) -> list[Status]:
    """Read the files to search: standard input without operands, or the
    current directory when that is the default."""
    if not operands:
        if default_here:
            operands = [Arg(Text.literal("."))]
        else:
            return [Status.UNKNOWN]
    statuses = []
    for operand in operands:
        if operand.known == "-":
            statuses.append(Status.UNKNOWN)
            continue
        target = call.paths.target(operand.text)
        info = _stat(call, target)
        if info is not None and info.kind is FileKind.DIRECTORY and recursive is False:
            statuses.append(Status.FAILURE)            # "Is a directory": nothing is read
            continue
        result.effects.append(Effect(Action.READ, target, recursive=recursive if info is None or
                                     info.kind is FileKind.DIRECTORY else False))
        statuses.append(Status.UNKNOWN if info is None else
                        Status.FAILURE if info.kind is FileKind.MISSING else Status.SUCCESS)
    return statuses


def _usage(call: Invocation, name: str) -> CommandResult:
    from .base import broken
    return broken(call, "no pattern given", Status.FAILURE)


class Pager:
    """``less`` and ``more`` with a non-terminal output: they copy their input."""
    names = frozenset({"less", "more"})

    def run(self, call: Invocation) -> CommandResult:
        spec = LESS if call.name == "less" else MORE
        words = tuple(a for a in call.args if not (a.known or "").startswith("+"))    # +cmd: an initial command
        parsed = parse(words, spec)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version", "-V", "-?") and call.name == "less" or \
                parsed.has("--help", "--version") and call.name == "more":
            return information(call)
        result = CommandResult()
        for name in parsed.options.get("-k", []) + parsed.options.get("--lesskey-file", []):
            if name is not None:
                read_target(call, name.text, result)
        pieces: list[Value] = []
        statuses: list[Status] = []
        for operand in parsed.operands:
            content, status = read_target(call, operand.text, result)
            pieces.append(content)
            statuses.append(status)
        if not parsed.operands:
            pieces.append(call.stdin)
            log = [a for key in ("-o", "-O", "--log-file", "--LOG-FILE") for a in parsed.options.get(key, [])
                   if a is not None]
            for name in log:
                # Only a piped input is copied; -o asks before replacing a file, -O does not.
                result.effects.append(Effect(Action.WRITE, call.paths.target(name.text), call.stdin,
                                             clobbers=not parsed.has("-o", "--log-file")))
        output = Value.of(EMPTY)
        for piece in pieces:
            output = output.concat(piece, call.limits)
        result.stdout = output       # not a terminal: the input is copied as it is
        result.status = _combine(statuses) if statuses else Status.SUCCESS
        return result


class Wc:
    names = frozenset({"wc"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, WC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        result = CommandResult()
        names = parsed.value("--files0-from")
        listed = listed_names(call, names, result, call.limits.arguments) if names is not None else []
        selected = [key for key, names_ in (("l", ("-l", "--lines")), ("w", ("-w", "--words")),
                                            ("m", ("-m", "--chars")), ("c", ("-c", "--bytes")),
                                            ("L", ("-L", "--max-line-length"))) if parsed.has(*names_)]
        inputs: list[tuple[Value, str | None]] = []
        statuses: list[Status] = []
        for operand in parsed.operands:
            if operand.known == "-":
                inputs.append((call.stdin, "-"))
                continue
            content, status = read_target(call, operand.text, result)
            inputs.append((content, operand.known))
            statuses.append(status)
        for name in listed:                             # the files the list names, counted
            content, status = read_target(call, name, result)
            inputs.append((content, name.known))
            statuses.append(status)
        if not parsed.operands and names is None:
            inputs.append((call.stdin, None))
        result.status = _combine(statuses) if statuses else Status.SUCCESS
        result.stdout = _counts(inputs, selected, call) if names is None else \
            Value.opaque(TextKind.SAFE, "counts")
        return result


def _counts(inputs: list[tuple[Value, str | None]], selected: list[str], call: Invocation) -> Value:
    """The counts when they are known: one count of one input (``wc -l <
    f``, ``wc -l f``). Other layouts depend on column widths; they are
    known to be digits, spaces and file names."""
    if len(selected) == 1 and len(inputs) == 1:
        content, name = inputs[0]
        texts = content.known
        if texts is not None and len(texts) == 1:
            count = _count(texts[0], selected[0])
            line = str(count) + (f" {name}" if name is not None else "")
            return Value.literal(line + "\n")
    named = any(name not in (None, "-") for _, name in inputs)
    return Value.opaque(TextKind.ANY if named else TextKind.SAFE, "counts")


def _count(text: str, which: str) -> int:
    if which == "l":
        return text.count("\n")
    if which == "w":
        return len(text.split())
    if which == "m":
        return len(text)
    if which == "c":
        return len(text.encode("utf-8"))
    return max((len(line.expandtabs(8)) for line in text.split("\n")), default=0)
