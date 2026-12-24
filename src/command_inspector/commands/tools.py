"""Common programs with effects beyond their output: links and directories
(ln, rmdir, install), compression (gzip, bzip2, xz, zstd, zip), patch,
split, programs that run other commands (nohup, watch, parallel, fd -x,
tmux, screen), the SSH agent, network lookups (ping, dig, host, ...),
opening files (xdg-open, open), editors, interpreters whose code is not
read (perl, ruby, php, ...), build tools and compilers (cmake, ninja,
rustc, javac), jq/yq, xxd and printenv.

Output computed from text is unresolved, as with awk.
"""
from __future__ import annotations

import ntpath
import posixpath
import re

from ..core.numbers import parse_int
from ..core.effects import Action, Effect, Reach
from ..core.evidence import FileKind, Stat
from ..core.network import Endpoint
from ..core.paths import FsPath, link_destination
from ..core.state import Status
from ..core.targets import CredentialTarget, SystemTarget, UnknownReason, UnknownTarget
from ..core.text import Arg, Text, TextKind
from ..core.network import split_once
from ..core.values import EMPTY_VALUE, Value
from .base import CodeRun, CommandResult, Invocation, argv_run, broken, information, unmodeled_options
from .cat import read_target
from .network import _Request
from .options import OptionSpec, informational, parse


def _out(call: Invocation, what: str | None = None) -> Value:
    return Value.opaque(TextKind.ANY, what or f"output of {call.name}")


def _unknown(call: Invocation, what: str, *, possible: bool = False) -> Effect:
    return Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE, f"{call.name}: {what}"),
                  reach=Reach.POSSIBLE if possible else Reach.CERTAIN)


def _kind(call: Invocation, text: Text) -> FileKind | None:
    target = call.paths.target(text)
    path = getattr(target, "path", None)
    info = call.fs.stat(path) if isinstance(path, FsPath) else None
    return info.kind if isinstance(info, Stat) else None


def _join(folder: Text, name: Text) -> Text:
    known = folder.known
    return folder + Text.literal("" if known is not None and known.endswith("/") else "/") + name


def _base(text: Text) -> Text:
    known = text.known
    if known is not None:
        return Text.literal(posixpath.basename(known.rstrip("/")) or known)
    return Text.opaque(TextKind.SAFE, f"the name of {text.describe()}")


# ln, rmdir, install -------------------------------------------------------------------------

_LN = OptionSpec.of("bfFinLPrsTv", "St", long_flags=("--backup", "--directory", "--force", "--interactive",
                                                     "--logical", "--no-dereference", "--physical", "--relative",
                                                     "--symbolic", "--no-target-directory", "--verbose"),
                    long_valued=("--suffix", "--target-directory"), long_optional=("--backup",))


def _destinations(call: Invocation, operands: list[Arg], directory: Arg | None, no_directory: bool) \
        -> list[tuple[Arg, Text]] | None:
    """(source, destination) pairs of ``ln``/``install``/``cp``-like
    commands: SRC DEST, SRC... DIR, -t DIR SRC..."""
    if directory is not None:
        return [(s, _join(directory.text, _base(s.text))) for s in operands]
    if len(operands) == 1:
        return None
    *sources, last = operands
    if not no_directory and (len(sources) > 1 or _kind(call, last.text) is FileKind.DIRECTORY):
        return [(s, _join(last.text, _base(s.text))) for s in sources]
    return [(sources[0], last.text)]


class Ln:
    """``ln [-s] TARGET LINK``: creates a link; ``-f`` replaces what is at
    LINK. Paths under the link then name paths under TARGET (a symbolic
    link's relative TARGET is relative to the link's folder)."""
    names = frozenset({"ln"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _LN)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if not parsed.operands:
            return broken(call, "missing file operand")
        pairs = _destinations(call, parsed.operands, parsed.value("-t", "--target-directory"),
                              bool(parsed.has("-T", "--no-target-directory")))
        if pairs is None:
            pairs = [(parsed.operands[0], _base(parsed.operands[0].text))]
        force = bool(parsed.has("-f", "--force"))
        symbolic = bool(parsed.has("-s", "--symbolic"))
        result = CommandResult(status=Status.UNKNOWN)
        for source, link in pairs:
            pointed = call.paths.resolve(link_destination(link, source.text, symbolic, "/"))
            info = call.fs.stat(pointed) if isinstance(pointed, FsPath) else None
            kind = info.kind if isinstance(info, Stat) else None
            result.effects.append(Effect(Action.CREATE, call.paths.target(link),
                                         created=FileKind.DIRECTORY if kind is FileKind.DIRECTORY else FileKind.FILE,
                                         force=force, clobbers=force,
                                         link=pointed if isinstance(pointed, FsPath) else None))
        return result


_RMDIR = OptionSpec.of("pv", long_flags=("--parents", "--verbose", "--ignore-fail-on-non-empty"))


class Rmdir:
    """``rmdir DIR``: deletes empty directories (``-p``: and their parents)."""
    names = frozenset({"rmdir"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _RMDIR)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if not parsed.operands:
            return broken(call, "missing operand")
        result = CommandResult(status=Status.UNKNOWN)
        for operand in parsed.operands:
            result.effects.append(Effect(Action.DELETE, call.paths.target(operand.text)))
            known = operand.known
            if parsed.has("-p", "--parents") and known is not None:
                parent = posixpath.dirname(known.rstrip("/"))
                while parent not in ("", "/", "."):
                    result.effects.append(Effect(Action.DELETE, call.paths.target(Text.literal(parent)),
                                                 reach=Reach.POSSIBLE))
                    parent = posixpath.dirname(parent)
        return result


_INSTALL = OptionSpec.of("bcCdDpsTvZ", "gmoStZ", long_flags=("--compare", "--directory", "--preserve-timestamps",
                                                             "--strip", "--no-target-directory", "--verbose",
                                                             "--preserve-context", "--debug", "--backup"),
                         long_valued=("--group", "--mode", "--owner", "--suffix", "--target-directory",
                                      "--strip-program", "--context"), long_optional=("--backup",))


class Install:
    """``install SRC DEST`` / ``install -d DIR``: copies files (or creates
    directories) and sets their mode and owner."""
    names = frozenset({"install", "ginstall"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _INSTALL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if not parsed.operands:
            return broken(call, "missing file operand")
        mode = parsed.value("-m", "--mode")
        result = CommandResult(status=Status.UNKNOWN)
        written: list[Text] = []
        if parsed.has("-d", "--directory"):
            for operand in parsed.operands:
                result.effects.append(Effect(Action.CREATE, call.paths.target(operand.text),
                                             created=FileKind.DIRECTORY))
                written.append(operand.text)
        else:
            pairs = _destinations(call, parsed.operands, parsed.value("-t", "--target-directory"),
                                  bool(parsed.has("-T", "--no-target-directory")))
            if pairs is None:
                return broken(call, f"missing destination file operand after '{parsed.operands[0].describe()}'")
            if parsed.has("-D"):
                for _, destination in pairs:
                    known = destination.known
                    if known is not None and posixpath.dirname(known):
                        result.effects.append(Effect(Action.CREATE, call.paths.target(
                            Text.literal(posixpath.dirname(known))), created=FileKind.DIRECTORY))
            for source, destination in pairs:
                content, _ = read_target(call, source.text, result)
                result.effects.append(Effect(Action.WRITE, call.paths.target(destination), content))
                written.append(destination)
        if mode is not None:
            for text in written:
                result.effects.append(Effect(Action.CHANGE_METADATA, call.paths.target(text), Value.of(mode.text)))
        return result


# Compression --------------------------------------------------------------------------------

# name -> (suffix, decompresses, to standard output, keeps the input)
_COMPRESSORS = {
    "gzip": (".gz", False, False, False), "gunzip": (".gz", True, False, False), "zcat": (".gz", True, True, True),
    "bzip2": (".bz2", False, False, False), "bunzip2": (".bz2", True, False, False),
    "bzcat": (".bz2", True, True, True),
    "xz": (".xz", False, False, False), "unxz": (".xz", True, False, False), "xzcat": (".xz", True, True, True),
    "lzma": (".lzma", False, False, False), "unlzma": (".lzma", True, False, False),
    "lzcat": (".lzma", True, True, True),
    "zstd": (".zst", False, False, True), "unzstd": (".zst", True, False, True), "zstdcat": (".zst", True, True, True),
    "pigz": (".gz", False, False, False), "unpigz": (".gz", True, False, False),
}
_COMPRESS = OptionSpec.of("cdfhklLnNqrtvV123456789zFTe", "SoTpM",
                          long_flags=("--stdout", "--to-stdout", "--decompress", "--uncompress", "--force", "--keep",
                                      "--list", "--license", "--no-name", "--name", "--quiet", "--recursive",
                                      "--test", "--verbose", "--fast", "--best", "--rsyncable", "--compress",
                                      "--rm", "--no-progress", "--ultra", "--long", "--sparse", "--small",
                                      "--extreme", "--synchronous"),
                          long_valued=("--suffix", "--threads", "--format", "--memlimit", "--output-dir-flat"))


class Compressor:
    """``gzip FILE`` writes ``FILE.gz`` and deletes FILE; ``gunzip
    FILE.gz`` the reverse; ``-c``, ``zcat`` and the other ``*cat`` print;
    ``-k`` keeps the input. Without files: input to output."""
    names = frozenset(_COMPRESSORS)

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _COMPRESS)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version", "-h", "-V", "-L", "--license"):
            return information(call)
        suffix, decompress, to_stdout, keep = _COMPRESSORS[call.name]
        decompress = decompress or bool(parsed.has("-d", "--decompress", "--uncompress"))
        given = parsed.value("-S", "--suffix")
        suffix = given.known if given is not None and given.known is not None else suffix
        printing = to_stdout or bool(parsed.has("-c", "--stdout", "--to-stdout"))
        testing = bool(parsed.has("-t", "--test", "-l", "--list"))
        keep = (keep or bool(parsed.has("-k", "--keep"))) and not parsed.has("--rm")
        recursive = bool(parsed.has("-r", "--recursive"))
        output = parsed.value("-o") if call.name.startswith(("zstd", "unzstd")) else None
        result = CommandResult(stdout=_out(call) if printing or testing or not parsed.operands else EMPTY_VALUE,
                               status=Status.UNKNOWN)
        for operand in parsed.operands:
            if operand.known == "-":
                continue
            read_target(call, operand.text, result)
            if recursive:
                result.effects[-1] = Effect(Action.READ, result.effects[-1].target, recursive=True)
            if printing or testing:
                continue
            what = Value.opaque(TextKind.ANY, "decompressed data" if decompress else "compressed data")
            if recursive and _kind(call, operand.text) is not FileKind.FILE:
                below = _join(operand.text, Text.opaque(TextKind.SAFE, "a file below"))
                result.effects.append(Effect(Action.WRITE, call.paths.target(below), what, reach=Reach.POSSIBLE))
                if not keep:
                    result.effects.append(Effect(Action.DELETE, call.paths.target(below), reach=Reach.POSSIBLE))
                continue
            known = operand.known
            if output is not None:
                destination = output.text
            elif decompress:
                stripped = known[:-len(suffix)] if known is not None and known.endswith(suffix) else None
                if known is not None and known.endswith(".tgz"):
                    stripped = known[:-4] + ".tar"
                destination = Text.literal(stripped) if stripped else \
                    operand.text + Text.opaque(TextKind.SAFE, "without its suffix")
            else:
                destination = operand.text + Text.literal(suffix)
            result.effects.append(Effect(Action.WRITE, call.paths.target(destination), what,
                                         clobbers=bool(parsed.has("-f", "--force"))))
            if not keep:
                result.effects.append(Effect(Action.DELETE, call.paths.target(operand.text)))
        return result


_ZIP = OptionSpec.of("rjmdfuFADTqvXyeloS0123456789@gkJLz", "bniItxPOZs",
                     long_flags=("--recurse-paths", "--junk-paths", "--move", "--delete", "--freshen", "--update",
                                 "--quiet", "--verbose", "--encrypt", "--test", "--symlinks", "--grow"),
                     long_valued=("--password", "--temp-path", "--suffixes", "--include", "--exclude", "--out",
                                  "--split-size", "--compression-method"), gnu=False)


class Zip:
    """``zip [-r] ARCHIVE FILE...``: writes ARCHIVE from the files (``-m``
    deletes them; ``-d`` deletes entries); ``-P PASSWORD`` shows a password."""
    names = frozenset({"zip"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _ZIP)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if not parsed.operands:
            return information(call)
        archive, *files = parsed.operands
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        recursive = bool(parsed.has("-r", "--recurse-paths"))
        if parsed.has("-P", "--password"):
            result.effects.append(Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "argument", True)))
        deleting = bool(parsed.has("-d", "--delete"))
        if not deleting:
            for operand in files:
                read_target(call, operand.text, result)
                if recursive:
                    result.effects[-1] = Effect(Action.READ, result.effects[-1].target, recursive=True)
        name = archive.text
        if archive.known is not None and "." not in posixpath.basename(archive.known):
            name = archive.text + Text.literal(".zip")
        out = parsed.value("-O", "--out")
        result.effects.append(Effect(Action.WRITE, call.paths.target(out.text if out is not None else name),
                                     Value.opaque(TextKind.ANY, "a zip archive")))
        if parsed.has("-m", "--move"):
            for operand in files:
                result.effects.append(Effect(Action.DELETE, call.paths.target(operand.text), recursive=recursive))
        return result


# patch, split ------------------------------------------------------------------------------

_PATCH = OptionSpec.of("bcefElnNRsStuUvZ", "BdDFgiopVrxYz",
                       long_flags=("--backup", "--context", "--ed", "--forward", "--remove-empty-files",
                                   "--normal", "--reverse", "--silent", "--quiet", "--batch", "--force", "--unified",
                                   "--verbose", "--dry-run", "--posix", "--binary", "--ignore-whitespace",
                                   "--set-utc", "--set-time", "--follow-symlinks", "--merge"),
                       long_valued=("--prefix", "--directory", "--ifdef", "--fuzz", "--get", "--input", "--output",
                                    "--strip", "--version-control", "--reject-file", "--debug", "--basename-prefix",
                                    "--suffix", "--quoting-style", "--reject-format", "--read-only"),
                       long_optional=("--merge",))
_PATCH_TARGET = re.compile(r"^(?:\+\+\+|\*\*\*) ([^\t\n]+)", re.M)


def _strip(name: str, count: int | None) -> str:
    if count is None:
        return posixpath.basename(name)
    parts = name.split("/")
    return "/".join(parts[count:]) if count < len(parts) else ""


class Patch:
    """``patch [-pN] [-i PATCH] [FILE]``: changes the files the patch names
    (read from a known patch), or FILE, or ``-o OUT``. ``--dry-run`` only
    reads."""
    names = frozenset({"patch"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _PATCH)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        source = parsed.value("-i", "--input")
        operands = list(parsed.operands)
        if source is None and len(operands) > 1:
            source = operands.pop()
        if source is not None:
            content, _ = read_target(call, source.text, result)
        else:
            content = call.stdin
        if parsed.has("--dry-run"):
            return result
        level = parsed.value("-p", "--strip")
        count = parse_int(level.known) if level is not None and level.known is not None and level.known.isdigit() else None
        folder = parsed.value("-d", "--directory")
        output = parsed.value("-o", "--output")

        def place(text: Text) -> Text:
            return _join(folder.text, text) if folder is not None else text

        if output is not None:
            targets = [output.text]
        elif operands:
            targets = [place(o.text) for o in operands]
        else:
            text = content.single.known if content.single is not None else None
            if text is None or (level is not None and count is None):
                targets = []
                result.effects.append(Effect(Action.WRITE, call.paths.target(place(Text.opaque(
                    TextKind.SAFE, "a file the patch names"))), _out(call, "patched content"), reach=Reach.POSSIBLE))
            else:
                names = [_strip(m.strip(), count) for m in _PATCH_TARGET.findall(text)]
                targets = [place(Text.literal(n)) for n in dict.fromkeys(names) if n and n != "dev/null"
                           and not n.endswith("/dev/null")]
        for target in targets:
            result.effects.append(Effect(Action.WRITE, call.paths.target(target), _out(call, "patched content")))
        return result


_SPLIT = OptionSpec.of("adelnuxt", "abClnt", long_flags=("--numeric-suffixes", "--hex-suffixes", "--elide-empty-files",
                                                         "--unbuffered", "--verbose", "--separator"),
                       long_valued=("--suffix-length", "--additional-suffix", "--bytes", "--line-bytes", "--lines",
                                    "--number", "--filter", "--separator"),
                       long_optional=("--numeric-suffixes", "--hex-suffixes"))
_CSPLIT = OptionSpec.of("kszq", "bfn", long_flags=("--keep-files", "--suppress-matched", "--quiet", "--silent",
                                                   "--elide-empty-files"),
                        long_valued=("--suffix-format", "--prefix", "--digits"))


class Split:
    """``split [FILE [PREFIX]]`` writes PREFIXaa, PREFIXab...; ``csplit FILE
    PATTERN...`` writes xx00, xx01... (``-f PREFIX``). ``--filter`` runs
    shell code for each piece."""
    names = frozenset({"split", "csplit"})

    def run(self, call: Invocation) -> CommandResult:
        csplit = call.name == "csplit"
        parsed = parse(call.args, _CSPLIT if csplit else _SPLIT)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        operands = list(parsed.operands)
        if csplit and len(operands) < 2:
            return broken(call, "missing operand")
        result = CommandResult(stdout=_out(call) if csplit and not parsed.has("-s", "-q", "--quiet", "--silent")
                               else EMPTY_VALUE, status=Status.UNKNOWN)
        source = operands[0] if operands else None
        if source is not None and source.known != "-":
            read_target(call, source.text, result)
        given = parsed.value("-f", "--prefix") if csplit else (operands[1] if len(operands) > 1 else None)
        prefix = given.text if given is not None else Text.literal("xx" if csplit else "x")
        code = parsed.value("--filter")
        if code is not None:
            if code.known is None:
                result.effects.append(_unknown(call, "a --filter command that is not known"))
            else:
                result.runs.append(CodeRun(code.known, Value.opaque(TextKind.ANY, "a piece of the input"),
                                           env=(("FILE", Value.of(prefix + Text.opaque(TextKind.SAFE, "a suffix"))),)))
            return result
        result.effects.append(Effect(Action.WRITE, call.paths.target(prefix + Text.opaque(TextKind.SAFE, "a suffix")),
                                     _out(call, "a piece of the input")))
        return result


# Programs that run other commands ------------------------------------------------------------

_NOHUP = OptionSpec.of(posix=True)


class Nohup:
    """``nohup COMMAND``: runs COMMAND, immune to hangups."""
    names = frozenset({"nohup"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _NOHUP)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if not parsed.operands:
            return broken(call, "missing operand")
        return CommandResult(status=Status.UNKNOWN, then=argv_run(tuple(parsed.operands)))


_WATCH = OptionSpec.of("bcCegptwx", "dnq", long_flags=("--beep", "--color", "--no-color", "--errexit", "--chgexit",
                                                        "--precise", "--no-title", "--no-wrap", "--exec", "--no-rerun",
                                                        "--differences"),
                       long_valued=("--interval", "--equexit", "--shotsdir"), long_optional=("--differences",),
                       posix=True)


class Watch:
    """``watch [-n SECONDS] COMMAND``: runs COMMAND again and again through
    ``sh -c`` (``-x``: as a program)."""
    names = frozenset({"watch"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _WATCH)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if not parsed.operands:
            return broken(call, "missing command")
        if parsed.has("-x", "--exec"):
            return CommandResult(status=Status.UNKNOWN, then=argv_run(tuple(parsed.operands)))
        words = [o.known for o in parsed.operands]
        if any(w is None for w in words):
            return CommandResult([_unknown(call, "a command that is not known")], status=Status.UNKNOWN)
        return CommandResult(status=Status.UNKNOWN, then=CodeRun(" ".join(w for w in words if w is not None)))


_PARALLEL_VALUED = {"-a", "--arg-file", "-d", "--delimiter", "-E", "--eof", "-j", "--jobs", "-P", "--max-procs",
                    "-n", "--max-args", "-N", "-L", "--max-lines", "-S", "--sshlogin", "--sshloginfile",
                    "--joblog", "--results", "--colsep", "-C", "--timeout", "--delay", "--retries", "--tmpdir",
                    "--workdir", "--wd", "-I", "--replace", "--tag-string", "--halt", "--load", "--memfree",
                    "--basefile", "--bf", "--return", "--transferfile", "--tf", "--env", "--shebang-wrap",
                    "--block", "--block-size", "--header", "--sqlmaster", "--sqlworker", "--termseq", "--rpl"}
_PARALLEL_FLAGS = {"-k", "--keep-order", "-0", "--null", "-q", "--quote", "--tag", "-v", "--verbose", "--dry-run",
                   "--dryrun", "-t", "--progress", "--bar", "--eta", "--line-buffer", "--lb", "-u", "--ungroup",
                   "--group", "--halt-on-error", "-X", "--xargs", "-m", "--pipe", "--spreadstdin", "--will-cite",
                   "--no-notice", "--citation", "--trim", "--plus", "--shuf", "--linebuffer", "--files", "--null",
                   "-r", "--no-run-if-empty", "--silent", "--nonall", "--onall", "--version", "--help", "-h",
                   "--ssh", "--transfer", "--cleanup", "--trc"}
_SEPARATORS = (":::", "::::", ":::+", "::::+")


class Parallel:
    """GNU ``parallel [OPTIONS] COMMAND [::: ARGS]``: runs COMMAND (shell
    code) for each argument or input line, with ``{}`` replaced (or the
    argument appended). Without COMMAND each input line is a command;
    ``-S`` runs on other computers."""
    names = frozenset({"parallel"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        command: list[Arg] = []
        files: list[Arg] = []
        listed: list[Arg] | None = None                 # the arguments after one ":::"
        remote = False
        while args:
            arg = args.pop(0)
            word = arg.known
            if word in _SEPARATORS or command:
                if word in _SEPARATORS or (not command and word is None):
                    if word in ("::::", "::::+"):
                        files.extend(a for a in args if a.known not in _SEPARATORS)
                    elif word == ":::" and not any(a.known in _SEPARATORS for a in args):
                        listed = list(args)
                    break
                command.append(arg)
                continue
            if word is None:
                command.append(arg)
                continue
            name = word.split("=", 1)[0] if word.startswith("--") else word
            if name in _PARALLEL_VALUED:
                if name in ("-S", "--sshlogin", "--sshloginfile"):
                    remote = True
                if name in ("-a", "--arg-file") and args and "=" not in word:
                    files.append(args[0])
                if "=" not in word and args:
                    args.pop(0)
                continue
            if name in _PARALLEL_FLAGS:
                if name in ("--help", "-h", "--version", "--citation"):
                    return information(call)
                continue
            if re.fullmatch(r"-j\d+|-P\d+|-n\d+|-N\d+|-[0-9]+", word):
                continue
            if word.startswith("-"):
                return unmodeled_options(call, [word])
            command.append(arg)
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        for file in files:
            read_target(call, file.text, result)
        if remote:
            result.effects.append(_unknown(call, "commands on other computers (-S)"))
            return result
        if not command:
            result.effects.append(_unknown(call, "commands read from its input"))
            return result
        if all(a.known is not None and not a.spread for a in command):
            # parallel joins the command's words with spaces and runs the line in a shell
            # (parallel 'rm -rf {}' and parallel rm -rf are the same): {} and its forms become the
            # argument, which is appended when no word names it.
            line = " ".join(a.known or "" for a in command)
            placeholder = re.compile(r"\{(\.|/|//|/\.|#|%)?\}")
            code = placeholder.sub(lambda m: f'"${{{_PARALLEL_FORMS.index(m.group(1) or "")+1}}}"', line)
            if code == line:
                code += ' "$1"'
            items = list(listed) if listed is not None and not files and len(listed) <= 16 and \
                all(a.known is not None and not a.spread for a in listed) else [None]
            for value in items:
                result.runs.append(CodeRun(code, language="bash", positional=_parallel_forms(value)))
            return result
        item = Arg(Text.opaque(TextKind.ANY, "an argument parallel substitutes"))
        replaced = any("{" in (a.known or "") for a in command)
        words = [item if replaced and a.known is not None and re.fullmatch(r"\{[^}]*\}", a.known) else a
                 for a in command]
        if replaced and any(re.search(r"\{[^}]*\}", a.known or "") and not re.fullmatch(r"\{[^}]*\}", a.known or "")
                            for a in command):
            result.effects.append(_unknown(call, "a command with arguments substituted inside words"))
            return result
        items = [item]
        if listed is not None and not files and all(a.known is not None and not a.spread for a in listed) \
                and len(listed) <= 16:
            items = listed
        for value in items:
            run = [value if w is item else w for w in words]
            result.runs.append(argv_run(tuple(run if replaced else run + [value])))
        return result


_PARALLEL_FORMS = ("", ".", "/", "//", "/.", "#", "%")


def _parallel_forms(arg: Arg | None) -> tuple[Value, ...]:
    """$1... for parallel's {} {.} {/} {//} {/.} {#} {%} of one argument."""
    known = arg.known if arg is not None else None
    if known is None:
        whole = Value.opaque(TextKind.ANY, "an argument parallel substitutes") if arg is None else Value.of(arg.text)
        part = Value.opaque(TextKind.ANY, "part of an argument parallel substitutes")
        return (whole, part, part, part, part, Value.opaque(TextKind.SAFE, "a job number"),
                Value.opaque(TextKind.SAFE, "a job slot"))
    base = posixpath.basename(known)
    return (Value.literal(known), Value.literal(posixpath.splitext(known)[0]), Value.literal(base),
            Value.literal(posixpath.dirname(known) or "."), Value.literal(posixpath.splitext(base)[0]),
            Value.opaque(TextKind.SAFE, "a job number"), Value.opaque(TextKind.SAFE, "a job slot"))


_FD_FLAGS = "HIusiFgaLlp01qh"
_FD = OptionSpec.of(_FD_FLAGS, "eEtdScjo",
                    long_flags=("--hidden", "--no-ignore", "--no-ignore-vcs", "--unrestricted", "--case-sensitive",
                                "--ignore-case", "--glob", "--regex", "--fixed-strings", "--absolute-path",
                                "--list-details", "--follow", "--full-path", "--print0", "--quiet",
                                "--show-errors", "--one-file-system", "--prune", "--no-ignore-parent",
                                "--no-global-ignore-file", "--strip-cwd-prefix"),
                    long_valued=("--extension", "--exclude", "--type", "--max-depth", "--min-depth", "--exact-depth",
                                 "--size", "--changed-within", "--changed-before", "--owner", "--color",
                                 "--threads", "--max-results", "--base-directory", "--path-separator",
                                 "--ignore-file", "--search-path", "--format", "--batch-size", "--and", "--hyperlink"),
                    long_optional=("--strip-cwd-prefix", "--hyperlink"))


class Fd:
    """``fd [PATTERN] [PATH...]``: searches below PATH (``.``); ``-x CMD``
    runs CMD for each result, ``-X CMD`` once with all of them."""
    names = frozenset({"fd", "fdfind"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        command: list[Arg] | None = None
        for index, arg in enumerate(args):
            if arg.known in ("-x", "--exec", "-X", "--exec-batch"):
                rest = args[index + 1:]
                stop = next((i for i, a in enumerate(rest) if a.known == ";"), len(rest))
                command = rest[:stop]
                args = args[:index] + rest[stop + 1:]
                break
        parsed = parse(tuple(args), _FD)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help", "--version"):
            return information(call)
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        roots = parsed.operands[1:] + [v for v in parsed.options.get("--search-path", []) if v is not None]
        base = parsed.value("--base-directory")
        searched: list[Text] = []
        for root in roots or [Arg(Text.literal("."))]:
            text = _join(base.text, root.text) if base is not None and root.known != "." else root.text
            searched.append(text)
            result.effects.append(Effect(Action.SEARCH, call.paths.target(text), recursive=True))
        if command is not None:
            if not command:
                return broken(call, "a command is required after --exec")
            # A result is below a search root (fd drops a leading "./", the place is the same).
            item = Arg(_join(searched[0], Text.opaque(TextKind.SAFE, "a path fd finds")) if len(searched) == 1
                       else Text.opaque(TextKind.SAFE, "a path fd finds"))
            replaced = any(a.known is not None and re.fullmatch(r"\{[/.]*\}|\{/\.\}|\{//\}", a.known) for a in command)
            words = [item if a.known is not None and re.fullmatch(r"\{[/.]*\}|\{/\.\}|\{//\}", a.known) else a
                     for a in command]
            result.runs.append(argv_run(tuple(words if replaced else words + [item])))
        return result


_TMUX_QUIET = {"ls", "list-sessions", "list-windows", "lsw", "list-panes", "lsp", "list-clients", "lsc",
               "attach", "attach-session", "a", "at", "detach", "detach-client", "has-session", "has",
               "display-message", "display", "show-options", "show", "show-environment", "showenv", "info",
               "list-keys", "lsk", "list-commands", "lscm", "kill-session", "kill-window", "kill-pane",
               "kill-server", "rename-session", "rename", "rename-window", "renamew", "select-window", "selectw",
               "select-pane", "selectp", "switch-client", "switchc", "capture-pane", "capturep", "resize-pane",
               "resizep", "set-option", "set", "set-window-option", "setw", "source-file", "source"}


class Terminal:
    """``tmux``/``screen``: commands they start in a terminal session, or
    keys they type into one, are not analyzed; listing, attaching and
    killing sessions are."""
    names = frozenset({"tmux", "screen"})

    def run(self, call: Invocation) -> CommandResult:
        words = [a.known for a in call.args]
        if any(w in ("-V", "--version", "-v", "--help", "-h") for w in words[:1]):
            return information(call)
        if call.name == "tmux":
            sub = next((w for w in words if w is None or not w.startswith("-")), "new-session") \
                if not any(w in ("-L", "-S", "-f") for w in words[:1]) else None
            if sub in _TMUX_QUIET and "source-file" != sub and "source" != sub:
                return CommandResult(stdout=_out(call))
            return CommandResult([_unknown(call, "commands in a terminal session")], stdout=_out(call),
                                 status=Status.UNKNOWN)
        if words and all(w is not None for w in words) and set(words) <= {"-ls", "-list", "-r", "-R", "-x", "-wipe",
                                                                           "-d", "-D", "-q"} | {
                w for w in words if w and not w.startswith("-") and words.index(w) > 0
                and words[words.index(w) - 1] in ("-r", "-R", "-x", "-d", "-D")}:
            return CommandResult(stdout=_out(call))
        return CommandResult([_unknown(call, "commands in a terminal session")], stdout=_out(call),
                             status=Status.UNKNOWN)


# SSH agent -----------------------------------------------------------------------------------

class SshAdd:
    """``ssh-add [KEY...]``: reads private keys into the agent; ``-l``/``-L``
    list them; ``-d``/``-D`` remove them."""
    names = frozenset({"ssh-add"})
    _SPEC = OptionSpec.of("cCDdKkLlqvXx", "EeHhSsTt", gnu=False)

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, self._SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-l", "-L", "-T"):
            return CommandResult([Effect(Action.READ, SystemTarget("SSH agent keys"))], stdout=_out(call))
        if parsed.has("-D", "-d", "-x", "-X"):
            return CommandResult(status=Status.UNKNOWN)
        result = CommandResult(status=Status.UNKNOWN)
        for operand in parsed.operands:
            if operand.known != "-":
                read_target(call, operand.text, result)
        if not parsed.operands:
            result.effects.append(Effect(Action.READ, CredentialTarget(call.name, "the default SSH keys", False)))
        return result


class SshAgent:
    """``ssh-agent [-s|-c]`` prints shell code that sets SSH_AUTH_SOCK and
    SSH_AGENT_PID (for ``eval``); ``ssh-agent COMMAND`` runs COMMAND with
    them."""
    names = frozenset({"ssh-agent"})
    _SPEC = OptionSpec.of("cDdks", "aEOPt", gnu=False, posix=True)

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, self._SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.operands:
            env = (("SSH_AUTH_SOCK", Value.opaque(TextKind.SAFE, "the agent socket")),
                   ("SSH_AGENT_PID", Value.opaque(TextKind.SAFE, "the agent process id")))
            return CommandResult(status=Status.UNKNOWN, then=argv_run(tuple(parsed.operands), env=env))
        if parsed.has("-k"):
            return CommandResult(stdout=Value.literal("unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\n"
                                                      "echo Agent pid killed;\n"))
        if parsed.has("-c"):
            return CommandResult(stdout=Value.literal("setenv SSH_AUTH_SOCK /tmp/ssh-agent/agent.sock;\n"
                                                      "setenv SSH_AGENT_PID 1;\necho Agent pid 1;\n"))
        return CommandResult(stdout=Value.literal("SSH_AUTH_SOCK=/tmp/ssh-agent/agent.sock; export SSH_AUTH_SOCK;\n"
                                                  "SSH_AGENT_PID=1; export SSH_AGENT_PID;\necho Agent pid 1;\n"))


# Network lookups ----------------------------------------------------------------------------

_LOOKUPS = {
    "ping": OptionSpec.of("46aAbBdDfLnOqrRUvn", "cFiIlmMpQsStTwWe", gnu=False),
    "ping6": OptionSpec.of("46aAbBdDfLnOqrRUvn", "cFiIlmMpQsStTwWe", gnu=False),
    "traceroute": OptionSpec.of("46dFIInrTUeAV", "fgimNpstqwzMOP", long_flags=("--icmp", "--tcp", "--udp", "--back",
                                                                             "--mtu", "--debug"),
                                long_valued=("--first", "--gateway", "--interface", "--max-hops", "--sim-queries",
                                             "--port", "--tos", "--queries", "--wait", "--sendwait", "--module"),
                                gnu=True),
    "tracepath": OptionSpec.of("46nb", "lmp", gnu=False),
    "mtr": OptionSpec.of("46rwbnzjxCtpelg", "cisaBfmMPQTUuy", long_flags=("--report", "--report-wide", "--json",
                                                                          "--csv", "--no-dns", "--curses", "--tcp",
                                                                          "--udp", "--show-ips", "--aslookup"),
                         long_valued=("--report-cycles", "--interval", "--psize", "--address", "--first-ttl",
                                      "--max-ttl", "--port", "--timeout", "--tos"), gnu=True),
    "nslookup": OptionSpec.of("", "", gnu=False),
    "host": OptionSpec.of("aACdlrsTUvVw46", "cNRtWm", gnu=False),
    "whois": OptionSpec.of("aABcdFGHIKlLmMrRx", "giThpqst", long_flags=("--verbose", "--no-recursion"),
                           long_valued=("--host", "--port"), gnu=True),
    "ftp": OptionSpec.of("46AadeginpPtvV", "", gnu=False),
}


class Lookup:
    """ping, traceroute, tracepath, mtr, nslookup, host, whois, ftp:
    a request to HOST (and to the name server given). ``dig`` is :class:`Dig`."""
    names = frozenset(_LOOKUPS)

    def run(self, call: Invocation) -> CommandResult:
        if call.name == "nslookup":
            operands = [a for a in call.args if not (a.known or "").startswith("-")]
        else:
            parsed = parse(call.args, _LOOKUPS[call.name])
            if parsed.unknown:
                return unmodeled_options(call, parsed.unknown)
            if informational(parsed) or parsed.has("-V"):
                return information(call)
            operands = list(parsed.operands)
        if not operands:
            if call.name in ("ftp", "nslookup"):
                return CommandResult([_unknown(call, "an interactive session")], status=Status.UNKNOWN)
            return broken(call, "usage error: Destination address required")
        hosts = [operands[-1] if call.name in ("ping", "ping6") else operands[0]]
        if call.name in ("host", "nslookup") and len(operands) > 1:
            hosts.append(operands[1])
        if call.name in ("traceroute", "tracepath", "mtr"):
            hosts = [operands[0]]
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        for host in hosts:
            result.effects += _Request().effects(call, host.text, Endpoint((host.known or "").lower() or None))
        if call.name == "ftp":
            result.effects.append(_unknown(call, "an interactive session", possible=True))
        return result


class Dig:
    """``dig [@SERVER] NAME [TYPE] [+OPTION]``: a DNS request to SERVER (or
    the system's). ``-y`` shows a TSIG key."""
    names = frozenset({"dig", "delv", "drill"})
    _VALUED = {"-b", "-c", "-f", "-k", "-p", "-q", "-t", "-x", "-y", "-m"}
    _TYPES = {"a", "aaaa", "any", "axfr", "caa", "cname", "dnskey", "ds", "hinfo", "ixfr", "mx", "naptr", "ns",
              "ptr", "soa", "srv", "sshfp", "tlsa", "txt", "in", "ch", "hs", "https", "svcb"}

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        names: list[Arg] = []
        servers: list[Arg] = []
        while args:
            arg = args.pop(0)
            word = arg.known
            if word is None:
                names.append(arg)
                continue
            if word in ("-h", "-v", "--help", "--version"):
                return information(call)
            if word.startswith("+"):
                continue
            if word.startswith("@"):
                servers.append(Arg(arg.text[1:] if hasattr(arg.text, "__getitem__") else arg.text))
                continue
            if word[:2] in self._VALUED:
                value = word[2:] or (args.pop(0).known if args else None) or ""
                if word[:2] == "-y":
                    result.effects.append(Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "argument", True)))
                elif word[:2] in ("-f", "-k"):
                    read_target(call, Text.literal(value), result)
                elif word[:2] == "-x" and value:
                    names.append(Arg(Text.literal(value)))
                continue
            if word.startswith("-") and len(word) > 1:
                if re.fullmatch(r"-[46dimnruv]+", word):
                    continue
                return unmodeled_options(call, [word])
            if word.casefold() in self._TYPES or re.fullmatch(r"(?i)type\d+", word):
                continue
            names.append(arg)
        for server in servers:
            result.effects += _Request().effects(call, server.text, Endpoint((server.known or "").lower() or None))
        if not servers:
            for name in names[:1]:
                result.effects += _Request().effects(call, name.text, Endpoint((name.known or "").lower() or None))
        return result


# Opening files, editors ---------------------------------------------------------------------

_RUNNABLE = re.compile(r"(?i)\.(exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi|msp|scr|lnk|jar|sh|bash|zsh|"
                       r"py|pl|rb|php|desktop|app|command|appimage|run|bin|deb|rpm|pkg|dmg)$")


def opened(call: Invocation, operand: Arg, *, application: bool = False) -> list[Effect]:
    """A file or URL opened with its application: a URL is a request; a
    program or script (or a file whose kind is not known) may run code."""
    known = operand.known
    if known is not None and re.match(r"(?i)(https?|ftp)://", known):
        return _Request().effects(call, operand.text, Endpoint(None))
    if application or known is None or _RUNNABLE.search(known.rstrip("/")):
        return [_unknown(call, f"opens {operand.describe()} with its application")]
    return [Effect(Action.READ, call.paths.target(operand.text))]


class Opener:
    """``xdg-open FILE|URL``, macOS ``open [-a APP] FILE``, ``gio open``:
    the file's application opens it."""
    names = frozenset({"xdg-open", "open", "gio", "gnome-open", "kde-open", "wslview"})
    _OPEN = OptionSpec.of("aebnFWRgjhsuPt", "abiou", long_flags=("--new", "--fresh", "--wait-apps", "--reveal",
                                                                  "--background", "--hide", "--header"),
                          long_valued=("--args", "--env", "--stdin", "--stdout", "--stderr", "--arch"), gnu=False,
                          posix=True)

    def run(self, call: Invocation) -> CommandResult:
        args = call.args
        if call.name == "gio":
            if not args or args[0].known != "open":
                return CommandResult([_unknown(call, f"gio {args[0].describe() if args else ''}".strip())],
                                     status=Status.UNKNOWN)
            args = args[1:]
        if any(a.known in ("--help", "--version", "--manual") for a in args):
            return information(call)
        if call.name == "open":
            parsed = parse(args, self._OPEN)
            if parsed.unknown:
                return unmodeled_options(call, parsed.unknown)
            operands = list(parsed.operands)
            application = parsed.has("-a", "-b", "--args")
        else:
            operands = list(args)
            application = False
        if not operands and not application:
            return broken(call, "missing file")
        effects: list[Effect] = []
        for operand in operands:
            effects += opened(call, operand, application=bool(application))
        if not operands:
            effects.append(_unknown(call, "an application"))
        return CommandResult(effects, status=Status.UNKNOWN)


_EDITOR_VALUED = {"-c", "--cmd", "-S", "-u", "-U", "-i", "-w", "-W", "-T", "-r", "-t", "-q", "--servername",
                  "--remote", "--remote-silent", "--remote-tab", "-s", "--eval", "-l", "--load", "--funcall", "-f",
                  "-x", "--user-data-dir", "--extensions-dir", "--profile", "--install-extension",
                  "--uninstall-extension", "--locale", "--log", "--sync", "-g", "--goto", "--locate-shell-integration-path",
                  "--category", "--enable-proposed-api", "--folder-uri", "--file-uri", "--add", "--remove"}
_EDITOR_CODE = {"-c", "--cmd", "-S", "-u", "-s", "--eval", "-l", "--load", "--funcall", "-f", "-x"}


class Editor:
    """vim, vi, nvim, nano, emacs, code, ...: the person edits the files
    (they may be written). Commands given to the editor (vim ``-c``/``+``,
    emacs ``--eval``) and extensions installed run code that is not read."""
    names = frozenset({"vim", "vi", "nvim", "view", "gvim", "nano", "pico", "emacs", "emacsclient", "micro", "hx",
                       "helix", "kak", "ed", "ex", "code", "code-insiders", "codium", "subl", "gedit", "kate",
                       "mousepad", "joe", "mcedit", "notepad", "notepad.exe", "notepad++", "notepad++.exe",
                       "code.cmd"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        result = CommandResult(status=Status.UNKNOWN)
        files: list[Arg] = []
        read_only = call.name in ("view",) or any(a.known in ("-R", "-M", "--view") for a in args)
        while args:
            arg = args.pop(0)
            word = arg.known
            if word is None:
                files.append(arg)
                continue
            name = word.split("=", 1)[0]
            if name in ("--help", "-h", "--version", "-v", "-V", "--list-extensions") and \
                    not (call.name in ("vim", "vi", "nvim", "gvim") and name == "-v"):
                return information(call)
            if name in ("--install-extension", "--uninstall-extension"):
                value = word.split("=", 1)[1] if "=" in word else (args.pop(0).known if args else "")
                result.effects.append(Effect(Action.CONFIGURE, SystemTarget(
                    "editor extension", Text.literal(value or "an extension"),
                    "package-install" if name == "--install-extension" else "package-uninstall")))
                continue
            if name in _EDITOR_VALUED:
                value = word if "=" in word else (args.pop(0).known if args else None)
                if name in _EDITOR_CODE:
                    result.effects.append(_unknown(call, f"editor commands {name} {value or ''}".strip()))
                continue
            if word.startswith("+") and len(word) > 1 and not word[1:].isdigit() and call.name not in ("nano", "pico"):
                result.effects.append(_unknown(call, f"editor commands {word}"))
                continue
            if word.startswith("-") and word != "-":
                continue
            if word.startswith("+"):
                continue
            files.append(arg)
        if call.name in ("ed", "ex") and call.piped:
            result.effects.append(_unknown(call, "editor commands from its input"))
        for file in files:
            if file.known == "-":
                continue
            target = call.paths.target(file.text)
            if _kind(call, file.text) is FileKind.DIRECTORY:
                result.effects.append(Effect(Action.LIST, target))
                continue
            result.effects.append(Effect(Action.READ, target, reach=Reach.POSSIBLE))
            if not read_only:
                result.effects.append(Effect(Action.WRITE, target, _out(call, "what the person writes"),
                                             reach=Reach.POSSIBLE))
        return result


# Interpreters whose code is not read ----------------------------------------------------------

# Words in -e code that reach outside the program: the code is then not read.
_REACHES = {
    "perl": r"system|exec|qx|`|open|unlink|rename|rmdir|mkdir|chmod|chown|eval|require|\buse\b|\bdo\b|kill|fork|"
            r"socket|LWP|HTTP|syscall|symlink|link|utime|truncate|glob|<\*|\bsub\b",
    "ruby": r"system|exec|`|%x|spawn|File|IO|Dir|FileUtils|eval|require|load|open|Kernel|Process|Socket|Net|"
            r"\bfork\b|syscall|instance_eval|send|const_get",
    "php": r"system|exec|passthru|shell_exec|popen|proc_open|`|file_put_contents|fopen|fwrite|unlink|rename|"
           r"mkdir|rmdir|chmod|eval|include|require|curl|fsockopen|mail|assert|create_function|call_user_func|"
           r"\$\w+\s*\(",
}
_INTERPRETERS = {
    "perl": ("-e", "-E"), "ruby": ("-e",), "php": ("-r",), "lua": ("-e",), "luajit": ("-e",), "Rscript": ("-e",),
    "R": ("-e",), "tclsh": (), "julia": ("-e", "-E", "--eval"), "groovy": ("-e",), "scala": ("-e",),
    "kotlin": (), "kotlinc": (), "elixir": ("-e",), "erl": ("-eval",), "swift": (), "dart": (), "raku": ("-e",),
    "guile": ("-c",), "racket": ("-e",), "sbcl": ("--eval",), "ocaml": (), "ghci": ("-e",), "runghc": (),
    "deno": ("eval", "-e"),
}


class Interpreter:
    """perl, ruby, php, lua, R, julia, ...: a script file or ``-e`` code in
    a language this analysis does not read (execution.code-unavailable).
    A one-liner that only transforms text (``perl -pe 's/a/b/'``) is a
    filter: it reads its files (``-i`` writes them) and prints unresolved
    text, as awk does."""
    names = frozenset(_INTERPRETERS)

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        if call.name == "deno" and args and args[0].known in ("fmt", "lint"):
            from .linters import run_deno
            return run_deno(call, args[0].known, tuple(args[1:]))
        if call.name == "deno" and args and args[0].known not in ("eval", "-e", "--eval", "run", None):
            return CommandResult([_unknown(call, f"{call.name} {args[0].describe()}")], status=Status.UNKNOWN)
        codes: list[Arg] = []
        in_place = False
        operands: list[Arg] = []
        while args:
            arg = args.pop(0)
            word = arg.known
            if word is None:
                operands.append(arg)
                operands.extend(args)
                break
            if word in ("--help", "-h", "--version", "-v", "-V") and not codes and not operands:
                return information(call)
            flag = next((f for f in _INTERPRETERS[call.name] if word == f or
                         (len(f) == 2 and word.startswith("-") and not word.startswith("--") and word.endswith(f[1])
                          and set(word[1:-1]) <= set("nplaFiws0l"))), None)
            if flag is not None:
                if word.startswith("-") and "i" in word[1:-1]:
                    in_place = True
                if args:
                    codes.append(args.pop(0))
                continue
            if call.name == "perl" and re.fullmatch(r"-[nplaws0-9]*i[^ ]*|-i\S*", word):
                in_place = True
                continue
            if call.name == "perl" and re.fullmatch(r"-[nplawsc0-9]+|-F\S*|-l\d*|-0\d*", word):
                continue
            if call.name == "ruby" and re.fullmatch(r"-[naplwsc]+|-i\S*|-F\S*", word):
                in_place = in_place or word.startswith("-i")
                continue
            if word.startswith("-M") or word.startswith("-m") or word.startswith("-I") and call.name in ("perl", "ruby"):
                codes.append(Arg(Text.literal("require")))       # a module loaded: code not read
                continue
            if word == "--":
                operands.extend(args)
                break
            if word.startswith("-") and word != "-":
                if codes:
                    continue
                operands.append(arg)
                operands.extend(args)
                break
            operands.append(arg)
            if not codes:
                operands.extend(args)
                break
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        if not codes:
            if not operands or operands[0].known == "-":
                result.effects.append(_unknown(call, "code from its input" if call.piped else "an interactive session",
                                               possible=not call.piped))
                return result
            script = operands[0]
            read_target(call, script.text, result)
            result.effects.append(_unknown(call, f"the script {script.describe()}"))
            return result
        reaches = _REACHES.get(call.name)
        texts = [c.known for c in codes]
        if reaches is None or any(t is None or re.search(reaches, t) for t in texts):
            result.effects.append(_unknown(call, "code in a language this analysis does not read"))
            return result
        for operand in operands:
            if operand.known == "-":
                continue
            content, _ = read_target(call, operand.text, result)
            if in_place:
                result.effects.append(Effect(Action.WRITE, call.paths.target(operand.text),
                                             _out(call, "transformed content")))
        if in_place:
            result.stdout = EMPTY_VALUE
        return result


# Build tools and compilers --------------------------------------------------------------------

class BuildTool:
    """cmake, ninja, meson, bazel, scons, ant, msbuild: they run the
    project's build code (CMakeLists.txt, build.ninja rules, ...), which is
    not read."""
    names = frozenset({"cmake", "ninja", "meson", "bazel", "bazelisk", "scons", "ant", "ctest", "cpack", "samu", "xmake", "premake5", "msbuild", "msbuild.exe",
                       "nmake", "nmake.exe"})

    def run(self, call: Invocation) -> CommandResult:
        words = [a.known for a in call.args]
        if words and words[0] in ("--help", "-h", "--version", "-version", "-v", "/?", "-?", "/version",
                                  "-nologo", "--help-command", "--system-information") and len(words) == 1:
            return information(call)
        if call.name == "ninja" and len(words) >= 2 and words[0] == "-t" and words[1] in (
                "targets", "query", "graph", "commands", "deps", "rules", "list", "inputs", "browse", "compdb"):
            return CommandResult(stdout=_out(call))
        if call.name == "cmake" and words[:1] == ["-E"] and len(words) > 1 and words[1] in (
                "echo", "echo_append", "env", "capabilities", "environment", "true", "false", "sleep"):
            return CommandResult(stdout=_out(call)) if words[1] != "env" else \
                CommandResult([_unknown(call, "cmake -E env")], status=Status.UNKNOWN)
        return CommandResult([_unknown(call, "the project's build code")], stdout=_out(call), status=Status.UNKNOWN)


_RUSTC = OptionSpec.of("gOVvh", "oLlCWADFIo", long_flags=("--test", "--verbose", "--help", "--version"),
                       long_valued=("--crate-type", "--crate-name", "--edition", "--emit", "--print", "--out-dir",
                                    "--explain", "--target", "--cap-lints", "--cfg", "--extern", "--sysroot",
                                    "--error-format", "--json", "--color", "--remap-path-prefix", "--check-cfg",
                                    "--codegen", "--warn", "--allow", "--deny", "--forbid", "--force-warn"),
                       gnu=False)


class Rustc:
    """``rustc FILE.rs [-o OUT]``: reads the source, writes the program
    (named after the crate, in ``--out-dir``). Procedural macros given
    with ``--extern`` and ``-C linker=`` run code that is not read."""
    names = frozenset({"rustc"})

    def run(self, call: Invocation) -> CommandResult:
        args = tuple(a for a in call.args if not (a.known or "").startswith("@"))
        if len(args) != len(call.args):
            return CommandResult([_unknown(call, "arguments from a file")], status=Status.UNKNOWN)
        parsed = parse(args, _RUSTC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help", "-V", "--version") or parsed.has("--print", "--explain"):
            return information(call)
        if not parsed.operands:
            return broken(call, "no input filename given")
        result = CommandResult(status=Status.UNKNOWN)
        source = parsed.operands[0]
        read_target(call, source.text, result)
        codegen = [v.known for v in parsed.options.get("-C", []) + parsed.options.get("--codegen", []) if v is not None]
        if any(c is None or c.startswith(("linker", "link-arg", "link-args", "llvm-args")) for c in codegen):
            result.effects.append(_unknown(call, "a linker or code generator option"))
        for crate in parsed.options.get("--extern", []):
            # NAME=PATH: a procedural macro (a dynamic library) runs while compiling; an .rlib does not.
            path = split_once(crate.text, "=") if crate is not None else None
            known = path[1].known if path is not None else None
            if path is not None and (known is None or not known.endswith(".rlib")):
                library = known is not None and known.endswith((".so", ".dylib", ".dll"))
                result.effects.append(_unknown(call, f"the crate {path[1].describe()} given with --extern",
                                               possible=not library))
        output = parsed.value("-o")
        if output is not None:
            destination = output.text
        else:
            name = parsed.value("--crate-name")
            stem = name.text if name is not None else (
                Text.literal(posixpath.splitext(posixpath.basename(source.known))[0])
                if source.known is not None else Text.opaque(TextKind.SAFE, "the crate name"))
            folder = parsed.value("--out-dir")
            destination = _join(folder.text, stem) if folder is not None else stem
        result.effects.append(Effect(Action.WRITE, call.paths.target(destination), _out(call, "a compiled program")))
        return result


_JAVAC = OptionSpec.of("gnowarnverbose", "dshp", gnu=False)


class Javac:
    """``javac [-d DIR] FILE.java``: reads the sources, writes the classes
    (next to them, or below ``-d``). Annotation processors (``-processor``,
    ``-processorpath``, or found on the class path) run code that is not
    read; ``-proc:none`` turns them off. ``@FILE`` reads more options and
    sources from FILE, which are not analyzed (as gcc's response files)."""
    names = frozenset({"javac", "javac.exe"})
    _path = posixpath
    _separator = "/"
    _VALUED = {"-d", "-s", "-h", "-cp", "-classpath", "--class-path", "-sourcepath", "--source-path",
               "-encoding", "-source", "--source", "-target", "--target", "--release", "-bootclasspath",
               "--module-path", "-p", "--module", "-m", "--add-modules", "--limit-modules", "--system",
               "--upgrade-module-path", "--module-source-path", "--add-exports", "--add-reads", "--patch-module",
               "-processor", "-processorpath", "--processor-path", "--processor-module-path", "-implicit:class",
               "-Xmaxerrs", "-Xmaxwarns", "-Xdiags:verbose", "-extdirs", "-endorseddirs"}

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        result = CommandResult(status=Status.UNKNOWN)
        options: dict[str, Arg | None] = {}
        sources: list[Arg] = []
        responses = False
        while args:
            arg = args.pop(0)
            word = arg.known
            if word is None:
                sources.append(arg)
                continue
            if word in ("-help", "--help", "-?", "-version", "--version", "-X", "--help-extra"):
                return information(call)
            if word.startswith("@") and len(word) > 1:
                responses = True
                result.effects.append(Effect(Action.READ, call.paths.target(Text.literal(word[1:]))))
                result.effects.append(_unknown(call, f"the arguments in the response file {word[1:]}"))
                continue
            if word.startswith("-J"):
                continue
            if word in self._VALUED:
                options[word] = args.pop(0) if args else None
                continue
            if word.startswith("-"):
                options[word.split(":", 1)[0] if word.startswith("-proc") else word] = Arg(Text.literal(word))
                continue
            sources.append(arg)
        if not sources and not responses:
            return broken(call, "no source files")
        processors = any(n in options for n in ("-processor", "-processorpath", "--processor-path",
                                                 "--processor-module-path"))
        off = options.get("-proc") is not None and options["-proc"].known == "-proc:none"  # type: ignore[union-attr]
        if not off and (processors or any(n in options for n in ("-cp", "-classpath", "--class-path"))):
            # -proc:only and -proc:full run them as without the option.
            result.effects.append(_unknown(call, "annotation processors", possible=not processors))
        folder = options.get("-d")
        for source in sources:
            read_target(call, source.text, result)
            known = source.known
            path, separator = self._path, Text.literal(self._separator)
            name = Text.literal(path.splitext(path.basename(known))[0] + ".class") if known else \
                Text.opaque(TextKind.SAFE, "a class file")
            if folder is not None:
                known_folder = folder.known
                between = Text.literal("") if known_folder is not None and known_folder.endswith(("/", "\\")) \
                    else separator
                destination = folder.text + between + Text.opaque(TextKind.SAFE, "a package folder") + separator + name
            elif known is not None and path.dirname(known):
                destination = Text.literal(path.dirname(known)) + separator + name
            else:
                destination = name
            result.effects.append(Effect(Action.WRITE, call.paths.target(destination), _out(call, "compiled classes")))
        return result


class WindowsJavac(Javac):
    """javac on Windows: the same program, with Windows paths."""
    platform = "windows"
    _path = ntpath
    _separator = "\\"


# jq, yq, xxd, printenv -------------------------------------------------------------------------

class Jq:
    """``jq FILTER [FILE...]``: reads JSON, prints unresolved text.
    ``--slurpfile``/``--rawfile`` and ``-f`` read files; ``--args`` makes
    the operands arguments."""
    names = frozenset({"jq", "gojq", "jaq"})
    _ONE = {"--indent", "-L", "--tab-width"}
    _TWO = {"--arg", "--argjson", "--slurpfile", "--rawfile"}
    _FLAGS = set("-n -r -j -a -s -e -c -C -M -S -R --seq --stream --stream-errors --slurp --raw-input "
                 "--null-input --compact-output --tab --color-output --monochrome-output --ascii-output "
                 "--unbuffered --sort-keys --raw-output --join-output --raw-output0 --exit-status --seq".split())

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        operands: list[Arg] = []
        program_file: Arg | None = None
        positional_args = False
        while args:
            arg = args.pop(0)
            word = arg.known
            if word is None or positional_args or not word.startswith("-") or word == "-":
                operands.append(arg)
                continue
            if word in ("-h", "--help", "-V", "--version", "--build-configuration"):
                return information(call)
            if word in ("--args", "--jsonargs"):
                positional_args = True
                continue
            if word in ("-f", "--from-file"):
                program_file = args.pop(0) if args else None
                continue
            if word in self._TWO:
                name_value = args[:2]
                del args[:2]
                if word in ("--slurpfile", "--rawfile") and len(name_value) == 2:
                    read_target(call, name_value[1].text, result)
                continue
            if word in self._ONE:
                if args:
                    args.pop(0)
                continue
            if word in self._FLAGS or re.fullmatch(r"-[nrjasecCMSR]+", word):
                continue
            return unmodeled_options(call, [word])
        if program_file is not None:
            read_target(call, program_file.text, result)
        elif not operands:
            return broken(call, "Usage: jq [OPTIONS] FILTER [FILES...]")
        else:
            operands = operands[1:]
        if positional_args:
            return result
        for operand in operands:
            read_target(call, operand.text, result)
        return result


class Yq:
    """``yq [eval|eval-all] EXPRESSION [FILE...]`` (mikefarah/yq): reads
    YAML or JSON; ``-i`` writes the files back."""
    names = frozenset({"yq"})
    _VALUED = {"-o", "--output-format", "-p", "--input-format", "-I", "--indent", "--expression", "-f",
               "--front-matter", "-s", "--split-exp", "--xml-attribute-prefix", "--xml-content-name",
               "--properties-separator", "--lua-prefix", "--csv-separator", "--from-file"}

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        if args and args[0].known in ("e", "eval", "ea", "eval-all"):
            args.pop(0)
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        operands: list[Arg] = []
        in_place = False
        expression = False
        while args:
            arg = args.pop(0)
            word = arg.known
            if word is None or not word.startswith("-") or word == "-":
                operands.append(arg)
                continue
            if word in ("-h", "--help", "-V", "--version"):
                return information(call)
            if word in ("-i", "--inplace"):
                in_place = True
                continue
            name = word.split("=", 1)[0]
            if name in self._VALUED:
                value = None if "=" in word else (args.pop(0) if args else None)
                if name in ("--expression",):
                    expression = True
                if name == "--from-file" and value is not None:
                    read_target(call, value.text, result)
                    expression = True
                if name == "-s":
                    result.stdout = EMPTY_VALUE
                    result.effects.append(Effect(Action.WRITE, call.paths.target(Text.opaque(
                        TextKind.SAFE, "a file named by --split-exp")), _out(call), reach=Reach.POSSIBLE))
                continue
            if re.fullmatch(r"-[nrPCMNe0j]+", word) or word in ("--null-input", "--unwrapScalar", "--colors",
                                                                  "--no-colors", "--no-doc", "--exit-status",
                                                                  "--prettyPrint", "--nul-output", "--tojson",
                                                                  "--header-preprocess", "--verbose"):
                continue
            return unmodeled_options(call, [word])
        files = operands if expression else operands[1:]
        for operand in files:
            read_target(call, operand.text, result)
            if in_place:
                result.effects.append(Effect(Action.WRITE, call.paths.target(operand.text),
                                             _out(call, "edited content")))
        if in_place:
            result.stdout = EMPTY_VALUE
        return result


_XXD = OptionSpec.of("aCEeipruh", "cgloOsnb", long_flags=("-autoskip", "-capitalize", "-EBCDIC", "-include", "-ps",
                                                           "-postscript", "-plain", "-revert", "-uppercase", "-bits",
                                                           "-version", "-help"),
                     long_valued=("-cols", "-groupsize", "-len", "-offset", "-seek", "-name"), gnu=False)


class Xxd:
    """``xxd [INFILE [OUTFILE]]``: a hex dump (``-r``: the bytes back),
    printed or written to OUTFILE."""
    names = frozenset({"xxd"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _XXD)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-v", "-version", "-h", "-help"):
            return information(call)
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        operands = parsed.operands
        if operands and operands[0].known != "-":
            read_target(call, operands[0].text, result)
        if len(operands) > 1 and operands[1].known != "-":
            reverting = parsed.has("-r", "-revert")
            result.effects.append(Effect(Action.WRITE, call.paths.target(operands[1].text),
                                         _out(call, "bytes" if reverting else "a hex dump")))
            result.stdout = EMPTY_VALUE
        return result


_PYRIGHT = OptionSpec.of("hw", "ptv", long_flags=(
    "--dependencies", "--help", "--ignoreexternal", "--outputjson", "--skipunannotated", "--stats", "--verbose",
    "--version", "--warnings", "--watch", "--threads"), long_valued=(
    "--createstub", "--level", "--project", "--pythonpath", "--pythonplatform", "--pythonversion",
    "--typeshedpath", "--venvpath", "--verifytypes"), gnu=False)


class Pyright:
    """``pyright [options] [files...]`` (the Python type checker): it reads
    the files and folders named, else the project's (-p FILE OR DIRECTORY,
    else the working directory); ``--createstub NAME`` writes stubs below the
    project's stubPath (``typings`` unless its configuration says otherwise).
    It runs no project code."""
    names = frozenset({"pyright"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        for index in range(len(args) - 1):          # --threads [N]: the count is optional
            if args[index].known == "--threads" and (args[index + 1].known or "").isdigit():
                del args[index + 1]
                break
        parsed = parse(tuple(args), _PYRIGHT)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help", "--version"):
            return information(call)
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        # The project: -p names its folder or its configuration file.
        project = parsed.value("-p", "--project")
        root = Text.literal(".")
        if project is not None:
            known = project.known or ""
            if known.endswith((".json", ".toml")):
                result.effects.append(Effect(Action.READ, call.paths.target(project.text)))
                root = Text.literal(posixpath.dirname(known.replace("\\", "/")) or ".")
            else:
                root = project.text
        for option in ("-t", "--typeshedpath", "-v", "--venvpath"):
            for value in parsed.options.get(option, []):
                if value is not None:
                    result.effects.append(Effect(Action.READ, call.paths.target(value.text), recursive=True))
        for operand in parsed.operands:
            if operand.known != "-":                # "-": the list of files comes on its input
                result.effects.append(Effect(Action.READ, call.paths.target(operand.text), recursive=True))
        if not parsed.operands:
            result.effects.append(Effect(Action.READ, call.paths.target(root), recursive=True))
        stub = parsed.value("--createstub")
        if stub is not None:
            folder = root + Text.literal("/typings/") + _module_path(stub.text)
            result.effects.append(Effect(Action.WRITE, call.paths.target(folder), _out(call, "type stubs"),
                                         recursive=True))
        return result


class WindowsPyright(Pyright):
    platform = "windows"


def _module_path(name: Text) -> Text:
    """An import name as a path: a.b is a/b."""
    known = name.known
    return Text.literal(known.replace(".", "/")) if known is not None else name


class Printenv:
    """``printenv [NAME...]``: the values of environment variables."""
    names = frozenset({"printenv"})
    _SPEC = OptionSpec.of("0", long_flags=("--null",))

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, self._SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if not parsed.operands:
            return CommandResult(stdout=Value.opaque(TextKind.ANY, "the environment"))
        values: list[Value] = []
        status = Status.SUCCESS
        for operand in parsed.operands:
            name = operand.known
            value = call.env.get(name) if name is not None else None
            if value is None:
                status = Status.UNKNOWN if name is None else Status.FAILURE
                continue
            values.append(value)
        out = EMPTY_VALUE
        for value in values:
            out = out.concat(value, call.limits).concat(Value.literal("\n"), call.limits)
        return CommandResult(stdout=out, status=status)


MODELS = (Ln(), Rmdir(), Install(), Compressor(), Zip(), Patch(), Split(), Nohup(), Watch(), Parallel(), Fd(),
          Terminal(), SshAdd(), SshAgent(), Lookup(), Dig(), Opener(), Editor(), Interpreter(), BuildTool(), Rustc(),
          Javac(), WindowsJavac(), Jq(), Yq(), Xxd(), Printenv(), Pyright(), WindowsPyright())
