"""Archivers: tar (GNU tar, bsdtar), unzip, 7z, cpio, unrar, jar and lz4.

What is inside an archive is not inspected. Extracting writes the tree
below the folder the command extracts into (recursive WRITE); members
named on the command line are written where they land. Most extractors
refuse an entry that would leave that folder (``../x``, ``/x``, a path
through a symbolic link the archive made); with the options that turn this
off (tar -P, bsdtar --insecure, unzip -:, 7z -spf, unrar -ep3) and in cpio
-i by default, entries may land anywhere: the WRITE is marked
``extraction`` (file.write.unresolved-extraction), and still names the
folder. Listing reads the archive; creating reads the files and writes it.
"""
from __future__ import annotations

import re

from ..core.effects import Action, Effect, Reach
from ..core.state import Status
from ..core.targets import CredentialTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import EMPTY_VALUE, Value
from .base import CodeRun, CommandResult, Invocation, broken, information, unmodeled_options
from .cat import read_target
from .options import OptionSpec, parse

_ENTRIES = "archive entries"


def _out(call: Invocation, what: str = "output") -> Value:
    return Value.opaque(TextKind.ANY, f"{what} of {call.name}")


def _inside(folder: Text, member: Text, *, absolute: bool) -> Text:
    """Where member ``member`` lands when extracted into ``folder``. A
    leading ``/`` is dropped unless the command keeps absolute names."""
    known = member.known
    if known is not None and known.startswith("/"):
        if absolute:
            return member
        member = Text.literal(known.lstrip("/"))
    folder_known = folder.known
    separator = "" if folder_known is not None and folder_known.endswith(("/", "\\")) else "/"
    return folder + Text.literal(separator) + member


def _extract(call: Invocation, result: CommandResult, folder: Text, members: list[Arg], *, escapes: bool) -> None:
    """The writes of an extraction into ``folder``."""
    entries = Value.opaque(TextKind.ANY, _ENTRIES)
    if not members:
        result.effects.append(Effect(Action.WRITE, call.paths.target(folder), entries, recursive=True,
                                     extraction=escapes))
        return
    for member in members:
        text = member.text if not member.spread else Text.opaque(TextKind.ANY, "members")
        if member.spread or member.text.has_glob:
            # Members chosen by a pattern or a value not known: what lands is not known either.
            result.effects.append(Effect(Action.WRITE, call.paths.target(folder), entries, recursive=True,
                                         extraction=escapes))
            continue
        result.effects.append(Effect(Action.WRITE, call.paths.target(_inside(folder, text, absolute=escapes)),
                                     entries, recursive=True))


def _runs(result: CommandResult, program: Arg | None, *, certain: bool) -> None:
    """A program the archiver starts through the shell (tar -I, --to-command)."""
    if program is None:
        return
    if program.known is not None:
        result.runs.append(CodeRun(program.known, certain=certain))
    else:
        result.runs.append(CodeRun("\"$1\"", positional=(Value.of(program.text),), language="bash", certain=certain))


# tar -------------------------------------------------------------------------------------

_TAR_MODES = {"c": "create", "x": "extract", "t": "list", "r": "append", "u": "append", "A": "append",
              "d": "compare", "--create": "create", "--extract": "extract", "--get": "extract", "--list": "list",
              "--append": "append", "--update": "append", "--catenate": "append", "--concatenate": "append",
              "--diff": "compare", "--compare": "compare", "--delete": "delete", "--test-label": "list"}
_TAR_VALUED = "fCTXbgIHKLNVF"
_TAR_COMMON_LONG = (
    "--create", "--extract", "--get", "--list", "--append", "--update", "--catenate", "--concatenate", "--diff",
    "--compare", "--delete", "--test-label", "--verbose", "--absolute-names", "--dereference", "--keep-old-files",
    "--keep-newer-files", "--overwrite", "--overwrite-dir", "--no-overwrite-dir", "--skip-old-files",
    "--unlink-first", "--recursive-unlink", "--remove-files", "--preserve-permissions", "--same-permissions",
    "--same-owner", "--no-same-owner", "--no-same-permissions", "--numeric-owner", "--touch", "--to-stdout",
    "--ignore-zeros", "--sparse", "--one-file-system", "--no-recursion", "--recursion", "--totals",
    "--show-transformed-names", "--exclude-caches", "--exclude-caches-all", "--exclude-vcs",
    "--exclude-vcs-ignores", "--exclude-backups", "--force-local", "--check-device", "--no-check-device",
    "--acls", "--xattrs", "--selinux", "--no-acls", "--no-xattrs", "--no-selinux", "--verify", "--interactive",
    "--confirmation", "--wildcards", "--no-wildcards", "--wildcards-match-slash", "--no-wildcards-match-slash",
    "--ignore-case", "--no-ignore-case", "--anchored", "--no-anchored", "--null", "--no-null", "--unquote",
    "--no-unquote", "--utc", "--full-time", "--delay-directory-restore", "--no-delay-directory-restore",
    "--help", "--version", "--usage", "--show-defaults", "--clamp-mtime", "--no-auto-compress", "--auto-compress",
    "--hard-dereference", "--keep-directory-symlink", "--multi-volume", "--seek", "--no-seek", "--restrict",
    "--block-number", "--check-links", "--posix", "--old-archive", "--portability", "--gzip", "--gunzip",
    "--ungzip", "--bzip2", "--xz", "--lzma", "--lzip", "--lzop", "--zstd", "--compress", "--uncompress",
    "--preserve-order", "--same-order", "--ignore-failed-read", "--ignore-command-error", "--no-ignore-command-error",
    "--read-full-records", "--no-quote-chars", "--quote-chars", "--blocking-factor", "--record-size",
    "--checkpoint", "--backup", "--atime-preserve", "--occurrence", "--hole-detection", "--insecure", "--fast-read",
    "--no-fflags", "--fflags", "--chroot", "--safe-writes", "--no-safe-writes", "--no-mac-metadata", "--mac-metadata",
    "--nodump", "--norecurse", "--no-xattrs", "--clear-nochange-fflags", "--passphrase", "--keep-old-files")
_TAR_LONG_VALUED = (
    "--file", "--directory", "--files-from", "--exclude", "--exclude-from", "--use-compress-program",
    "--transform", "--xform", "--strip-components", "--to-command", "--checkpoint-action", "--owner", "--group",
    "--mode", "--mtime", "--newer", "--after-date", "--newer-mtime", "--format", "--label", "--blocking-factor",
    "--listed-incremental", "--rsh-command", "--info-script", "--new-volume-script", "--tape-length", "--suffix",
    "--warning", "--sort", "--index-file", "--quoting-style", "--record-size", "--pax-option", "--level",
    "--exclude-tag", "--exclude-tag-under", "--exclude-tag-all", "--add-file", "--sparse-version",
    "--starting-file", "--volno-file", "--exclude-ignore", "--exclude-ignore-recursive", "--group-map",
    "--owner-map", "--include", "--options", "--strip-components", "--uid", "--gid", "--uname", "--gname",
    "--newer-than", "--older-than", "--newer-mtime-than", "--older-mtime-than", "--passphrase")
_TAR_LONG_OPTIONAL = ("--checkpoint", "--backup", "--atime-preserve", "--occurrence", "--hole-detection")
_GNU_TAR = OptionSpec.of("cxtruAdvzjJZaOpPhkmUSWwBiMRlnoGsq0123456789", _TAR_VALUED,
                         long_flags=_TAR_COMMON_LONG, long_valued=_TAR_LONG_VALUED, long_optional=_TAR_LONG_OPTIONAL)
# bsdtar: -s is a substitution (GNU tar: --same-order), -n/-q/-y, -L follows links.
_BSDTAR = OptionSpec.of("cxtruAdvzjJZaOpPhkmUSWwBiMRlnoGqyL0123456789", _TAR_VALUED.replace("L", "") + "s",
                        long_flags=_TAR_COMMON_LONG, long_valued=_TAR_LONG_VALUED, long_optional=_TAR_LONG_OPTIONAL)


def _traditional(args: tuple[Arg, ...], valued: str) -> tuple[Arg, ...]:
    """``tar xzf a.tar dir``: a first word of letters without a dash is
    options, each that takes a value taking the next word in turn."""
    if not args or args[0].known is None:
        return args
    first = args[0].known
    if first.startswith("-") or not re.fullmatch(r"[A-Za-z0-9]+", first) or not set(first) & set("cxtruAd"):
        return args
    rest = list(args[1:])
    out: list[Arg] = []
    for letter in first:
        out.append(Arg(Text.literal("-" + letter)))
        if letter in valued and rest:
            out.append(rest.pop(0))
    return (*out, *rest)


class Tar:
    """GNU tar and bsdtar (tar.exe on Windows)."""
    names = frozenset({"tar", "gtar", "bsdtar"})
    bsd = False

    def run(self, call: Invocation) -> CommandResult:
        bsd = self.bsd or call.name == "bsdtar"
        spec = _BSDTAR if bsd else _GNU_TAR
        parsed = parse(_traditional(call.args, "fbCTXgIHKNVF" + ("s" if bsd else "L")), spec)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--version", "--usage", "--show-defaults"):
            return information(call)
        modes = {mode for name, mode in _TAR_MODES.items() if parsed.has(name if name.startswith("--") else "-" + name)}
        if len(modes) != 1:
            return broken(call, "You must specify one of the '-Acdtrux', '--delete' or '--test-label' options",
                          Status.FAILURE)
        mode = modes.pop()
        result = CommandResult(stdout=_out(call), stderr=_out(call, "errors"), status=Status.UNKNOWN)
        archive = parsed.value("-f", "--file")
        to_stdio = archive is None or archive.known == "-"
        folder_arg = parsed.value("-C", "--directory")
        folder = folder_arg.text if folder_arg is not None else Text.literal(".")
        _runs(result, parsed.value("-I", "--use-compress-program"), certain=True)
        _runs(result, parsed.value("--to-command"), certain=False)
        _runs(result, parsed.value("-F", "--info-script", "--new-volume-script"), certain=False)
        action = parsed.value("--checkpoint-action")
        if action is not None and action.known is not None and action.known.startswith("exec="):
            result.runs.append(CodeRun(action.known[5:], certain=False))
        elif action is not None and action.known is None:
            _runs(result, action, certain=False)
        for listed in (parsed.value("-T", "--files-from"), parsed.value("-X", "--exclude-from")):
            if listed is not None and listed.known != "-":
                read_target(call, listed.text, result)
        if mode in ("extract", "list", "compare", "delete", "append") and not to_stdio and archive is not None:
            read_target(call, archive.text, result)
        if mode == "extract":
            if parsed.has("-O", "--to-stdout"):
                result.stdout = Value.opaque(TextKind.ANY, _ENTRIES)
                return result
            escapes = bool(parsed.has("-P", "--absolute-names", "--insecure"))
            _extract(call, result, folder, list(parsed.operands), escapes=escapes)
            return result
        if mode in ("list", "compare"):
            for operand in parsed.operands if mode == "compare" else []:
                read_target(call, _inside(folder, operand.text, absolute=True), result)
            return result
        if mode in ("create", "append"):
            files = list(parsed.operands)
            if parsed.value("-T", "--files-from") is not None:
                files.append(Arg(Text.opaque(TextKind.ANY, "the files listed")))
            for operand in files:
                text = operand.text if not operand.spread else Text.opaque(TextKind.ANY, "files")
                source = text if folder_arg is None else _inside(folder, text, absolute=True)
                read_target(call, source, result)
                if not parsed.has("--no-recursion", "--norecurse"):
                    result.effects[-1] = Effect(Action.READ, result.effects[-1].target, recursive=True)
            if parsed.has("--remove-files"):
                for operand in files:
                    text = operand.text if not operand.spread else Text.opaque(TextKind.ANY, "files")
                    source = text if folder_arg is None else _inside(folder, text, absolute=True)
                    result.effects.append(Effect(Action.DELETE, call.paths.target(source), recursive=True))
        if to_stdio:
            if mode in ("create", "append", "delete"):
                result.stdout = Value.opaque(TextKind.ANY, "a tar archive")
            return result
        assert archive is not None
        result.effects.append(Effect(Action.WRITE, call.paths.target(archive.text),
                                     Value.opaque(TextKind.ANY, "a tar archive"), clobbers=mode == "create"))
        return result


class WindowsTar(Tar):
    """tar.exe on Windows: bsdtar."""
    platform = "windows"
    names = frozenset({"tar", "bsdtar"})
    bsd = True


# unzip ----------------------------------------------------------------------------------

_UNZIP_FLAGS = set("lvtpczZofnqajCLMsuFXKVDN:^TUWY2")


class Unzip:
    """``unzip [-opts] ARCHIVE [MEMBER...] [-x EXCLUDED...] [-d FOLDER]``:
    options may come anywhere. -l/-v/-t/-z list, -p/-c print; -j drops the
    folders of the entries (none can leave); -: keeps ``../``."""
    names = frozenset({"unzip"})

    def run(self, call: Invocation) -> CommandResult:
        flags: set[str] = set()
        folder: Arg | None = None
        password = False
        operands: list[Arg] = []
        excluding = False
        unknown: list[str] = []
        words = list(call.args)
        while words:
            word = words.pop(0)
            text = word.known
            if text is None or not text.startswith("-") or text == "-":
                if not excluding:                # after -x: names left out, not extracted
                    operands.append(word)
                continue
            if text == "--":
                continue
            excluding = False
            letters = text[1:]
            for index, letter in enumerate(letters):
                if letter in "dPOI":
                    value = letters[index + 1:]
                    given = Arg(Text.literal(value)) if value else (words.pop(0) if words else None)
                    if letter == "d":
                        folder = given
                    elif letter == "P":
                        password = True
                    break
                if letter == "x":
                    excluding = True
                    continue
                if letter == "h":
                    return information(call)
                if letter not in _UNZIP_FLAGS:
                    unknown.append("-" + letter)
                flags.add(letter)
        if unknown:
            return unmodeled_options(call, unknown)
        if not operands:
            return information(call)
        archive, *members = operands
        result = CommandResult(stdout=_out(call), stderr=_out(call, "errors"), status=Status.UNKNOWN)
        if password:
            result.effects.append(Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "argument", True)))
        name = archive.text
        if archive.known is not None and not archive.known.lower().endswith((".zip", ".jar", ".apk", ".whl")) \
                and "." not in archive.known.rsplit("/", 1)[-1]:
            name = archive.text + Text.literal(".zip")       # unzip a: a, else a.zip
        read_target(call, name, result)
        if flags & set("lvtzZ"):
            return result
        if flags & set("pc"):
            result.stdout = Value.opaque(TextKind.ANY, _ENTRIES)
            return result
        target = folder.text if folder is not None else Text.literal(".")
        escapes = ":" in flags and "j" not in flags
        _extract(call, result, target, members, escapes=escapes)
        return result


# 7-Zip ----------------------------------------------------------------------------------

_SEVEN_COMMANDS = {"a": "create", "u": "create", "d": "delete", "rn": "delete", "x": "extract", "e": "extract",
                   "l": "list", "t": "list", "h": "list", "i": "info", "b": "info"}


class SevenZip:
    """``7z COMMAND [-switches] ARCHIVE [FILE...]``. x keeps the folders, e
    drops them; -o{FOLDER} is where (-so: standard output). Entries leaving
    the folder are refused unless -spf (full paths) is given."""
    names = frozenset({"7z", "7za", "7zr", "7zz"})

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        if not words or words[0].known is None:
            return information(call) if not words else unmodeled_options(call, ["<command>"])
        command = words.pop(0).known.lower()
        mode = _SEVEN_COMMANDS.get(command)
        if mode is None:
            return broken(call, f"Unsupported command: {command}", Status.FAILURE)
        if mode == "info":
            return information(call)
        switches: list[str] = []
        operands: list[Arg] = []
        values: dict[str, Arg] = {}
        ended = False
        for word in words:
            text = word.known
            if not ended and text is not None and text == "--":
                ended = True
                continue
            if not ended and text is not None and text.startswith("-") and len(text) > 1:
                switches.append(text[1:])
                continue
            segments = word.text.segments
            if not ended and text is None and segments and isinstance(segments[0], str) \
                    and segments[0].startswith("-o"):
                values["o"] = Arg(Text((segments[0][2:], *segments[1:])))      # -o$DIR
                continue
            operands.append(word)
        result = CommandResult(stdout=_out(call), stderr=_out(call, "errors"), status=Status.UNKNOWN)
        folder: Text = Text.literal(".")
        escapes = False
        to_stdout = False
        for switch in switches:
            lowered = switch.lower()
            if lowered.startswith("o") and not lowered.startswith("o-"):
                folder = Text.literal(switch[1:]) if switch[1:] else folder
            elif lowered.startswith("p") and len(switch) > 1:
                result.effects.append(Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "argument", True)))
            elif lowered.startswith("spf"):
                escapes = True
            elif lowered == "so":
                to_stdout = True
        if "o" in values:
            folder = values["o"].text
        if not operands:
            return broken(call, "Cannot find archive name", Status.FAILURE)
        archive, *files = operands
        if mode in ("list", "extract", "delete") or (mode == "create" and command == "u"):
            read_target(call, archive.text, result)
        if mode == "list":
            return result
        if mode == "extract":
            if to_stdout:
                result.stdout = Value.opaque(TextKind.ANY, _ENTRIES)
                return result
            _extract(call, result, folder, files if command == "x" else [], escapes=escapes and command == "x")
            return result
        for operand in files if mode == "create" else []:
            read_target(call, operand.text if not operand.spread else Text.opaque(TextKind.ANY, "files"), result)
            result.effects[-1] = Effect(Action.READ, result.effects[-1].target, recursive=True)
        result.effects.append(Effect(Action.WRITE, call.paths.target(archive.text),
                                     Value.opaque(TextKind.ANY, "an archive"), clobbers=False))
        return result


class WindowsSevenZip(SevenZip):
    platform = "windows"


# cpio -----------------------------------------------------------------------------------

_CPIO = OptionSpec.of("ioptdmruvVfcbsSBLaAl0", "FOIDEMRHC",
                      long_flags=("--extract", "--create", "--pass-through", "--list", "--make-directories",
                                  "--preserve-modification-time", "--rename", "--unconditional", "--verbose",
                                  "--dot", "--nonmatching", "--null", "--link", "--dereference",
                                  "--reset-access-time", "--append", "--no-absolute-filenames",
                                  "--absolute-filenames", "--to-stdout", "--only-verify-crc", "--quiet",
                                  "--sparse", "--no-preserve-owner", "--preserve-owner", "--swap", "--swap-bytes",
                                  "--swap-halfwords", "--help", "--usage", "--version", "--force-local",
                                  "--warning", "--debug", "--ignore-devno", "--renumber-inodes",
                                  "--device-independent", "--reproducible"),
                      long_valued=("--file", "--directory", "--pattern-file", "--format", "--owner",
                                   "--message", "--io-size", "--block-size", "--rsh-command", "--warning"))


class Cpio:
    """``cpio -i`` extracts the archive on standard input (or -F FILE) into
    the current folder (-D FOLDER): it keeps ``../`` and absolute names
    unless --no-absolute-filenames. ``-o`` writes an archive of the names on
    standard input; ``-p FOLDER`` copies those files into FOLDER."""
    names = frozenset({"cpio"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _CPIO)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("--help", "--usage", "--version"):
            return information(call)
        result = CommandResult(stdout=EMPTY_VALUE, stderr=_out(call, "errors"), status=Status.UNKNOWN)
        archive = parsed.value("-F", "--file", "-I", "-O")
        folder_arg = parsed.value("-D", "--directory")
        folder = folder_arg.text if folder_arg is not None else Text.literal(".")
        listed = Text.opaque(TextKind.ANY, "the files named on standard input")
        if parsed.has("-i", "--extract"):
            if archive is not None:
                read_target(call, archive.text, result)
            if parsed.has("-t", "--list"):
                result.stdout = _out(call, "listing")
                return result
            if parsed.has("--to-stdout"):
                result.stdout = Value.opaque(TextKind.ANY, _ENTRIES)
                return result
            escapes = not parsed.has("--no-absolute-filenames")
            _extract(call, result, folder, list(parsed.operands), escapes=escapes)
            return result
        if parsed.has("-o", "--create"):
            read_target(call, listed, result)
            if archive is not None:
                result.effects.append(Effect(Action.WRITE, call.paths.target(archive.text),
                                             Value.opaque(TextKind.ANY, "a cpio archive"),
                                             clobbers=not parsed.has("-A", "--append")))
            else:
                result.stdout = Value.opaque(TextKind.ANY, "a cpio archive")
            return result
        if parsed.has("-p", "--pass-through"):
            if not parsed.operands:
                return broken(call, "directory name expected", Status.FAILURE)
            read_target(call, listed, result)
            result.effects.append(Effect(Action.WRITE, call.paths.target(parsed.operands[0].text),
                                         Value.opaque(TextKind.ANY, "copied files"), recursive=True))
            return result
        return broken(call, "You must specify one of -oipt options", Status.FAILURE)


# unrar / rar ------------------------------------------------------------------------------

class Unrar:
    """``unrar x|e|t|l|v|p [-switches] ARCHIVE [FILE...] [FOLDER/]``: x keeps
    the folders, e drops them; entries leaving the folder are refused
    unless -ep3 (full paths with the drive). ``rar a`` creates."""
    names = frozenset({"unrar", "rar"})

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        if not words or words[0].known is None:
            return information(call) if not words else unmodeled_options(call, ["<command>"])
        command = words.pop(0).known.lower()
        switches = [w.known[1:].lower() for w in words if w.known is not None and w.known.startswith("-")
                    and len(w.known) > 1]
        operands = [w for w in words if not (w.known is not None and w.known.startswith("-") and len(w.known) > 1)]
        result = CommandResult(stdout=_out(call), stderr=_out(call, "errors"), status=Status.UNKNOWN)
        if any(s.startswith("p") and len(s) > 1 and s != "p-" for s in switches):
            result.effects.append(Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "argument", True)))
        if command not in {"x", "e", "t", "l", "lt", "lb", "v", "vt", "vb", "p", "a", "m", "u", "f", "d"}:
            return information(call)
        if not operands:
            return broken(call, "archive name expected", Status.FAILURE)
        archive, *rest = operands
        if command in {"a", "m", "u", "f"}:
            for operand in rest:
                read_target(call, operand.text, result)
                result.effects[-1] = Effect(Action.READ, result.effects[-1].target, recursive=True)
                if command == "m":
                    result.effects.append(Effect(Action.DELETE, call.paths.target(operand.text), recursive=True))
            result.effects.append(Effect(Action.WRITE, call.paths.target(archive.text),
                                         Value.opaque(TextKind.ANY, "a rar archive"), clobbers=False))
            return result
        read_target(call, archive.text, result)
        if command == "d":
            result.effects.append(Effect(Action.WRITE, call.paths.target(archive.text),
                                         Value.opaque(TextKind.ANY, "a rar archive"), clobbers=False))
            return result
        if command not in {"x", "e"}:
            if command == "p":
                result.stdout = Value.opaque(TextKind.ANY, _ENTRIES)
            return result
        folder = Text.literal(".")
        if rest and rest[-1].known is not None and rest[-1].known.endswith(("/", "\\")):
            folder = rest.pop().text
        flat = command == "e" or "ep" in switches
        escapes = "ep3" in switches and not flat
        _extract(call, result, folder, [] if flat else rest, escapes=escapes)
        return result


class WindowsUnrar(Unrar):
    platform = "windows"


# jar ------------------------------------------------------------------------------------

class Jar:
    """``jar xf|cf|tf|uf ARCHIVE [FILE...]`` (also ``--extract --file``):
    extraction refuses entries leaving the folder (-C FOLDER, --dir)."""
    names = frozenset({"jar"})

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        if not words or words[0].known is None:
            return information(call)
        first = words.pop(0).known.lstrip("-")
        letters = set(first) if not first.startswith("-") and first.isalpha() else set()
        long_mode = {"extract": "x", "create": "c", "list": "t", "update": "u"}.get(first)
        if long_mode:
            letters = {long_mode}
        archive: Arg | None = None
        folder = Text.literal(".")
        operands: list[Arg] = []
        while words:
            word = words.pop(0)
            text = word.known
            if text in ("-C", "--dir") and words:
                folder = words.pop(0).text
                continue
            if text is not None and text.startswith("--file="):
                archive = Arg(Text.literal(text[7:]))
                continue
            if text in ("-f", "--file") and words:
                archive = words.pop(0)
                continue
            operands.append(word)
        if "f" in letters and archive is None and operands:
            archive = operands.pop(0)
        mode = next((m for m in "xctu" if m in letters), None)
        if mode is None:
            return information(call)
        result = CommandResult(stdout=_out(call), stderr=_out(call, "errors"), status=Status.UNKNOWN)
        if mode in "xtu" and archive is not None:
            read_target(call, archive.text, result)
        if mode == "x":
            _extract(call, result, folder, operands, escapes=False)
        elif mode in "cu":
            for operand in operands:
                read_target(call, operand.text, result)
                result.effects[-1] = Effect(Action.READ, result.effects[-1].target, recursive=True)
            if archive is not None:
                result.effects.append(Effect(Action.WRITE, call.paths.target(archive.text),
                                             Value.opaque(TextKind.ANY, "a jar archive"), clobbers=mode == "c"))
            else:
                result.stdout = Value.opaque(TextKind.ANY, "a jar archive")
        return result


class WindowsJar(Jar):
    platform = "windows"


# lz4 ------------------------------------------------------------------------------------

_LZ4 = OptionSpec.of("dzcfkmrqvhHlVtB0123456789", "",
                     long_flags=("--decompress", "--uncompress", "--compress", "--stdout", "--to-stdout", "--force",
                                 "--keep", "--rm", "--multiple", "--quiet", "--verbose", "--help", "--version",
                                 "--test", "--list", "--sparse", "--no-sparse", "--content-size", "--no-frame-crc",
                                 "--favor-decSpeed", "--fast", "--best", "--no-crc"),
                     long_valued=("--threads",), long_optional=("--fast",))


class Lz4:
    """``lz4 [-d] [INPUT [OUTPUT]]``: INPUT.lz4 (compressing) or INPUT
    without .lz4 (decompressing) next to the input, which is kept (--rm
    deletes it); -m treats every operand as an input; -c prints."""
    names = frozenset({"lz4", "unlz4", "lz4cat"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _LZ4)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "-H", "--help", "-V", "--version"):
            return information(call)
        decompress = call.name in ("unlz4", "lz4cat") or bool(parsed.has("-d", "--decompress", "--uncompress"))
        printing = call.name == "lz4cat" or bool(parsed.has("-c", "--stdout", "--to-stdout"))
        what = Value.opaque(TextKind.ANY, "decompressed data" if decompress else "compressed data")
        result = CommandResult(stdout=EMPTY_VALUE, stderr=_out(call, "errors"), status=Status.UNKNOWN)
        operands = list(parsed.operands)
        if not operands:
            result.stdout = what
            return result
        multiple = bool(parsed.has("-m", "--multiple"))
        pairs: list[tuple[Arg, Text | None]] = []
        if not multiple and len(operands) >= 2:
            pairs.append((operands[0], operands[1].text))
        else:
            for operand in operands:
                known = operand.known
                if printing:
                    pairs.append((operand, None))
                elif decompress:
                    stripped = known[:-4] if known is not None and known.endswith(".lz4") else None
                    pairs.append((operand, Text.literal(stripped) if stripped else
                                  operand.text + Text.opaque(TextKind.SAFE, "without its suffix")))
                else:
                    pairs.append((operand, operand.text + Text.literal(".lz4")))
        for source, destination in pairs:
            if source.known != "-":
                read_target(call, source.text, result)
            if destination is None or printing or destination.known in ("-", "stdout"):
                result.stdout = what
                continue
            result.effects.append(Effect(Action.WRITE, call.paths.target(destination), what,
                                         clobbers=bool(parsed.has("-f", "--force"))))
            if parsed.has("--rm") and source.known != "-":
                result.effects.append(Effect(Action.DELETE, call.paths.target(source.text)))
        return result


MODELS = (Tar(), WindowsTar(), Unzip(), SevenZip(), WindowsSevenZip(), Cpio(), Unrar(), WindowsUnrar(), Jar(),
          WindowsJar(), Lz4())
