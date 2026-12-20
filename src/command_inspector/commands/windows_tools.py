"""Common Windows programs: text tools (findstr, find, more, sort, fc,
comp, clip, chcp, choice, tree), copies (xcopy, robocopy), forfiles,
network lookups (ping, tracert, pathping), installers and repair (msiexec,
sfc, dism), compilers (cl, link), script hosts and loaders (cscript,
wscript, regsvr32, rundll32), session queries, and the Windows versions of
the editors, openers and build tools of :mod:`tools`.

Options are ``/X`` or ``-X``, case-insensitive, with ``/X:VALUE``. Output
computed from text is unresolved, as with awk.
"""
from __future__ import annotations

import ntpath
import re
from dataclasses import dataclass, field

from ..core.effects import Action, Effect, Reach
from ..core.network import Endpoint
from ..core.state import Status
from ..core.targets import SystemTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import EMPTY_VALUE, Value
from .base import CodeRun, CommandResult, Invocation, broken, information, unmodeled_options
from .cat import read_target
from .network import _Request
from .tools import BuildTool, Editor, Lookup, _out, _unknown, opened


@dataclass
class Switches:
    """``/X``, ``/X:VALUE`` and operands of a Windows command line."""
    options: dict[str, list[Arg | None]] = field(default_factory=dict)
    operands: list[Arg] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)

    def has(self, *names: str) -> bool:
        return any(n in self.options for n in names)

    def value(self, *names: str) -> Arg | None:
        for name in names:
            for value in self.options.get(name, []):
                if value is not None:
                    return value
        return None


def switches(args: tuple[Arg, ...], flags: str, valued: str = "", *, separate: str = "",
             dash: bool = True) -> Switches:
    """``flags`` and ``valued`` are space-separated upper-case names;
    ``valued`` take ``:VALUE`` (or the next word for names in
    ``separate``). A name ending in ``*`` matches by prefix (``/D:date``,
    ``/+3``)."""
    flag_names = set(flags.split())
    valued_names = set(valued.split())
    separate_names = set(separate.split())
    prefixes = [n[:-1] for n in flag_names | valued_names if n.endswith("*")]
    parsed = Switches()
    words = list(args)
    while words:
        arg = words.pop(0)
        word = arg.known
        if word is None or len(word) < 2 or not (word[0] == "/" or (dash and word[0] == "-")):
            parsed.operands.append(arg)
            continue
        body = word[1:]
        name, colon, value = body.partition(":")
        upper = name.upper()
        if upper in ("?", "H", "HELP") and "H" not in flag_names | valued_names | separate_names:
            parsed.options["?"] = [None]
            continue
        if upper in separate_names:
            parsed.options.setdefault(upper, []).append(words.pop(0) if words else None)
        elif upper in valued_names:
            parsed.options.setdefault(upper, []).append(Arg(Text.literal(value)) if colon else
                                                        (None if not value else Arg(Text.literal(value))))
        elif upper in flag_names and not colon:
            parsed.options.setdefault(upper, []).append(None)
        elif any(upper.startswith(p) for p in prefixes):
            prefix = next(p for p in prefixes if upper.startswith(p))
            parsed.options.setdefault(prefix + "*", []).append(Arg(Text.literal(body[len(prefix):])))
        else:
            parsed.unknown.append(word)
    return parsed


def _join(folder: Text, name: Text) -> Text:
    known = folder.known
    return folder + Text.literal("" if known is not None and known.endswith(("\\", "/")) else "\\") + name


def _below(folder: Text, what: str) -> Text:
    return _join(folder, Text.opaque(TextKind.SAFE, what))


class _Windows:
    platform = "windows"
    names: frozenset[str] = frozenset()


# Text tools ---------------------------------------------------------------------------------

@dataclass(frozen=True)
class WinTool:
    names: tuple[str, ...]
    flags: str
    valued: str = ""
    operands: str = "files"       # files | first (pattern, then files) | args | none
    reads: tuple[str, ...] = ()   # switches naming a file read
    writes: tuple[str, ...] = ()  # switches naming a file written
    report: str | None = None
    quiet: bool = False
    recursive: tuple[str, ...] = ()  # switches that make the file search recursive
    tree: bool = False
    separate: str = ""            # valued switches whose value is the next word


WIN_TOOLS = (
    WinTool(("findstr",), "B E L R S I X V N M O P OFFLINE OFF", "A F C G D", "first", reads=("F", "G"),
            recursive=("S",)),
    WinTool(("find",), "V C N I OFFLINE OFF", "", "first"),
    WinTool(("more",), "E C P S T* +*", ""),
    WinTool(("sort",), "R +* UNIQUE C", "", writes=("O",), separate="O L M REC T"),
    WinTool(("fc",), "A B C L N OFF OFFLINE T U W LB* 0* 1* 2* 3* 4* 5* 6* 7* 8* 9*", ""),
    WinTool(("comp",), "D A L N* C OFF OFFLINE M", ""),
    WinTool(("clip",), "", "", "none", quiet=True),
    WinTool(("chcp",), "", "", "args"),
    WinTool(("choice",), "C* N CS T* D* M*", "C T D M", "none"),
    WinTool(("tree",), "F A", "", "args", tree=True),
    WinTool(("query", "quser", "qwinsta", "qprocess"), "COUNTER MODE FLOW CONNECT", "SERVER ID", "args",
            report="sessions"),
    WinTool(("getmac",), "V NH", "S U P FO", "none", report="network"),
    WinTool(("arp",), "A G V N* D S", "N", "args", report="network"),
    WinTool(("ver",), "", "", "none"),
    WinTool(("driverquery",), "V SI NH", "S U P FO", "none", report="drivers"),
    WinTool(("gpresult",), "R V Z F", "", "none", writes=("X", "H"), report="security policy",
            separate="S U P USER SCOPE X H"),
    # GUI programs; /report, /nfo, /t and /x save what they would show.
    WinTool(("msinfo32",), "", "", "none", writes=("REPORT", "NFO"), report="hardware",
            separate="REPORT NFO CATEGORIES CATEGORY PCH COMPUTER"),
    WinTool(("dxdiag",), "64BIT DONTSKIP", "WHQL", "none", writes=("T", "X"), report="hardware",
            separate="T X"),
)


class WinToolModel(_Windows):
    def __init__(self, tool: WinTool):
        self.tool = tool
        self.names = frozenset(tool.names)

    def run(self, call: Invocation) -> CommandResult:
        tool = self.tool
        parsed = switches(call.args, tool.flags, tool.valued, separate=tool.separate,
                          dash=tool.names[0] not in ("find", "more"))
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("?"):
            return information(call)
        result = CommandResult(stdout=EMPTY_VALUE if tool.quiet else _out(call), status=Status.UNKNOWN)
        if tool.report is not None:
            result.effects.append(Effect(Action.READ, SystemTarget(tool.report)))
        operands = list(parsed.operands)
        if tool.names[0] == "findstr" and (parsed.has("C") or parsed.has("G")):
            files = operands
        elif tool.operands == "first":
            if not operands and tool.names[0] == "find":
                return broken(call, "FIND: Parameter format not correct")
            files = operands[1:]
        elif tool.operands == "files":
            files = operands
        else:
            files = []
        for name in tool.reads:
            files += [v for v in parsed.options.get(name, []) if v is not None]
        recursive = parsed.has(*tool.recursive)
        for operand in files:
            if recursive:
                result.effects.append(Effect(Action.SEARCH, call.paths.target(operand.text), recursive=True))
            else:
                read_target(call, operand.text, result)
        if tool.tree:
            folder = operands[0].text if operands else Text.literal(".")
            result.effects.append(Effect(Action.LIST, call.paths.target(folder), recursive=True))
        for name in tool.writes:
            for value in parsed.options.get(name, []):
                if value is not None:
                    result.effects.append(Effect(Action.WRITE, call.paths.target(value.text), _out(call)))
                    result.stdout = EMPTY_VALUE
        return result


# Copies -------------------------------------------------------------------------------------

class Xcopy(_Windows):
    """``xcopy SOURCE [DEST] [/S /E]``: copies files (below SOURCE with
    ``/S``/``/E``) into DEST (the current directory)."""
    names = frozenset({"xcopy"})
    _FLAGS = "A M P S E V W C I Q F L G H R T U K N O X Y -Y Z B J COMPRESS"

    def run(self, call: Invocation) -> CommandResult:
        parsed = switches(call.args, self._FLAGS, "D EXCLUDE", dash=False)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("?"):
            return information(call)
        if not parsed.operands:
            return broken(call, "Invalid number of parameters")
        source = parsed.operands[0]
        destination = parsed.operands[1].text if len(parsed.operands) > 1 else Text.literal(".")
        recursive = parsed.has("S", "E")
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        for value in parsed.options.get("EXCLUDE", []):
            if value is not None and value.known:
                for name in value.known.split("+"):
                    read_target(call, Text.literal(name), result)
        if parsed.has("L"):
            return result
        result.effects.append(Effect(Action.READ, call.paths.target(source.text), recursive=bool(recursive)))
        result.effects.append(Effect(Action.WRITE, call.paths.target(_below(destination, "a copied file")
                                                                     if recursive else destination),
                                     _out(call, "copied files"), recursive=bool(recursive),
                                     clobbers=parsed.has("Y")))
        return result


class Robocopy(_Windows):
    """``robocopy SOURCE DEST [FILE...] [/S /E /MIR /MOVE /PURGE]``: copies
    the files; ``/MOV``/``/MOVE`` delete them from SOURCE; ``/MIR`` and
    ``/PURGE`` delete files in DEST that SOURCE does not have. ``/L`` only
    lists."""
    names = frozenset({"robocopy"})
    _FLAGS = ("S E Z B ZB J EFSRAW NOCOPY SEC SECFIX TIMFIX PURGE MIR MOV MOVE A+* A-* CREATE FAT 256 MON* MOT* "
              "RH* PF IPG* SL NODCOPY NOOFFLOAD COMPRESS SPARSE DCOPY* COPY* COPYALL NOSL XJ XJD XJF A M IA* XA* "
              "XC XN XO XX XL IS IT MAX* MIN* MAXAGE* MINAGE* MAXLAD* MINLAD* FFT DST R* W* REG TBD LFSM* L X V "
              "TS FP BYTES NS NC NFL NDL NP ETA LOG* LOG+* UNILOG* UNILOG+* TEE NJH NJS UNICODE JOB* SAVE* QUIT "
              "NOSD NODD IF XF XD MT* ILLEGAL* IM DEBUG BACKUP")

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        # /XF and /XD take names until the next switch.
        kept: list[Arg] = []
        skipping = False
        for arg in args:
            word = arg.known or ""
            if word.upper() in ("/XF", "/XD", "/IF"):
                skipping = True
                continue
            if skipping and not word.startswith("/"):
                continue
            skipping = False
            kept.append(arg)
        parsed = switches(tuple(kept), self._FLAGS, "", dash=False)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("?") or len(parsed.operands) < 2:
            return information(call) if parsed.has("?") else broken(call, "No Destination Directory Specified")
        source, destination, *files = parsed.operands
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        for name, value in parsed.options.items():
            if name in ("LOG*", "LOG+*", "UNILOG*", "UNILOG+*"):
                for v in value:
                    if v is not None and (v.known or "").startswith(":"):
                        result.effects.append(Effect(Action.APPEND if "+" in name else Action.WRITE,
                                                     call.paths.target(Text.literal(v.known[1:])), _out(call)))
        if parsed.has("L"):
            return result
        recursive = bool(parsed.has("S", "E", "MIR"))
        moving = parsed.has("MOV", "MOVE")
        names = [f.text for f in files] or [Text.opaque(TextKind.SAFE, "a file")]
        for name in names:
            from_ = _join(source.text, name) if files else source.text
            result.effects.append(Effect(Action.READ, call.paths.target(from_), recursive=recursive or not files))
            to = _join(destination.text, name) if files else _below(destination.text, "a copied file")
            result.effects.append(Effect(Action.WRITE, call.paths.target(to), _out(call, "copied files"),
                                         recursive=not files))
            if moving:
                result.effects.append(Effect(Action.DELETE, call.paths.target(from_),
                                             recursive=parsed.has("MOVE") and not files))
        if parsed.has("MIR", "PURGE"):
            result.effects.append(Effect(Action.DELETE, call.paths.target(_below(destination.text,
                                                                                  "a file SOURCE does not have")),
                                         reach=Reach.POSSIBLE, recursive=True))
        return result


class Forfiles(_Windows):
    """``forfiles [/P DIR] [/M MASK] [/S] [/C COMMAND]``: runs COMMAND
    (``cmd /c echo @file``) for each file found, with ``@file``,
    ``@path``... replaced."""
    names = frozenset({"forfiles"})
    _VARIABLES = re.compile(r"(?i)@(file|fname|ext|path|relpath|isdir|fsize|fdate|ftime)\b")

    def run(self, call: Invocation) -> CommandResult:
        parsed = switches(call.args, "S", "", separate="P M C D", dash=False)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("?"):
            return information(call)
        if parsed.operands:
            return broken(call, "Invalid argument/option")
        folder = parsed.value("P")
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        result.effects.append(Effect(Action.SEARCH, call.paths.target(folder.text if folder else Text.literal(".")),
                                     recursive=parsed.has("S")))
        command = parsed.value("C")
        code = command.known if command is not None else "cmd /c echo @file"
        if code is None:
            result.effects.append(_unknown(call, "a command that is not known"))
            return result
        code = self._VARIABLES.sub("%FORFILES_ITEM%", code.replace("0x22", '"').replace("0x20", " "))
        # "cmd /c COMMAND": COMMAND is what runs for each file.
        inner = re.match(r"(?i)\s*cmd(?:\.exe)?\s+/c\s+(.*)", code, re.S)
        if inner is not None:
            code = inner.group(1)
        # Each file's path below DIR: forfiles quotes @file, and runs COMMAND in the file's folder.
        item = _below(folder.text if folder else Text.literal("."), "a file forfiles finds")
        result.runs.append(CodeRun(code, language="cmd", certain=False, env=(("FORFILES_ITEM", Value.of(item)),)))
        return result


# Network ------------------------------------------------------------------------------------

_PING = {"ping": ("T A 4 6 F R*", "N L I V W S J K C P"), "tracert": ("D 4 6", "H J W R S"),
         "pathping": ("N 4 6", "G H I P Q W T R")}


class WindowsLookup(_Windows):
    """Windows ``ping``, ``tracert``, ``pathping`` (``-n 4``, ``/w``) and
    ``nslookup``: a request to the host."""
    names = frozenset({*_PING, "nslookup"})

    def run(self, call: Invocation) -> CommandResult:
        if call.name == "nslookup":
            return Lookup().run(call)
        flags, valued = _PING[call.name]
        parsed = switches(call.args, flags, "", separate=valued)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("?"):
            return information(call)
        if not parsed.operands:
            return broken(call, "a target name or address is required")
        host = parsed.operands[-1]
        effects = _Request().effects(call, host.text, Endpoint((host.known or "").lower() or None))
        return CommandResult(effects, stdout=_out(call), status=Status.UNKNOWN)


# Installers, repair --------------------------------------------------------------------------

class Msiexec(_Windows):
    """``msiexec /i PACKAGE`` installs (running the package's custom
    actions), ``/x`` uninstalls, ``/p`` patches, ``/a`` extracts."""
    names = frozenset({"msiexec"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = switches(call.args, "Q QN QB QR QF NORESTART PROMPTRESTART FORCERESTART PASSIVE QUIET L* Q*",
                          "", separate="I X P A F J* UPDATE UNINSTALL PACKAGE LOG L*V* LV LOG")
        operands = [o for o in parsed.operands if not (o.known and "=" in o.known)]     # PROPERTY=VALUE
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("?") or not parsed.options:
            return information(call)
        result = CommandResult(status=Status.UNKNOWN)
        for name, kind in (("I", "package-install"), ("PACKAGE", "package-install"), ("A", "package-install"),
                           ("P", "package-change"), ("UPDATE", "package-change"), ("F", "package-change"),
                           ("X", "package-uninstall"), ("UNINSTALL", "package-uninstall")):
            for value in parsed.options.get(name, []):
                if value is None:
                    continue
                if value.known is not None and re.match(r"(?i)https?://", value.known):
                    result.effects += _Request().effects(call, value.text, Endpoint(None))
                elif value.known is None or not re.fullmatch(r"\{[0-9A-Fa-f-]+\}", value.known):
                    read_target(call, value.text, result)
                result.effects.append(Effect(Action.CONFIGURE, SystemTarget("installed software", value.text, kind)))
        for name in ("L*", "LV", "LOG", "L*V*"):
            for value in parsed.options.get(name, []):
                if value is not None:
                    result.effects.append(Effect(Action.WRITE, call.paths.target(value.text), _out(call, "a log")))
        if not result.effects and operands:
            return broken(call, "invalid command line")
        return result


class Sfc(_Windows):
    """``sfc /scannow`` repairs system files; ``/verifyonly`` only checks."""
    names = frozenset({"sfc"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = switches(call.args, "SCANNOW VERIFYONLY", "SCANFILE VERIFYFILE OFFBOOTDIR OFFWINDIR OFFLOGFILE",
                          dash=False)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("?") or not parsed.options:
            return information(call)
        if parsed.has("VERIFYONLY", "VERIFYFILE"):
            return CommandResult([Effect(Action.READ, SystemTarget("system files"))], stdout=_out(call),
                                 status=Status.UNKNOWN)
        what = parsed.value("SCANFILE")
        return CommandResult([Effect(Action.CONFIGURE, SystemTarget("system files", what.text if what else None,
                                                                    "package-change"))],
                             stdout=_out(call), status=Status.UNKNOWN)


class Dism(_Windows):
    """``dism /Online /Get-*`` reads; ``/Enable-Feature``, ``/Add-Package``,
    ``/Remove-*``, ``/Cleanup-Image /RestoreHealth`` change the installed
    Windows components."""
    names = frozenset({"dism"})

    def run(self, call: Invocation) -> CommandResult:
        words = [(a.known or "").upper() for a in call.args]
        if not words or any(w in ("/?", "-?") for w in words):
            return information(call)
        actions = [w[1:].split(":", 1)[0] for w in words if w.startswith("/")]
        modifying = [a for a in actions if a.startswith(("ENABLE-", "DISABLE-", "ADD-", "REMOVE-", "SET-", "APPLY-",
                                                          "IMPORT-", "EXPORT-", "MOUNT-", "UNMOUNT-", "COMMIT-",
                                                          "CAPTURE-", "SPLIT-", "OPTIMIZE-", "REVERT"))
                     or a in ("RESTOREHEALTH", "STARTCOMPONENTCLEANUP", "RESETBASE", "SPSUPERSEDED")]
        if not modifying:
            return CommandResult([Effect(Action.READ, SystemTarget("Windows components"))], stdout=_out(call),
                                 status=Status.UNKNOWN)
        kind = "package-install" if any(a.startswith(("ENABLE-", "ADD-")) for a in modifying) else \
            "package-uninstall" if any(a.startswith("REMOVE-") for a in modifying) else "package-change"
        return CommandResult([Effect(Action.CONFIGURE, SystemTarget("Windows components",
                                                                    Text.literal(" ".join(modifying).lower()),
                                                                    kind))],
                             stdout=_out(call), status=Status.UNKNOWN)


# Compilers ----------------------------------------------------------------------------------

class Cl(_Windows):
    """MSVC ``cl FILE.c [/Fe:OUT] [/c] [/link ...]`` and ``link /OUT:X
    FILE.obj``: read the sources, write the program or objects."""
    names = frozenset({"cl", "link", "lib"})

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        if not words or any(a.known in ("/?", "-?", "/help", "-help") for a in words):
            return information(call)
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        sources: list[Arg] = []
        output: Text | None = None
        compile_only = False
        linking = call.name != "cl"
        for arg in words:
            word = arg.known
            if word is None:
                sources.append(arg)
                continue
            if word.startswith("@"):
                result.effects.append(_unknown(call, "arguments from a file"))
                continue
            if word.startswith(("/", "-")) and len(word) > 1:
                upper = word[1:].upper()
                if upper == "LINK":
                    linking = True
                    continue
                if upper == "C":
                    compile_only = True
                for prefix in ("FE:", "FE", "OUT:"):
                    if upper.startswith(prefix) and len(upper) > len(prefix):
                        output = Text.literal(word[1 + len(prefix):])
                continue
            sources.append(arg)
        if not sources:
            return broken(call, "no input files")
        for source in sources:
            read_target(call, source.text, result)
        if output is None:
            first = sources[0].known
            stem = ntpath.splitext(ntpath.basename(first))[0] if first else None
            extension = ".lib" if call.name == "lib" else ".obj" if compile_only else ".exe"
            output = Text.literal(stem + extension) if stem else Text.opaque(TextKind.SAFE, "the output file")
        result.effects.append(Effect(Action.WRITE, call.paths.target(output), _out(call, "compiled code")))
        return result


# Script hosts and code loaders ----------------------------------------------------------------

class ScriptHost(_Windows):
    """``cscript``/``wscript SCRIPT``: runs VBScript or JScript, which is not
    read here; ``regsvr32 DLL`` loads the DLL (and registers it; ``/i:URL``
    loads a scriptlet from the network); ``rundll32 DLL,ENTRY`` runs a
    function of the DLL."""
    names = frozenset({"cscript", "wscript", "regsvr32", "rundll32"})

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        if any(a.known in ("/?", "//?", "-?") for a in words) or not words:
            return information(call) if words else broken(call, "missing script or library")
        result = CommandResult(stdout=_out(call), status=Status.UNKNOWN)
        operands: list[Arg] = []
        for arg in words:
            word = arg.known
            if word is None or not word.startswith("/") or (call.name == "rundll32" and operands):
                operands.append(arg)
                continue
            upper = word.upper()
            if call.name == "regsvr32" and upper.startswith("/I:"):
                url = word[3:]
                if re.match(r"(?i)https?://", url):
                    result.effects += _Request().effects(call, Text.literal(url), Endpoint(None))
        if not operands:
            return broken(call, "missing script or library")
        target = operands[0]
        if call.name == "rundll32" and target.known is not None:
            target = Arg(Text.literal(target.known.split(",", 1)[0]))
        read_target(call, target.text, result)
        if call.name == "regsvr32":          # registers it, or with /u removes it: both run its code
            result.effects.append(Effect(Action.CONFIGURE, SystemTarget(
                "registered COM components", target.text, "registry")))
        result.effects.append(_unknown(call, f"runs code in {target.describe()}"))
        return result


class Explorer(_Windows):
    """``explorer PATH|URL``: opens a folder, or a file with its application."""
    names = frozenset({"explorer", "explorer.exe"})

    def run(self, call: Invocation) -> CommandResult:
        operands = [a for a in call.args if not (a.known or "").upper().startswith(("/E", "/ROOT", "/SELECT", "/N"))]
        if not operands:
            return CommandResult(status=Status.UNKNOWN)
        effects: list[Effect] = []
        for operand in operands:
            known = operand.known
            if known is not None and (known in (".", "..") or known.endswith(("\\", "/"))):
                effects.append(Effect(Action.LIST, call.paths.target(operand.text)))
            else:
                effects += opened(call, operand)
        return CommandResult(effects, status=Status.UNKNOWN)


class WindowsEditor(_Windows, Editor):
    names = frozenset({"notepad", "notepad++", "code", "code-insiders", "codium", "vim", "nvim", "gvim", "nano",
                       "emacs", "subl", "micro", "hx"})


class WindowsBuildTool(_Windows, BuildTool):
    names = frozenset({"msbuild", "nmake", "cmake", "ninja", "ctest", "cpack", "devenv", "bazel", "bazelisk",
                       "scons", "ant"})


MODELS = (*(WinToolModel(t) for t in WIN_TOOLS), Xcopy(), Robocopy(), Forfiles(), WindowsLookup(), Msiexec(),
          Sfc(), Dism(), Cl(), ScriptHost(), Explorer(), WindowsEditor(), WindowsBuildTool())
