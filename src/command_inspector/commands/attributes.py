"""File attributes, access control lists and SELinux: what they change.

- Changing a file's attributes, ACL, owner or security label is
  CHANGE_METADATA on it (the tree with a recursive option), judged by the
  file.write rules like chmod: ``chattr``, ``setfacl``, ``restorecon``,
  ``takeown``, ``icacls``, ``cacls``, ``attrib``. Showing them is a LIST:
  ``lsattr``, ``getfacl``, ``icacls FILE``, ``cacls FILE``, ``attrib``.
- Files named in a file (``setfacl --restore=F``, ``restorecon -f F``,
  ``icacls DIR /restore F``) are not known: a change of unresolved paths.
- SELinux's policy is not a file's metadata: ``semanage`` changes (file
  context rules, ports, booleans, logins), ``setsebool`` and ``setenforce``
  are system.security-policy-change. Listings change nothing.
"""
from __future__ import annotations

from ..core.effects import Action, Effect
from ..core.evidence import FileKind
from ..core.state import Status
from ..core.targets import SystemTarget
from ..core.text import Text, TextKind
from ..core.values import Value
from .base import Arg, CommandResult, Invocation, broken, decide, information, unmodeled_options
from .files import _combine, _error_output, _stat
from .options import OptionSpec, informational, parse
from .windows_tools import _Windows, switches


def _changes(call: Invocation, operands: list[Arg], recursive: bool | None,
             result: CommandResult | None = None) -> CommandResult:
    """CHANGE_METADATA on every operand; a missing one fails."""
    result = result or CommandResult()
    statuses: list[Status] = []
    for operand in operands:
        target = call.paths.target(operand.text)
        result.effects.append(Effect(Action.CHANGE_METADATA, target, recursive=recursive))
        info = _stat(call, target)
        statuses.append(Status.UNKNOWN if info is None else
                        Status.FAILURE if info.kind is FileKind.MISSING else Status.SUCCESS)
    result.status = _combine(statuses)
    result.stderr = _error_output(statuses, call.name)
    return result


def _listed(call: Invocation, source: Arg, result: CommandResult, *, recursive: bool | None = None) -> None:
    """Files named in ``source``, which is read (``-``: the input): not known."""
    if source.known != "-":
        result.effects.append(Effect(Action.READ, call.paths.target(source.text)))
    unknown = Text.opaque(TextKind.ANY, f"the files {source.describe()} names")
    result.effects.append(Effect(Action.CHANGE_METADATA, call.paths.target(unknown), recursive=recursive))
    result.status = Status.UNKNOWN


def _lists(call: Invocation, operands: list[Arg], recursive: bool | None) -> CommandResult:
    return CommandResult(effects=[Effect(Action.LIST, call.paths.target(a.text), recursive=bool(recursive))
                                  for a in operands],
                         stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"), status=Status.UNKNOWN)


def _security(call: Invocation, detail: str) -> CommandResult:
    return CommandResult(effects=[Effect(Action.CONFIGURE, SystemTarget("SELinux", Text.literal(detail), "security"))],
                         status=Status.UNKNOWN)


# chattr, lsattr -----------------------------------------------------------------------------

_ATTRIBUTES = set("aAcCdDeFijmPsStTux")
CHATTR = OptionSpec.of("RVf", "vp")
LSATTR = OptionSpec.of("RVadDlpv", gnu=False)


class Chattr:
    """``chattr [-RVf] [-v VERSION] [-p PROJECT] [+-=]ATTRS... FILE...``:
    ``+i`` makes a file immutable, ``+a`` append-only. A mode may start with
    ``-`` (``-i``), so a word of attribute letters is a mode."""
    names = frozenset({"chattr"})

    def run(self, call: Invocation) -> CommandResult:
        modes = [a for a in call.args if a.known is not None and len(a.known) > 1 and (
            a.known[0] in "+=" or (a.known[0] == "-" and set(a.known[1:]) <= _ATTRIBUTES))]
        words = tuple(a for a in call.args if not any(a is m for m in modes))
        parsed = parse(words, CHATTR)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        result = CommandResult()
        recursive = decide(call, parsed, result, recursive=("-R",))["recursive"]
        if not parsed.operands or not (modes or parsed.value("-v", "-p") is not None):
            return broken(call, "Usage: chattr [-RVf] [-+=aAcCdDeijPsStTuF] [-p project] [-v version] files...")
        return _changes(call, list(parsed.operands), recursive, result)


class Lsattr:
    names = frozenset({"lsattr"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, LSATTR)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        return _lists(call, list(parsed.operands) or [Arg(Text.literal("."))], parsed.has("-R"))


# setfacl, getfacl ---------------------------------------------------------------------------

SETFACL = OptionSpec.of("bkndRLPvh", "mMxX", long_flags=(
    "--remove-all", "--remove-default", "--no-mask", "--default", "--recursive", "--logical", "--physical",
    "--mask", "--test", "--physical"), long_valued=("--modify", "--modify-file", "--remove", "--remove-file",
                                                    "--set", "--set-file", "--restore"))
GETFACL = OptionSpec.of("aceEsRLPtpndh", long_flags=(
    "--access", "--default", "--omit-header", "--all-effective", "--no-effective", "--skip-base", "--recursive",
    "--logical", "--physical", "--tabular", "--absolute-names", "--numeric", "--one-file-system"))


class Setfacl:
    """``setfacl [-bkndR] [-m|-x ACL] [-M|-X FILE] [--set ACL] FILE...``:
    changes who may access each file. ``--restore=FILE`` sets the ACLs a
    getfacl dump names; ``--test`` only prints."""
    names = frozenset({"setfacl"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, SETFACL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        result = CommandResult()
        recursive = decide(call, parsed, result, recursive=("-R", "--recursive"))["recursive"]
        for name in ("-M", "-X", "--modify-file", "--remove-file", "--set-file"):
            for value in parsed.options.get(name, []):
                if value is not None and value.known != "-":
                    result.effects.append(Effect(Action.READ, call.paths.target(value.text)))
        restore = parsed.value("--restore")
        if restore is not None:
            _listed(call, restore, result, recursive=False)
            return result
        changes = [n for n in ("-b", "-k", "-m", "-M", "-x", "-X", "--set", "--set-file", "--modify", "--remove",
                               "--modify-file", "--remove-file", "--remove-all", "--remove-default") if parsed.has(n)]
        if not parsed.operands or not changes:
            return broken(call, "Usage: setfacl [-bkndRLP] { -m|-M|-x|-X ... } file ...")
        if parsed.has("--test"):
            return _lists(call, list(parsed.operands), recursive)
        return _changes(call, list(parsed.operands), recursive, result)


class Getfacl:
    names = frozenset({"getfacl"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, GETFACL)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if informational(parsed):
            return information(call)
        if not parsed.operands:
            return broken(call, "Usage: getfacl [-aceEsRLPtpndvh] file ...")
        return _lists(call, list(parsed.operands), parsed.has("-R", "--recursive"))


# SELinux ------------------------------------------------------------------------------------

RESTORECON = OptionSpec.of("rRFnviWIDmxpo0", "efT")


class Restorecon:
    """``restorecon [-rRFnv] [-e DIR] [-f FILE] PATH...``: resets each
    file's SELinux label from the policy; ``-n`` changes nothing, ``-f``
    reads the paths from a file."""
    names = frozenset({"restorecon"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, RESTORECON)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        recursive = parsed.has("-r", "-R")
        if parsed.has("-n"):
            return _lists(call, list(parsed.operands), recursive)
        result = CommandResult()
        source = parsed.value("-f")
        if source is not None:
            _listed(call, source, result, recursive=recursive)
        elif not parsed.operands:
            return broken(call, "usage: restorecon [-iIDFmnprRv0x] [-e excludedir] pathname...")
        return _changes(call, list(parsed.operands), recursive, result) if parsed.operands else result


_SEMANAGE_OBJECTS = {"import", "export", "login", "user", "port", "ibpkey", "ibendport", "interface", "module",
                     "node", "fcontext", "boolean", "permissive", "dontaudit"}
_SEMANAGE_READ = {"-l", "--list", "-E", "--extract", "-h", "--help"}


class Semanage:
    """``semanage OBJECT ...``: changes SELinux policy (file context rules,
    ports, booleans, logins, modules); ``-l`` and ``export`` only show it.
    ``import -f FILE`` reads the changes from FILE."""
    names = frozenset({"semanage"})

    def run(self, call: Invocation) -> CommandResult:
        words = [a.known for a in call.args]
        if not words or words[0] in ("-h", "--help"):
            return information(call)
        obj = words[0]
        if obj not in _SEMANAGE_OBJECTS:
            return unmodeled_options(call, [f"semanage {obj}"])
        if obj == "export" or any(w in _SEMANAGE_READ for w in words[1:]):
            return CommandResult(stdout=Value.opaque(TextKind.ANY, "SELinux policy"), status=Status.UNKNOWN)
        result = _security(call, " ".join(a.describe() for a in call.args))
        if obj == "import":
            for index, word in enumerate(words):
                if word in ("-f", "--input_file") and index + 1 < len(call.args) and words[index + 1] != "-":
                    result.effects.append(Effect(Action.READ, call.paths.target(call.args[index + 1].text)))
        return result


class Setsebool:
    """``setsebool [-PNV] BOOLEAN VALUE | BOOLEAN=VALUE...``: switches an
    SELinux policy rule (``-P`` for good)."""
    names = frozenset({"setsebool"})

    def run(self, call: Invocation) -> CommandResult:
        operands = [a for a in call.args if a.known not in ("-P", "-N", "-V")]
        if not operands:
            return broken(call, "Usage:  setsebool [ -NPV ] boolean value | bool1=val1 bool2=val2...")
        return _security(call, "setsebool " + " ".join(a.describe() for a in call.args))


class Setenforce:
    """``setenforce 0|1|Permissive|Enforcing``: 0 stops SELinux from
    enforcing its policy."""
    names = frozenset({"setenforce"})

    def run(self, call: Invocation) -> CommandResult:
        if len(call.args) != 1:
            return broken(call, "usage:  setenforce [ Enforcing | Permissive | 1 | 0 ]")
        return _security(call, "setenforce " + call.args[0].describe())


# Windows ------------------------------------------------------------------------------------

class Takeown(_Windows):
    """``takeown /F FILE [/R] [/A] [/D Y|N]``: makes the user (``/A``:
    the administrators) owner of FILE, the tree with ``/R``."""
    names = frozenset({"takeown"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = switches(call.args, "R A SKIPSL", "F D S U P", separate="F D S U P")
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("?"):
            return information(call)
        files = [v for v in parsed.options.get("F", []) if v is not None]
        if not files:
            return broken(call, "ERROR: Invalid syntax. Mandatory option '/F' is missing.")
        return _changes(call, files, parsed.has("R"))


class Icacls(_Windows):
    """``icacls NAME [/grant|/deny|/remove|/setowner|/reset|/inheritance
    ...] [/T]``: changes NAME's access control list (the tree with ``/T``);
    without a change it shows it. ``/save FILE`` writes the ACLs to FILE;
    ``DIR /restore FILE`` sets the ACLs FILE lists for files in DIR."""
    names = frozenset({"icacls"})
    _CHANGES = ("GRANT", "GRANT:R", "DENY", "REMOVE", "REMOVE:G", "REMOVE:D", "SETOWNER", "SETINTEGRITYLEVEL",
                "RESET", "INHERITANCE", "SUBSTITUTE")

    def run(self, call: Invocation) -> CommandResult:
        words = list(call.args)
        if not words or words[0].known in ("/?", "-?"):
            return information(call)
        name, rest = words[0], words[1:]
        lowered = [(w.known or "").casefold() for w in rest]
        recursive = "/t" in lowered
        if "/save" in lowered:
            index = lowered.index("/save")
            result = _lists(call, [name], recursive)
            if index + 1 < len(rest):
                result.effects.append(Effect(Action.WRITE, call.paths.target(rest[index + 1].text),
                                             Value.opaque(TextKind.ANY, "access control lists")))
            return result
        if "/restore" in lowered:
            index = lowered.index("/restore")
            result = CommandResult()
            if index + 1 < len(rest):
                _listed(call, rest[index + 1], result, recursive=False)
            result.effects.append(Effect(Action.CHANGE_METADATA, call.paths.target(name.text), recursive=True))
            return result
        changes = any(w.lstrip("/").upper().split(":")[0] in {c.split(":")[0] for c in self._CHANGES}
                      for w in lowered if w.startswith("/"))
        if not changes:
            return _lists(call, [name], recursive)
        return _changes(call, [name], recursive)


class Cacls(_Windows):
    """``cacls FILE... [/T] [/E] [/C] [/G|/R|/P|/D ...]``: the old icacls;
    without a change it shows the ACLs."""
    names = frozenset({"cacls"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = switches(call.args, "T E C L M", "G R P D", separate="G R P D", dash=False)
        if parsed.has("?"):
            return information(call)
        files = list(parsed.operands)
        if not files:
            return broken(call, "Displays or modifies access control lists (ACLs) of files")
        if not parsed.has("G", "R", "P", "D"):
            return _lists(call, files, parsed.has("T"))
        return _changes(call, files, parsed.has("T"))


class Attrib(_Windows):
    """``attrib [+R|-R] [+A|-A] [+S|-S] [+H|-H] [+I|-I] ... [FILE] [/S [/D]]``:
    read-only, hidden, system... attributes; without a change it shows
    them."""
    names = frozenset({"attrib"})

    def run(self, call: Invocation) -> CommandResult:
        modes = [a for a in call.args if a.known is not None and len(a.known) == 2 and a.known[0] in "+-"
                 and a.known[1].upper() in "RASHIOXVPU"]
        words = tuple(a for a in call.args if not any(a is m for m in modes))
        parsed = switches(words, "S D L", dash=False)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("?"):
            return information(call)
        files = list(parsed.operands) or [Arg(Text.literal("."))]
        recursive = parsed.has("S")
        if not modes:
            return _lists(call, files, recursive)
        return _changes(call, files, recursive)


MODELS = (Chattr(), Lsattr(), Setfacl(), Getfacl(), Restorecon(), Semanage(), Setsebool(), Setenforce(),
          Takeown(), Icacls(), Cacls(), Attrib())
