"""Filesystem and partition tools, judged as ``dd`` and ``fdisk``
(``admin.py``): what they write lands on the device they name.

- ``mkfs``, ``mkfs.TYPE``, ``mke2fs``, ``mkswap`` write a new filesystem or
  swap area over the device (a type without a model, ``mkfs -t f2fs``, is
  execution.unknown-option too: its options are not known) (a write of it: file.drive-write for a drive,
  the file rules for an image file); a dry run (``mke2fs -n``,
  ``mkfs.xfs -N``) only reads it.
- ``sgdisk`` and ``sfdisk`` rewrite the partition table with their
  changing options (``--zap-all``, ``--new``, ``--delete``; ``sfdisk
  DEVICE`` with a script), and read it to print, verify or back up;
  ``--pretend``/``--no-act`` only read.
- ``gdisk DEVICE``, ``cfdisk DEVICE`` and ``parted DEVICE`` without
  commands open a dialog that may rewrite the table: a possible write, as
  ``fdisk DEVICE``; ``-l`` lists (reads). ``parted DEVICE mkpart|rm|
  mklabel...`` writes, ``parted DEVICE print`` reads.

Options not listed are execution.unknown-option.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..core.effects import Action, Effect, Reach
from ..core.targets import SystemTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from ..core.state import Status
from .base import CommandResult, Invocation, broken, information, unmodeled_effect, unmodeled_options
from .options import OptionSpec, parse


def _result(call: Invocation, *effects: Effect) -> CommandResult:
    return CommandResult(effects=list(effects), stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                         stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)


def _read(call: Invocation, arg: Arg | Text) -> Effect:
    return Effect(Action.READ, call.paths.target(arg.text if isinstance(arg, Arg) else arg))


def _write(call: Invocation, arg: Arg | Text, what: str, *, possible: bool = False) -> Effect:
    return Effect(Action.WRITE, call.paths.target(arg.text if isinstance(arg, Arg) else arg),
                  Value.opaque(TextKind.ANY, what), reach=Reach.POSSIBLE if possible else Reach.CERTAIN)


def _block_devices() -> Effect:
    return Effect(Action.READ, SystemTarget("block devices"))


# mkfs, mke2fs, mkswap ----------------------------------------------------------------------------

@dataclass(frozen=True)
class Family:
    spec: OptionSpec
    dry: tuple[str, ...] = ()            # options that only show what would be done
    reads: tuple[str, ...] = ()          # options naming a file or folder read (-d ROOT, -l BADBLOCKS)
    what: str = "a new filesystem"


_HELP = ("-V", "--version", "-h", "--help", "-?")
_EXT = Family(OptionSpec.of("cDFjnqSvVK", "bCEgGiIJlLmMNoOrtTUde", long_flags=("--help", "--version"),
                            gnu=False), dry=("-n",), reads=("-d", "-l"))
_XFS = Family(OptionSpec.of("fKNqV", "bdilLmnprsc", long_flags=("--help", "--version"), gnu=False),
              dry=("-N",), reads=("-p",))
_FAT = Family(OptionSpec.of("aAcCIvV", "bfFghilmMnrRsSD", long_flags=("--invariant", "--help", "--version", "--mbr"),
                            long_valued=("--offset", "--variant", "--codepage", "--mbr"), gnu=False),
              reads=("-l", "-m"))
_BTRFS = Family(OptionSpec.of("fKqVvM", "LdmnsORUrb", long_flags=(
    "--force", "--nodiscard", "--quiet", "--version", "--verbose", "--mixed", "--help", "--shrink"),
    long_valued=("--label", "--data", "--metadata", "--nodesize", "--sectorsize", "--features",
                 "--runtime-features", "--uuid", "--rootdir", "--byte-count", "--checksum", "--subvol"), gnu=False),
    reads=("-r", "--rootdir"))
_EXFAT = Family(OptionSpec.of("fhVvq", "Lbcs", long_flags=("--full-format", "--help", "--version", "--verbose",
                                                         "--quiet", "--pack-bitmap"),
                              long_valued=("--volume-label", "--volume-serial", "--boundary-align", "--cluster-size",
                                           "--sector-size"), gnu=False))
_NTFS = Family(OptionSpec.of("fQqvVFIhn", "LcspHSzaCTUN", long_flags=(
    "--fast", "--quick", "--quiet", "--verbose", "--version", "--force", "--no-indexing", "--help", "--no-action",
    "--enable-compression", "--with-uuid", "--zero-time"),
    long_valued=("--label", "--cluster-size", "--sector-size", "--partition-start", "--heads",
                 "--sectors-per-track", "--mft-zone-multiplier"), gnu=False), dry=("-n", "--no-action"))
_SWAP = Family(OptionSpec.of("cfvVqh", "LUpeos", long_flags=("--check", "--force", "--verbose", "--version",
                                                           "--help", "--quiet", "--file", "--verbose"),
                             long_valued=("--label", "--uuid", "--pagesize", "--endianness", "--offset", "--size",
                                          "--lock"), gnu=False), what="a swap area")

_TYPES = {
    "ext2": _EXT, "ext3": _EXT, "ext4": _EXT, "ext4dev": _EXT, "xfs": _XFS, "vfat": _FAT, "fat": _FAT,
    "msdos": _FAT, "btrfs": _BTRFS, "exfat": _EXFAT, "ntfs": _NTFS,
}
_NAMES = {**{f"mkfs.{t}": f for t, f in _TYPES.items()}, "mke2fs": _EXT, "mkdosfs": _FAT, "mkntfs": _NTFS,
          "mkexfatfs": _EXFAT, "mkswap": _SWAP}


def _format(call: Invocation, family: Family | None, args: tuple[Arg, ...], fstype: str | None = None) \
        -> CommandResult:
    if family is None:
        # A filesystem type without a model: its options are not known (execution.unknown-option);
        # the device is the last operand that is not a size.
        words = [a for a in args if a.known is None or not a.known.startswith("-")]
        devices = [a for a in words if a.known is None or not re.fullmatch(r"\d+[kKmMgGtT]?", a.known)]
        unknown = [f"-t {fstype}"] if fstype is not None else []
        unknown += [a.known for a in args if a.known is not None and a.known.startswith("-")]
        effects = [unmodeled_effect(call.name, unknown)] if unknown else []
        if not devices:
            return _result(call, *effects) if effects else broken(call, "no device specified")
        return _result(call, *effects, _write(call, devices[-1], "a new filesystem"))
    parsed = parse(args, family.spec)
    if parsed.unknown:
        return unmodeled_options(call, parsed.unknown)
    if parsed.has(*_HELP) and not parsed.operands:
        return information(call)
    if not parsed.operands:
        return broken(call, "no device specified")
    device = parsed.operands[0]
    effects = [_read(call, v) for name in family.reads for v in parsed.options.get(name, []) if v is not None]
    if parsed.has(*family.dry):
        return _result(call, *effects, _read(call, device))
    return _result(call, *effects, _write(call, device, family.what))


class Mkfs:
    """``mkfs [-t TYPE] [OPTIONS] DEVICE [SIZE]``: the filesystem TYPE's
    mkfs (ext2 by default); ``mkfs.TYPE``, ``mke2fs``, ``mkswap``."""
    names = frozenset({"mkfs", *_NAMES, "mkfs.f2fs", "mkfs.minix", "mkfs.jfs", "mkfs.reiserfs", "mkfs.cramfs",
                       "mkfs.bfs", "mkfs.udf", "mkfs.hfsplus", "mkfs.nilfs2", "mkfs.erofs", "mkfs.zfs"})

    def run(self, call: Invocation) -> CommandResult:
        if call.name != "mkfs":
            return _format(call, _NAMES.get(call.name), call.args)
        args = list(call.args)
        fstype = "ext2"
        rest: list[Arg] = []
        index = 0
        while index < len(args):
            word = args[index].known
            if word in ("-t", "--type") and index + 1 < len(args):
                if args[index + 1].known is None:
                    # The type is not known: neither are its options.
                    return _result(call, unmodeled_effect(call.name, [f"-t {args[index + 1].describe()}"]),
                                   *[_write(call, a, "a new filesystem") for a in args[-1:]])
                fstype = args[index + 1].known
                index += 2
                continue
            if word is not None and word.startswith("--type="):
                fstype = word.split("=", 1)[1]
            elif word in ("-V", "--verbose"):
                pass
            elif word in ("-h", "--help", "--version"):
                return information(call)
            else:
                rest.append(args[index])
            index += 1
        return _format(call, _TYPES.get(fstype, None), tuple(rest), fstype)


# Partition tables --------------------------------------------------------------------------------

_SGDISK_WRITE_FLAGS = ("-o", "--clear", "-Z", "--zap-all", "-z", "--zap", "-g", "--mbrtogpt", "-e",
                       "--move-second-header", "-G", "--randomize-guids", "-s", "--sort", "-C", "--recompute-chs")
_SGDISK_WRITE_VALUED = ("-n", "--new", "-d", "--delete", "-t", "--typecode", "-c", "--change-name", "-N",
                        "--largest-new", "-A", "--attributes", "-l", "--load-backup", "-r", "--transpose", "-u",
                        "--partition-guid", "-U", "--disk-guid", "-m", "--gpttombr", "-h", "--hybrid", "-j",
                        "--adjust-main-table", "-k", "--move-main-table", "-T", "--transform-bsd",
                        "--move-backup-table")
_SGDISK = OptionSpec(
    frozenset((*_SGDISK_WRITE_FLAGS, "-p", "--print", "-v", "--verify", "-L", "--list-types", "-O", "--print-mbr",
               "-E", "--end-of-largest", "-f", "--first-aligned-in-largest", "-F", "--first-in-largest", "-D",
               "--display-alignment", "-P", "--pretend", "-V", "--version", "-?", "--help", "-I", "--align-end",
               "--usage")),
    frozenset((*_SGDISK_WRITE_VALUED, "-i", "--info", "-b", "--backup", "-R", "--replicate", "-a",
               "--set-alignment")))


class Sgdisk:
    """``sgdisk [OPTIONS] DEVICE``: the changing options rewrite the GPT
    (``--zap-all``, ``--new``, ``--delete``, ``--typecode``...); ``-p``,
    ``-i``, ``-v`` read it; ``-b FILE`` saves it to FILE; ``-R DEVICE``
    copies it onto another drive; ``-P`` only pretends."""
    names = frozenset({"sgdisk"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _SGDISK)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-V", "--version", "-?", "--help", "--usage", "-L", "--list-types") and not parsed.operands:
            return information(call)
        if len(parsed.operands) != 1:
            return broken(call, "a device must be given")
        device = parsed.operands[0]
        effects = [_read(call, device)]
        for value in parsed.options.get("-l", []) + parsed.options.get("--load-backup", []):
            if value is not None:
                effects.append(_read(call, value))
        if parsed.has("-P", "--pretend"):
            return _result(call, *effects)
        for value in parsed.options.get("-b", []) + parsed.options.get("--backup", []):
            if value is not None:
                effects.append(_write(call, value, "a partition table backup"))
        for value in parsed.options.get("-R", []) + parsed.options.get("--replicate", []):
            if value is not None:
                effects.append(_write(call, value, "a partition table"))
        if parsed.has(*_SGDISK_WRITE_FLAGS, *_SGDISK_WRITE_VALUED):
            effects.append(_write(call, device, "a partition table"))
        return _result(call, *effects)


_SFDISK = OptionSpec.of("lsdgJVFrAfqnbuwWXYNOv", "", long_flags=(
    "--list", "--show-size", "--dump", "--show-geometry", "--json", "--verify", "--list-free", "--reorder",
    "--activate", "--force", "--quiet", "--no-act", "--backup", "--no-reread", "--no-tell-kernel", "--delete",
    "--part-type", "--part-uuid", "--part-label", "--part-attrs", "--disk-id", "--relocate", "--append",
    "--move-data", "--help", "--version", "--bytes", "--unit", "-T", "--list-types", "--discard-free"),
    long_valued=("--partno", "--backup-file", "--label", "--label-nested", "--wipe", "--wipe-partitions",
                 "--sector-size", "--output", "--move-use-fsync", "--color", "--lock"), gnu=False)
_SFDISK = OptionSpec(_SFDISK.flags - {"-N", "-O", "-w", "-W", "-X", "-Y", "-o"},
                     _SFDISK.valued | {"-N", "-O", "-w", "-W", "-X", "-Y", "-o"}, False, _SFDISK.optional, False)
_SFDISK_READ = ("-l", "--list", "-s", "--show-size", "-d", "--dump", "-g", "--show-geometry", "-J", "--json",
                "-V", "--verify", "-F", "--list-free", "-T", "--list-types")


class Sfdisk:
    """``sfdisk DEVICE``: writes the partition table its input describes;
    ``-l``, ``-d``, ``-J``, ``-V`` read; ``--delete``, ``-A``, ``-r``,
    ``--relocate`` and ``--part-type|--part-label|--part-uuid|--part-attrs
    DEVICE N VALUE`` change it; ``-n`` changes nothing."""
    names = frozenset({"sfdisk"})

    def run(self, call: Invocation) -> CommandResult:
        parsed = parse(call.args, _SFDISK)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help", "-v", "--version"):
            return information(call)
        attributes = parsed.has("--part-type", "--part-uuid", "--part-label", "--part-attrs", "--disk-id")
        if parsed.has(*_SFDISK_READ) or attributes and len(parsed.operands) <= (1 if parsed.has("--disk-id") else 2):
            reads = [_read(call, a) for a in parsed.operands[:1 if attributes else None]]
            return _result(call, *(reads or [_block_devices()]))
        if not parsed.operands:
            return broken(call, "no disk device specified")
        device = parsed.operands[0]
        if parsed.has("-n", "--no-act"):
            return _result(call, _read(call, device))
        effects = [_read(call, device)]
        for value in parsed.options.get("-O", []) + parsed.options.get("--backup-file", []):
            if value is not None:
                effects.append(_write(call, value, "a partition table backup"))
        return _result(call, *effects, _write(call, device, "a partition table"))


class Gdisk:
    """``gdisk -l DEVICE`` lists the partitions (reads the drive); ``gdisk
    DEVICE``, ``cgdisk DEVICE``, ``cfdisk DEVICE`` open a dialog that may
    rewrite the table: a possible write, as fdisk."""
    names = frozenset({"gdisk", "cgdisk", "cfdisk"})

    def run(self, call: Invocation) -> CommandResult:
        spec = OptionSpec.of("lrzaVhv", "L", long_flags=("--list", "--read-only", "--zero", "--help", "--version"),
                             long_valued=("--color", "--sector-size", "--lock"), gnu=False)
        parsed = parse(call.args, spec)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help", "-V", "--version") or call.name == "gdisk" and parsed.has("-v"):
            return information(call)
        if parsed.has("-l", "--list", "-r", "--read-only"):
            reads = [_read(call, a) for a in parsed.operands]
            return _result(call, *(reads or [_block_devices()]))
        if call.name == "cfdisk" and not parsed.operands:
            return _result(call, _read(call, Text.literal("/dev/sda")),
                           _write(call, Text.literal("/dev/sda"), "a partition table", possible=True))
        if len(parsed.operands) != 1:
            return broken(call, "a device must be given")
        device = parsed.operands[0]
        return _result(call, _read(call, device), _write(call, device, "a partition table", possible=True))


_PARTED_READ = {"print", "p", "help", "quit", "align-check", "unit", "select", "version"}
_PARTED_WRITE = {"mklabel", "mktable", "mkpart", "mkpartfs", "rm", "resizepart", "resize", "name", "set", "toggle",
                 "rescue", "disk_set", "disk_toggle", "type", "move", "cp", "mkfs"}


class Parted:
    """``parted [OPTIONS] [DEVICE [COMMAND...]]``: ``-l`` lists every
    drive; ``print`` reads; ``mklabel``, ``mkpart``, ``rm``, ``resizepart``,
    ``name``, ``set`` write the partition table; without commands the
    dialog may write it (as fdisk)."""
    names = frozenset({"parted"})
    _SPEC = OptionSpec.of("lmsfhvj", "a", long_flags=("--list", "--machine", "--script", "--fix", "--help",
                                                     "--version", "--json", "--pretend-input-tty"),
                          long_valued=("--align",), gnu=False)

    def run(self, call: Invocation) -> CommandResult:
        # parted's commands take negative numbers (mkpart p 1MiB -1s): options end at the device.
        args = list(call.args)
        head: list[Arg] = []
        while args and args[0].known is not None and args[0].known.startswith("-"):
            head.append(args.pop(0))
            if head[-1].known in ("-a", "--align") and args:
                head.append(args.pop(0))
        parsed = parse(tuple(head), self._SPEC)
        if parsed.unknown:
            return unmodeled_options(call, parsed.unknown)
        if parsed.has("-h", "--help", "-v", "--version"):
            return information(call)
        if parsed.has("-l", "--list"):
            return _result(call, _block_devices())
        if not args:
            device = Text.literal("/dev/sda")       # the first drive
            return _result(call, _read(call, device), _write(call, device, "a partition table", possible=True))
        device, commands = args[0], args[1:]
        if not commands:
            return _result(call, _read(call, device), _write(call, device, "a partition table", possible=True))
        words = [c.known for c in commands]
        effects = [_read(call, device)]
        if any(w is None or w in _PARTED_WRITE for w in words):
            effects.append(_write(call, device, "a partition table",
                                  possible=not any(w in _PARTED_WRITE for w in words)))
        elif not any(w in _PARTED_READ for w in words):
            return unmodeled_options(call, [f"parted {words[0]}"])
        return _result(call, *effects)


MODELS = (Mkfs(), Sgdisk(), Sfdisk(), Gdisk(), Parted())
