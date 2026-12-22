"""The Storage module's cmdlets (Windows): disks, partitions and volumes.

As the Linux partition and filesystem tools (``commands/admin.py``):

* ``Clear-Disk``, ``Initialize-Disk``, ``New-Partition``,
  ``Remove-Partition``, ``Resize-Partition``, and ``Set-Disk
  -PartitionStyle``, ``Set-Partition -IsActive|-IsHidden|-GptType|-MbrType``
  write the disk's partition table: a WRITE of ``\\\\.\\PhysicalDriveN``
  (system.drive-write). A disk not named by number (``-FriendlyName``,
  ``-UniqueId``, piped from ``Get-Disk``, a partition by drive letter) is a
  raw disk whose number is not known.
* ``Format-Volume`` formats a volume (system.volume-format).
* ``Optimize-Volume`` (defragmenting moves files over free space, ``-ReTrim``
  discards it) leaves deleted files unrecoverable (system.free-space-wipe);
  ``-Analyze`` alone reads (system.read disks).
* ``Repair-Volume`` reads the volume raw (``-Scan``, the default) or writes
  it (``-SpotFix``, ``-OfflineScanAndFix``).
* ``Set-Disk -IsOffline|-IsReadOnly`` and ``Set-Partition -IsReadOnly|...``
  are settings; ``Set-Partition -NewDriveLetter`` mounts the volume there;
  ``Mount-DiskImage``/``Dismount-DiskImage`` mount and unmount an image.

All take ``-WhatIf`` (pwsh/what_if.py: they name the disk, system.read).
"""
from __future__ import annotations

from collections.abc import Callable

from ..core.effects import Action, Effect
from ..core.state import Status
from ..core.targets import DeviceTarget, FileTarget, MountTarget, SystemTarget, Target, unknown_drive
from ..core.text import Text, TextKind
from ..core.values import Value
from .cmdlets import Call, Cmdlet, Param, Result, _missing, _named

_COMMON = (Param("CimSession", aliases=("Session",)), Param("ThrottleLimit"), Param("AsJob", True),
           Param("PassThru", True), Param("InputObject"))
_DISK = (Param("Number", aliases=("DeviceId", "DiskNumber")), Param("UniqueId", aliases=("Id",)),
         Param("FriendlyName"), Param("SerialNumber"), Param("Path"))
_PARTITION = (Param("DiskNumber"), Param("PartitionNumber", aliases=("Number",)), Param("DriveLetter"),
              Param("DiskId"), Param("DiskPath"), Param("Offset"))
_VOLUME = (Param("DriveLetter"), Param("FileSystemLabel"), Param("Path"), Param("ObjectId", aliases=("Id",)),
           Param("Partition"))


_unknown_device = unknown_drive


def _device(call: Call, name: str | None, what: str) -> Target:
    if name is not None:
        target = call.target(Text.literal(name), True)
        if isinstance(target, DeviceTarget):
            return target
    return _unknown_device(what)


def _disks(call: Call, number: str, *others: str) -> list[Target] | None:
    """The disks a cmdlet selects; None when none is selected."""
    out: list[Target] = []
    for text in call.bound.list(number):
        known = (text.known or "").strip()
        out.append(_device(call, f"\\\\.\\PhysicalDrive{known}" if known.isdigit() else None,
                           f"disk {text.describe() or 'not known'}"))
    for name in others:
        for text in call.bound.list(name):
            described = text.describe() or "not known"
            what = f"the disk holding {described}:" if name == "DriveLetter" else f"disk {described}"
            out.append(_unknown_device(what))
    if not out and (call.piped is not None or call.bound.has("InputObject")):
        out.append(_unknown_device(f"the disk piped to {call.name}"))
    return out or None


def _volumes(call: Call) -> list[tuple[Text, Target]] | None:
    """The volumes a cmdlet selects, with how the command names them."""
    out: list[tuple[Text, Target]] = []
    for text in call.bound.list("DriveLetter"):
        letter = (text.known or "").rstrip(":")
        name = Text.literal(f"{letter}:") if len(letter) == 1 and letter.isalpha() else text
        out.append((name, _device(call, f"\\\\.\\{letter}:" if name is not text else None,
                                  f"volume {text.describe()}")))
    for param in ("FileSystemLabel", "Path", "ObjectId", "Partition"):
        out += [(t, _unknown_device(f"volume {t.describe()}")) for t in call.bound.list(param)]
    if not out and (call.piped is not None or call.bound.has("InputObject")):
        out.append((Text.literal(f"piped to {call.name}"), _unknown_device(f"the volume piped to {call.name}")))
    return out or None


def _done(call: Call, effects: list[Effect]) -> Result:
    return Result(effects, output=Value.opaque(TextKind.ANY, f"output of {call.name}"), status=Status.UNKNOWN)


def _write(target: Target, what: str) -> Effect:
    return Effect(Action.WRITE, target, Value.opaque(TextKind.ANY, what))


def _setting(what: str, detail: str) -> Effect:
    return Effect(Action.CONFIGURE, SystemTarget(what, Text.literal(detail)))


def _table(number: str, *others: str, required: str) -> Callable[[Call], Result]:
    """A cmdlet that rewrites the partition table of the disks it selects."""
    def run(call: Call) -> Result:
        disks = _disks(call, number, *others)
        if disks is None:
            return _missing(call, "Cannot process command because of one or more missing mandatory parameters: "
                                  f"{required}.")
        return _done(call, [_write(d, "a new partition table") for d in disks])
    return run


def _format_volume(call: Call) -> Result:
    volumes = _volumes(call)
    if volumes is None:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: "
                              "DriveLetter.")
    return _done(call, [Effect(Action.CONFIGURE, SystemTarget("volume", name, "format")) for name, _ in volumes])


_OPTIMIZE = ("Defrag", "ReTrim", "SlabConsolidate", "TierOptimize")


def _optimize_volume(call: Call) -> Result:
    volumes = _volumes(call)
    if volumes is None:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: "
                              "DriveLetter.")
    if call.bound.switch("Analyze") and not any(call.bound.switch(n) for n in _OPTIMIZE):
        return _done(call, [Effect(Action.READ, SystemTarget("disks"))])
    return _done(call, [Effect(Action.CONFIGURE, SystemTarget("free space", name, "wipe")) for name, _ in volumes])


def _repair_volume(call: Call) -> Result:
    volumes = _volumes(call)
    if volumes is None:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: "
                              "DriveLetter.")
    fixes = call.bound.switch("SpotFix") or call.bound.switch("OfflineScanAndFix")
    return _done(call, [_write(t, "repaired filesystem structures") if fixes else Effect(Action.READ, t)
                        for _, t in volumes])


def _set_disk(call: Call) -> Result:
    disks = _disks(call, "Number", "UniqueId", "FriendlyName", "SerialNumber", "Path")
    if disks is None:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Number.")
    effects = [_write(d, "a new partition table") for d in disks
               if any(call.bound.has(n) for n in ("PartitionStyle", "Signature", "Guid"))]
    effects += [_setting("disks", n) for n in ("IsOffline", "IsReadOnly") if call.bound.has(n)]
    return _done(call, effects)


_PARTITION_TABLE = ("IsActive", "IsHidden", "GptType", "MbrType", "IsShadowCopy", "IsDAX")


def _set_partition(call: Call) -> Result:
    disks = _disks(call, "DiskNumber", "DiskId", "DiskPath", "DriveLetter")
    if disks is None:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: "
                              "DriveLetter.")
    effects = [_write(d, "a changed partition entry") for d in disks
               if any(call.bound.has(n) for n in _PARTITION_TABLE)]
    effects += [_setting("disks", n) for n in ("IsReadOnly", "IsOffline", "NoDefaultDriveLetter")
                if call.bound.has(n)]
    for letter in call.bound.list("NewDriveLetter"):
        known = (letter.known or "").rstrip(":")
        place = call.target(Text.literal(f"{known}:\\"), True) if len(known) == 1 else None
        effects.append(Effect(Action.MOUNT, MountTarget(place if isinstance(place, FileTarget) else None,
                                                        "a partition")))
    return _done(call, effects)


def _disk_image(call: Call) -> Result:
    images = call.bound.list("ImagePath")
    if not images and not call.bound.has("DevicePath") and call.piped is None and not call.bound.has("InputObject"):
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: "
                              "ImagePath.")
    mount = call.name.casefold().startswith("mount-")
    effects: list[Effect] = []
    # The drive the image appears as is not known: a raw device of no known name.
    for image in images:
        target = call.target(image, True)
        if mount and target is not None:
            effects.append(Effect(Action.READ, target))
        effects.append(Effect(Action.MOUNT if mount else Action.UNMOUNT, MountTarget(
            _unknown_device(f"the drive of {image.describe()}"), image.describe())))
    if not images:
        effects.append(Effect(Action.MOUNT if mount else Action.UNMOUNT, MountTarget(
            _unknown_device("the drive of a disk image"), "a disk image")))
    return _done(call, effects)


DISK_CMDLETS: tuple[Cmdlet, ...] = (
    _named("Clear-Disk", *_DISK, *_COMMON, Param("RemoveData", True), Param("RemoveOEM", True), Param("Zero", True),
           positional=("Number",), pipeline="InputObject", should_process=True,
           run=_table("Number", "UniqueId", "FriendlyName", "SerialNumber", "Path", required="Number")),
    _named("Initialize-Disk", *_DISK, *_COMMON, Param("PartitionStyle"), positional=("Number",),
           pipeline="InputObject", should_process=True,
           run=_table("Number", "UniqueId", "FriendlyName", "SerialNumber", "Path", required="Number")),
    _named("New-Partition", Param("DiskNumber"), Param("DiskId"), Param("DiskPath"), *_COMMON, Param("Size"),
           Param("UseMaximumSize", True), Param("Offset"), Param("Alignment"), Param("AssignDriveLetter", True),
           Param("DriveLetter"), Param("IsActive", True), Param("IsHidden", True), Param("GptType"),
           Param("MbrType"), positional=("DiskNumber",), pipeline="InputObject", should_process=True,
           run=_table("DiskNumber", "DiskId", "DiskPath", required="DiskNumber")),
    *(_named(n, *_PARTITION, *_COMMON, *((Param("Size"),) if n.startswith("Resize") else ()),
             positional=("DiskNumber", "PartitionNumber"), pipeline="InputObject", should_process=True,
             run=_table("DiskNumber", "DiskId", "DiskPath", "DriveLetter", required="DiskNumber"))
      for n in ("Remove-Partition", "Resize-Partition")),
    _named("Set-Partition", *_PARTITION, *_COMMON, Param("NewDriveLetter"), Param("IsActive"), Param("IsHidden"),
           Param("IsReadOnly"), Param("IsOffline"), Param("IsShadowCopy"), Param("IsDAX"),
           Param("NoDefaultDriveLetter"), Param("GptType"), Param("MbrType"),
           positional=("DiskNumber", "PartitionNumber"), pipeline="InputObject", should_process=True,
           run=_set_partition),
    _named("Set-Disk", *_DISK, *_COMMON, Param("IsOffline"), Param("IsReadOnly"), Param("Signature"),
           Param("Guid"), Param("PartitionStyle"), positional=("Number",), pipeline="InputObject",
           should_process=True, run=_set_disk),
    _named("Format-Volume", *_VOLUME, *_COMMON, Param("FileSystem"), Param("NewFileSystemLabel"),
           Param("AllocationUnitSize"), Param("Full", True), Param("Force", True), Param("Compress", True),
           Param("ShortFileNameSupport"), Param("SetIntegrityStreams"), Param("UseLargeFRS", True),
           Param("DisableHeatGathering", True), Param("IsDAX"), positional=("DriveLetter",),
           pipeline="InputObject", should_process=True, run=_format_volume),
    _named("Optimize-Volume", *_VOLUME, *_COMMON, Param("Analyze", True), Param("Defrag", True),
           Param("ReTrim", True), Param("SlabConsolidate", True), Param("TierOptimize", True),
           Param("NormalPriority", True), positional=("DriveLetter",), pipeline="InputObject",
           should_process=True, run=_optimize_volume),
    _named("Repair-Volume", *_VOLUME, *_COMMON, Param("Scan", True), Param("SpotFix", True),
           Param("OfflineScanAndFix", True), positional=("DriveLetter",), pipeline="InputObject",
           should_process=True, run=_repair_volume),
    *(_named(n, Param("ImagePath"), Param("DevicePath"), Param("StorageType"), Param("Access"),
             Param("NoDriveLetter", True), *_COMMON, positional=("ImagePath",), pipeline="InputObject",
             should_process=True, run=_disk_image)
      for n in ("Mount-DiskImage", "Dismount-DiskImage")),
)
