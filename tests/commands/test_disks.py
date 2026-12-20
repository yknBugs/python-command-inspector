"""Filesystem and partition tools, judged as dd and fdisk: what they write
lands on the device they name (system.drive-write); listing, printing and
dry runs read it (system.drive-read); a dialog may write it."""
import pytest

from command_inspector import Analyzer, MemoryEvidence

WRITE, READ = "system.drive-write", "system.drive-read"


def findings(line):
    return Analyzer(evidence=MemoryEvidence({"/w": None})).analyze_report(line, "/w").findings


def rules(line):
    return sorted({f.rule for f in findings(line)})


def _id(value):
    return value.replace(" ", "_")[:28] if isinstance(value, str) else None


@pytest.mark.parametrize("line, expected", [
    ("mkfs.ext4 /dev/sda1", [WRITE]), ("mkfs.ext4 -F -L data /dev/sda1", [WRITE]), ("mke2fs -t ext4 /dev/sda1", [WRITE]),
    ("mkfs -t ext4 -L data /dev/sdb1", [WRITE]), ("mkfs /dev/sdb1", [WRITE]), ("mkfs --type=xfs /dev/sdb1", [WRITE]),
    ("mkfs.vfat -F 32 /dev/sdc1", [WRITE]), ("mkfs.vfat -n BOOT /dev/sdc1", [WRITE]), ("mkfs.fat -F32 /dev/sdc1", [WRITE]),
    ("mkfs.xfs -f /dev/nvme0n1p2", [WRITE]), ("mkfs.btrfs -L x /dev/sdd", [WRITE]), ("mkfs.exfat /dev/sde1", [WRITE]),
    ("mkfs.ntfs -Q /dev/sde1", [WRITE]), ("mkfs.f2fs /dev/sde1", [WRITE]),
    # A type without a model: its options are not known.
    ("mkfs -t f2fs /dev/sde1", ["execution.unknown-option", WRITE]),
    ("mkfs -t f2fs -l x /dev/sde1", ["execution.unknown-option", WRITE]),
    ("mkfs.f2fs -f /dev/sde1", ["execution.unknown-option", WRITE]),
    ("mkswap /dev/sda2", [WRITE]), ("mkswap -L swap /dev/sda2", [WRITE]),
    ("mke2fs -n /dev/sda1", [READ]), ("mkfs.xfs -N /dev/sda1", [READ]), ("mkfs.ntfs -n /dev/sda1", [READ]),
    ("mkfs.ext4 /w/disk.img", []), ("mkswap /w/swapfile", []),          # image files: the file rules
    ("mkfs.ext4 -d /srv/root /w/disk.img", ["file.read.outside-workspace"]),
    ("mkfs.ext4 -V", []), ("mkfs.ext4", ["execution.broken"]),
], ids=_id)
def test_making_a_filesystem_writes_the_device(line, expected):
    assert rules(line) == expected


@pytest.mark.parametrize("line, expected", [
    ("sgdisk --zap-all /dev/sda", [READ, WRITE]), ("sgdisk -Z /dev/sda", [READ, WRITE]),
    ("sgdisk -o /dev/sda", [READ, WRITE]), ("sgdisk -n 1:0:+512M -t 1:ef00 /dev/sda", [READ, WRITE]),
    ("sgdisk --new=2:0:0 /dev/sda", [READ, WRITE]), ("sgdisk -d 2 /dev/sda", [READ, WRITE]),
    ("sgdisk -p /dev/sda", [READ]), ("sgdisk -v /dev/sda", [READ]), ("sgdisk -P -Z /dev/sda", [READ]),
    ("sgdisk -b /w/gpt.bak /dev/sda", [READ]), ("sgdisk -R /dev/sdb /dev/sda", [READ, WRITE]),
    ("gdisk /dev/sda", [READ, WRITE]), ("gdisk -l /dev/sda", [READ]), ("cgdisk /dev/sda", [READ, WRITE]),
    ("cfdisk /dev/sda", [READ, WRITE]),
    ("parted -l", ["system.read"]), ("parted /dev/sda print", [READ]), ("parted /dev/sda", [READ, WRITE]),
    ("parted -s /dev/sda mklabel gpt mkpart primary ext4 1MiB 100%", [READ, WRITE]),
    ("parted /dev/sda rm 1", [READ, WRITE]), ("parted /dev/sda unit s print", [READ]),
    ('echo ",,L" | sfdisk /dev/sda', [READ, WRITE]), ("sfdisk /dev/sda <<< ',,L'", [READ, WRITE]),
    ("sfdisk -l /dev/sda", [READ]), ("sfdisk -l", ["system.read"]), ("sfdisk -d /dev/sda > /w/t", [READ]),
    ("sfdisk --delete /dev/sda 2", [READ, WRITE]), ("sfdisk -n /dev/sda", [READ]),
    ("sfdisk --part-type /dev/sda 1", [READ]), ("sfdisk --part-type /dev/sda 1 83", [READ, WRITE]),
], ids=_id)
def test_partition_tools(line, expected):
    assert rules(line) == expected


def test_a_dialog_may_write_the_table():
    write = next(f for f in findings("gdisk /dev/sda") if f.rule == WRITE)
    assert write.data["possible"]
    write = next(f for f in findings("sgdisk -Z /dev/sda") if f.rule == WRITE)
    assert not write.data.get("possible")


@pytest.mark.parametrize("line", ["mkfs.ext4 --frob /dev/sda1", "sgdisk --frob /dev/sda", "parted /dev/sda frob",
                                  "sfdisk --frob /dev/sda", "mkswap --frob /dev/sda2"], ids=_id)
def test_forms_not_modeled_are_unknown_options(line):
    assert "execution.unknown-option" in rules(line)
