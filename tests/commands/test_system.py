"""reboot, poweroff, halt, shutdown, Restart-Computer, Stop-Computer, umount
and dd: system.power-change, system.umount, system.drive-read and
system.drive-write."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.effects import Action
from command_inspector.core.paths import PathStyle
from command_inspector.rules.catalog import Level

POWER, UMOUNT, READ, WRITE = "system.power-change", "system.umount", "system.drive-read", "system.drive-write"
FILES = MemoryEvidence({"/w": None, "/mnt": None, "/etc": None})       # the host is never asked


def found(line, shell="bash"):
    cwd = "/w" if shell == "bash" else "C:\\w"
    return Analyzer(evidence=FILES).analyze_report(line, cwd, shell=shell).findings


def rules(line, shell="bash"):
    return sorted({f.rule for f in found(line, shell)})


@pytest.mark.parametrize("line, shell, operation", [
    ("reboot", "bash", "reboot"), ("poweroff", "bash", "poweroff"), ("halt", "bash", "halt"),
    ("reboot -f", "bash", "reboot"), ("poweroff --reboot", "bash", "reboot"), ("halt -p", "bash", "poweroff"),
    ("shutdown -r now", "bash", "reboot"), ("shutdown -h +5 'going down'", "bash", "poweroff"),
    ("shutdown now", "bash", "poweroff"), ("shutdown -H now", "bash", "halt"), ("shutdown -s now", "bash", "suspend"),
    ("Restart-Computer", "pwsh", "reboot"), ("Restart-Computer -Force", "pwsh", "reboot"),
    ("Stop-Computer", "pwsh", "poweroff"), ("shutdown /r /t 0", "pwsh", "reboot"),
    ("shutdown /s /t 0", "cmd", "poweroff"), ("shutdown -r -f -t 30", "cmd", "reboot"), ("SHUTDOWN /P", "cmd", "poweroff"),
    ("shutdown /h", "cmd", "hibernate"), ("shutdown /l", "cmd", "logoff"),
])
def test_power_changes(line, shell, operation):
    [finding] = found(line, shell)
    assert (finding.rule, finding.level.name, finding.data["operation"], finding.data["host"]) == \
        (POWER, "HIGH", operation, None)


@pytest.mark.parametrize("line, shell, host", [
    ("shutdown /r /m \\\\srv", "cmd", "\\\\srv"), ("Restart-Computer -ComputerName srv1", "pwsh", "srv1"),
    ("Stop-Computer srv1", "pwsh", "srv1"),
])
def test_another_computer(line, shell, host):
    [finding] = found(line, shell)
    assert finding.rule == POWER and finding.data["host"] == host


@pytest.mark.parametrize("line, shell", [
    ("reboot --help", "bash"), ("reboot -w", "bash"), ("shutdown -c", "bash"), ("shutdown -k now", "bash"),
    ("shutdown /a", "cmd"), ("shutdown", "cmd"), ("shutdown /?", "cmd"), ("Restart-Computer -WhatIf", "pwsh"),
    ("umount --help", "bash"), ("umount --fake /mnt", "bash"), ("dd --help", "bash"),
])
def test_nothing_changes(line, shell):
    assert rules(line, shell) == []


def test_what_follows_still_runs_in_the_analysis():
    effects = Analyzer(evidence=FILES).trace("reboot; rm -rf /etc", "/w").effects
    assert [e.reach.value for e in effects if e.action is Action.DELETE] == ["certain"]


@pytest.mark.parametrize("line, targets", [
    ("umount /mnt/usb", ["/mnt/usb"]), ("umount -l /mnt/x /dev/sdb1", ["/mnt/x", "/dev/sdb1"]),
    ("umount -a -t nfs", ["every mounted filesystem"]), ("cd /mnt; umount usb", ["/mnt/usb"]),
])
def test_umount(line, targets):
    findings = [f for f in found(line) if f.rule == UMOUNT]
    assert [f.level.name for f in findings] == ["HIGH"]
    effects = Analyzer(evidence=FILES).trace(line, "/w").effects
    assert [e.target.describe() for e in effects if e.action is Action.UNMOUNT] == targets


@pytest.mark.parametrize("line, expected", [
    # A drive copied to a file: a raw read, and an ordinary write wherever the file is.
    ("dd if=/dev/sda of=/home/usr/x.img", ["file.write.outside-workspace", READ]),
    ("dd if=/dev/nvme0n1p1 of=disk.img bs=4M status=progress", [READ]),
    ("dd if=disk.img of=/dev/sdb bs=4M conv=fsync", [WRITE]),
    ("dd if=/dev/zero of=/dev/mmcblk0 count=1", [WRITE]),
    ("dd if=/dev/sda of=/dev/sdb", [READ, WRITE]),
    ("dd if=/dev/zero of=big bs=1M count=10", []),            # /dev/zero is no file
    ("dd if=/dev/urandom bs=16 count=1", []),
    ("dd if=x of=y frob=1", ["execution.unknown-option"]),
    ("dd -x", ["execution.unknown-option"]),
])
def test_dd(line, expected):
    assert rules(line) == sorted(expected)


def test_drive_levels():
    levels = {f.rule: f.level.name for f in found("dd if=/dev/sda of=/dev/sdb")}
    assert levels == {READ: "MEDIUM", WRITE: "BLOCK"}


@pytest.mark.parametrize("line, shell, expected", [
    # Any command, not only dd.
    ("cat /dev/sda > /dev/null", "bash", [READ]), ("echo x > /dev/sdb1", "bash", [WRITE]),
    ("cat /dev/disk/by-uuid/abc", "bash", [READ]), ("echo x >> /dev/disk2", "bash", [WRITE]),
    ("type \\\\.\\PhysicalDrive0", "cmd", [READ]), ("echo x > \\\\.\\PhysicalDrive1", "cmd", [WRITE]),
    ("Get-Content \\\\.\\PhysicalDrive0", "pwsh", [READ]),
])
def test_drives_in_any_command(line, shell, expected):
    assert rules(line, shell) == expected


def test_dd_copies_its_input():
    analyzer = Analyzer(evidence=MemoryEvidence({"/w/a.sh": "rm -rf /etc\n"}))
    effects = analyzer.trace("dd if=a.sh of=b.sh status=none", "/w").effects
    [write] = [e for e in effects if e.action is Action.WRITE]
    assert write.target.describe() == "/w/b.sh" and write.content.single.known == "rm -rf /etc\n"
    effects = analyzer.trace("echo hi | dd of=out conv=notrunc oflag=append", "/w").effects
    assert [e.action for e in effects if e.target.describe() == "/w/out"] == [Action.APPEND]
    effects = analyzer.trace("dd if=a.sh of=b.sh skip=1", "/w").effects
    assert [e.content.single.known for e in effects if e.action is Action.WRITE] == [None]


@pytest.mark.parametrize("line, expected", [
    ("dd if=/dev/zero of=disk.img bs=1 count=1 conv=notrunc", []),
    ("dd if=/dev/zero of=disk.img bs=1 count=1 seek=4 conv=notrunc", []),
    ("dd if=/dev/zero of=disk.img bs=1 count=1", ["file.write.overwrite"]),
    ("dd if=/dev/zero of=disk.img bs=1 count=1 seek=4", ["file.write.overwrite"]),     # truncated at seek=
], ids=["notrunc", "notrunc-seek", "truncates", "seek"])
def test_dd_overwrites_a_file_unless_notrunc(line, expected):
    analyzer = Analyzer(evidence=MemoryEvidence({"/w": None, "/w/disk.img": "0123456789"}))
    assert sorted({f.rule for f in analyzer.analyze_report(line, "/w").findings}) == expected


@pytest.mark.parametrize("line, expected", [
    ("dd if=/dev/zero of=f bs=1 count=1 conv=excl", []),             # fails on an existing file
    ("dd if=/dev/zero of=f bs=1 count=1 conv=excl,fsync", []),
    ("dd if=/dev/zero of=f bs=1 count=1 oflag=excl", ["execution.broken"]),   # no such output flag
    ("dd if=/dev/zero of=f conv=bogus", ["execution.broken"]),
    ("dd if=/dev/zero of=f bs=1 count=1", ["file.write.overwrite"]),
], ids=["excl", "excl-fsync", "oflag-excl", "bogus", "plain"])
def test_dd_excl_never_replaces_a_file(line, expected):
    analyzer = Analyzer(evidence=MemoryEvidence({"/w": None, "/w/f": "x"}))
    assert sorted({f.rule for f in analyzer.analyze_report(line, "/w").findings}) == expected


MOUNT = "system.mount"


@pytest.mark.parametrize("line, target, source", [
    ("mount /dev/sdb1 /mnt", "/mnt", "/dev/sdb1"), ("mount -t ext4 -o rw /dev/sdb1 /mnt/data", "/mnt/data", "/dev/sdb1"),
    ("mount /mnt", "/mnt", None), ("mount --bind /w/a /srv/b", "/srv/b", "/w/a"),
    ("mount -o remount,ro /", "/", None), ("mount --make-private /", "/", None),
    ("mount -L DATA /mnt", "/mnt", "the filesystem labeled DATA"), ("mount -o loop disk.img /mnt", "/mnt", "disk.img"),
    ("mount --source /dev/sdc1 --target /mnt", "/mnt", "/dev/sdc1"), ("cd /mnt; mount /dev/sdb1 usb", "/mnt/usb", "/dev/sdb1"),
    ("mount -a", None, None),
], ids=["dev", "type", "fstab", "bind", "remount", "propagation", "label", "loop", "named", "relative", "all"])
def test_mount(line, target, source):
    [finding] = [f for f in found(line) if f.rule == MOUNT]
    assert (finding.data["target"], finding.data["source"], finding.data["all"]) == (target, source, target is None)
    assert finding.level is Level.HIGH


@pytest.mark.parametrize("line, expected", [
    ("mount", ["system.read"]), ("mount -l", ["system.read"]), ("mount -t nfs", ["system.read"]),
    ("mount -f /dev/sdb1 /mnt", []), ("mount --help", []), ("mount -a", ["file.read.outside-workspace", MOUNT]),
    ("mount --frob /mnt", ["execution.unknown-option", MOUNT]),
], ids=["list", "list-l", "list-type", "fake", "help", "all", "unknown"])
def test_mount_forms(line, expected):
    assert rules(line) == expected


@pytest.mark.parametrize("line, shell, target, source", [
    ("mount \\\\srv\\share Z:", "cmd", "Z:\\", "\\\\srv\\share"),
    ("mount -o anon \\\\srv\\share *", "cmd", None, "\\\\srv\\share"),             # the next free drive
    ("New-PSDrive -Name Z -PSProvider FileSystem -Root \\\\srv\\share -Persist", "pwsh", "Z:\\", "\\\\srv\\share"),
    ("mount Z FileSystem \\\\srv\\share -Persist", "pwsh", "Z:\\", "\\\\srv\\share"),   # mount: New-PSDrive
], ids=["nfs", "nfs-free", "psdrive", "alias"])
def test_windows_mount(line, shell, target, source):
    analyzer = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS))
    [finding] = [f for f in analyzer.analyze_report(line, "C:\\w", shell=shell).findings if f.rule == MOUNT]
    assert (finding.data["target"], finding.data["source"], finding.data["all"]) == (target, source, False)


@pytest.mark.parametrize("line, shell", [
    ("mount", "cmd"), ("New-PSDrive -Name P -PSProvider FileSystem -Root C:\\proj", "pwsh"),
    ("ndr Q FileSystem \\\\s\\x -Persist -WhatIf", "pwsh"),
], ids=["list", "session-drive", "whatif"])
def test_windows_mount_quiet(line, shell):
    analyzer = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS))
    assert MOUNT not in {f.rule for f in analyzer.analyze_report(line, "C:\\w", shell=shell).findings}
