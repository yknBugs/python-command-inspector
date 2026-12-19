"""reboot, poweroff, halt, shutdown, Restart-Computer, Stop-Computer, umount
and dd: system.power-change, system.umount, system.drive-read and
system.drive-write."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.effects import Action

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
