"""File attributes, ACLs, ownership and SELinux labels (chattr, setfacl,
restorecon, takeown, icacls, cacls, attrib) are metadata writes; showing
them (lsattr, getfacl, icacls FILE) is a listing; SELinux policy changes
(semanage, setsebool, setenforce) are system.security-policy-change."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle


def found(line, shell="bash"):
    windows = shell != "bash"
    evidence = MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS) if windows else MemoryEvidence({"/w": None})
    cwd = "C:\\w" if windows else "/w"
    report = Analyzer(evidence=evidence).analyze_report(line, cwd, shell=shell, workspace_root=cwd)
    return sorted({(f.rule, f.level.name) for f in report.findings})


def effects(line, shell="bash"):
    cwd = "C:\\w" if shell != "bash" else "/w"
    evidence = MemoryEvidence({}, style=PathStyle.WINDOWS) if shell != "bash" else MemoryEvidence({})
    trace = Analyzer(evidence=evidence).trace(line, cwd, shell=shell)
    return [(e.action.value, e.target.describe(), e.recursive) for e in trace.effects
            if e.action.value in ("change_metadata", "list", "read", "write")]


SENSITIVE = [("file.write.outside-workspace", "MEDIUM"), ("file.write.sensitive", "HIGH")]
CRITICAL_TREE = [("file.write.critical", "HIGH"), *SENSITIVE]


@pytest.mark.parametrize("line, shell, expected", [
    ("chattr +i /etc/passwd", "bash", SENSITIVE),
    ("chattr -R -i /etc", "bash", CRITICAL_TREE),                  # -i is a mode, -R an option
    ("setfacl -m u:bob:rwx /etc/shadow", "bash", SENSITIVE),
    ("setfacl -R -b /etc", "bash", CRITICAL_TREE),
    ("restorecon -Rv /etc", "bash", CRITICAL_TREE),
    (r"takeown /f C:\Windows\System32 /r /d y", "cmd", CRITICAL_TREE),
    (r"icacls C:\Windows\System32 /grant Everyone:F /t", "cmd", CRITICAL_TREE),
    (r"icacls C:\Windows /setowner bob", "pwsh", [("file.write.critical", "HIGH"),
                                                  ("file.write.outside-workspace", "MEDIUM")]),
    (r"cacls C:\Windows\x /E /G Everyone:F", "cmd", SENSITIVE),
    (r"attrib +h +s C:\Windows\x", "cmd", SENSITIVE),
])
def test_attribute_acl_and_label_changes_are_writes(line, shell, expected):
    assert found(line, shell) == expected


@pytest.mark.parametrize("line, shell", [
    ("chattr -i a", "bash"), ("chattr =ai a", "bash"), ("setfacl -m u:bob:r a", "bash"),
    ("restorecon -R .", "bash"), (r"icacls a.txt /reset", "cmd"), (r"attrib -r a.txt", "cmd"),
])
def test_changes_inside_the_workspace_report_nothing(line, shell):
    assert found(line, shell) == []


@pytest.mark.parametrize("line, shell", [
    ("lsattr /etc", "bash"), ("getfacl -R /etc", "bash"), ("restorecon -n -R /etc", "bash"),
    ("setfacl --test -m u:bob:r /etc/x", "bash"), (r"icacls C:\Windows", "cmd"), (r"cacls C:\Windows\x", "cmd"),
    (r"attrib C:\Windows", "cmd"),
])
def test_showing_them_is_a_listing(line, shell):
    assert found(line, shell) == [("file.list.outside-workspace", "LOW")]


@pytest.mark.parametrize("line, shell", [
    ("setfacl --restore=acl.txt", "bash"), ("restorecon -f list.txt", "bash"),
])
def test_files_named_in_a_file_are_unresolved(line, shell):
    assert ("file.write.unresolved", "MEDIUM") in found(line, shell)


def test_icacls_save_and_restore():
    assert effects(r"icacls C:\Windows /save C:\w\acl.txt /t", "cmd") == [
        ("list", "C:\\Windows", True), ("write", "C:\\w\\acl.txt", False)]
    assert ("file.write.critical", "HIGH") in found(r"icacls C:\ /restore C:\w\acl.txt", "cmd")


@pytest.mark.parametrize("line", [
    "semanage fcontext -a -t httpd_sys_content_t '/srv(/.*)?'", "semanage port -a -t http_port_t -p tcp 8081",
    "semanage permissive -a httpd_t", "setsebool -P httpd_can_network_connect 1", "setenforce 0",
])
def test_selinux_policy_changes(line):
    assert found(line) == [("system.security-policy-change", "HIGH")]


@pytest.mark.parametrize("line", ["semanage fcontext -l", "semanage boolean -l", "semanage export", "semanage -h"])
def test_selinux_policy_listings_report_nothing(line):
    assert found(line) == []


@pytest.mark.parametrize("line, shell, rule", [
    ("chattr a", "bash", "execution.broken"), ("setfacl a", "bash", "execution.broken"),
    ("getfacl", "bash", "execution.broken"), (r"takeown /r", "cmd", "execution.broken"),
    ("setenforce", "bash", "execution.broken"), ("semanage frob", "bash", "execution.unknown-option"),
    ("chattr --frob +i a", "bash", "execution.unknown-option"),
])
def test_incomplete_or_unknown(line, shell, rule):
    assert rule in {r for r, _ in found(line, shell)}
