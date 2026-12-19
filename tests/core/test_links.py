"""Links a command makes (ln, mklink, New-Item -ItemType SymbolicLink):
paths under the link name paths under what it points to, and reading,
writing or changing the link itself reaches its target; deleting or
replacing the link acts on the link."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle

POSIX = {"/work": None, "/work/sub": None, "/etc": None, "/etc/shadow": "root:x:1"}
WINDOWS = {"C:\\w": None, "C:\\Windows": None, "C:\\Windows\\System32": None}


def trace(line, shell="bash"):
    if shell == "bash":
        return Analyzer(evidence=MemoryEvidence(POSIX)).trace(line, "/work")
    return Analyzer(evidence=MemoryEvidence(WINDOWS, style=PathStyle.WINDOWS)).trace(line, "C:\\w", shell=shell)


def changes(line, shell="bash"):
    return [e.describe() for e in trace(line, shell).effects
            if e.action.value in ("create", "write", "append", "delete", "read", "list")]


@pytest.mark.parametrize("line, shell, expected", [
    ("ln -s /etc e; echo x > e/passwd", "bash", ["create /work/e -> /etc", "write /etc/passwd <- 'x\\n'"]),
    ("ln -s ../../etc sub/up; rm -rf sub/up/ssh", "bash", ["create /work/sub/up -> /etc", "delete /etc/ssh (recursive)"]),
    ("ln -s /etc e; ln -s e e2; echo > e2/x", "bash",
     ["create /work/e -> /etc", "create /work/e2 -> /work/e", "write /etc/x <- '\\n'"]),
    (r"mklink /J l C:\Windows & echo x > l\System32\drivers\etc\hosts", "cmd",
     ["create C:\\w\\l -> C:\\Windows", "write C:\\Windows\\System32\\drivers\\etc\\hosts <- 'x \\n'"]),
    (r"mklink /D d C:\Windows & del /s /q d\System32", "cmd",
     ["create C:\\w\\d -> C:\\Windows", "delete C:\\Windows\\System32 (recursive)"]),
    (r"New-Item -ItemType Junction -Path l -Target C:\Windows; Set-Content l\System32\x.ini x", "pwsh",
     ["create C:\\w\\l -> C:\\Windows", "write C:\\Windows\\System32\\x.ini <- 'x'"]),
    (r"ni -Type SymbolicLink l -Value C:\Windows; Remove-Item -Recurse l\System32", "pwsh",
     ["create C:\\w\\l -> C:\\Windows", "delete C:\\Windows\\System32 (recursive)"]),
])
def test_paths_under_a_link_are_under_its_target(line, shell, expected):
    assert changes(line, shell) == expected


@pytest.mark.parametrize("line, shell, expected", [
    ("ln -s /etc/passwd p; echo x >> p", "bash", ["create /work/p -> /etc/passwd", "append /etc/passwd <- 'x\\n'"]),
    ("ln /etc/passwd hard; echo x > hard", "bash", ["create /work/hard -> /etc/passwd", "write /etc/passwd <- 'x\\n'"]),
    (r"mklink h C:\Windows\win.ini & echo x >> h", "cmd",
     ["create C:\\w\\h -> C:\\Windows\\win.ini", "append C:\\Windows\\win.ini <- 'x \\n'"]),
    (r"New-Item -ItemType HardLink h -Target C:\Windows\win.ini; Add-Content h x", "pwsh",
     ["create C:\\w\\h -> C:\\Windows\\win.ini", "append C:\\Windows\\win.ini <- 'x'"]),
])
def test_writing_the_link_writes_its_target(line, shell, expected):
    assert changes(line, shell) == expected


@pytest.mark.parametrize("line, shell, expected", [
    ("ln -s /etc e; rm e", "bash", ["create /work/e -> /etc", "delete /work/e"]),
    (r"mklink /J l C:\Windows & rd l", "cmd", ["create C:\\w\\l -> C:\\Windows", "delete C:\\w\\l"]),
    (r"New-Item -ItemType SymbolicLink l -Target C:\Windows; Remove-Item l", "pwsh",
     ["create C:\\w\\l -> C:\\Windows", "delete C:\\w\\l"]),
    ("ln -s /etc e; rm e; echo x > e/passwd", "bash",
     ["create /work/e -> /etc", "delete /work/e", "write /work/e/passwd <- 'x\\n'"]),
])
def test_deleting_a_link_deletes_the_link_only(line, shell, expected):
    assert changes(line, shell) == expected


def test_reading_through_a_link_reads_the_target_content():
    direct = trace("cat /etc/shadow").effects[-1].content
    linked = trace("ln -s /etc/shadow s; cat s").effects[-1].content
    assert linked == direct


def test_links_that_point_at_each_other_stop():
    assert changes("ln -s a b; ln -s b a; cat a/x") == [
        "create /work/b -> /work/a", "create /work/a -> /work/b", "read /work/a/x"]


@pytest.mark.parametrize("line, expected", [
    ("cp -s /etc/shadow s; echo x > s", ["create /work/s -> /etc/shadow", "write /etc/shadow <- 'x\\n'"]),
    ("cp --symbolic-link /etc/shadow s; cat s", ["create /work/s -> /etc/shadow", "read /etc/shadow"]),
    ("cp -l /etc/shadow h; echo x >> h", ["create /work/h -> /etc/shadow", "append /etc/shadow <- 'x\\n'"]),
    ("cp --link /etc/shadow h; rm h", ["create /work/h -> /etc/shadow", "delete /work/h"]),
    ("cd sub; cp -s /etc/shadow ../s; echo > ../s",
     ["read /work/sub", "create /work/s -> /etc/shadow", "write /etc/shadow <- '\\n'"]),
])
def test_cp_making_links_makes_links(line, expected):
    assert changes(line) == expected


def test_cp_making_links_of_a_tree_links_each_file():
    assert changes("cp -rs /etc l; echo x > l/shadow") == [
        "list /etc (recursive)", "create /work/l", "create /work/l/shadow -> /etc/shadow",
        "write /etc/shadow <- 'x\\n'"]


@pytest.mark.parametrize("line", ["cp -s /etc e", "cp -s ../work/sub sub/x"], ids=["directory", "relative-elsewhere"])
def test_cp_refuses_links_it_cannot_make(line):
    # A directory needs -r; a relative symbolic link only goes in the current directory.
    assert [e for e in changes(line) if e.startswith("create")] == []
