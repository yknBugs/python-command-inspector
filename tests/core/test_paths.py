import pytest

from command_inspector.core.paths import FsPath, PathStyle, UnresolvedPath, parse_absolute, resolve, UnresolvedReason
from command_inspector.core.text import Text, TextKind
from command_inspector.core.targets import DeviceKind, DeviceTarget, Location, TargetClassifier, TerminalTarget
from command_inspector.policy import DEFAULT_POLICY

POSIX, WINDOWS = PathStyle.POSIX, PathStyle.WINDOWS
CWD = Text.literal("/work/sub")


@pytest.mark.parametrize("text, expected", [
    ("a/b", "/work/sub/a/b"),
    ("../x", "/work/x"),
    ("/etc/../tmp/./y", "/tmp/y"),
    ("../../../..", "/"),
    ("/", "/"),
])
def test_posix_resolution(text, expected):
    path = resolve(Text.literal(text), CWD, POSIX)
    assert isinstance(path, FsPath) and path.known == expected


def test_empty_text_never_means_the_working_directory():
    path = resolve(Text.literal(""), CWD, POSIX)
    assert isinstance(path, UnresolvedPath) and path.reason is UnresolvedReason.EMPTY


def test_safe_unknown_component_stays_resolved():
    path = resolve(Text.literal("build/") + Text.opaque(TextKind.SAFE, "$h"), CWD, POSIX)
    assert isinstance(path, FsPath) and path.known is None
    assert path.within(parse_absolute("/work", POSIX)) is True


def test_any_unknown_start_is_unresolved():
    path = resolve(Text.opaque(TextKind.ANY, "$X") + Text.literal("/"), CWD, POSIX)
    assert isinstance(path, UnresolvedPath)


def test_any_unknown_component_makes_containment_undecided():
    path = resolve(Text.literal("build/") + Text.opaque(TextKind.ANY, "$x"), CWD, POSIX)
    workspace = parse_absolute("/work", POSIX)
    assert not isinstance(path, FsPath) or path.within(workspace) is None


@pytest.mark.parametrize("text, expected", [
    (r"C:\Users\me\..\x", "C:\\Users\\x"),
    (r"\\server\share\dir", "\\\\server\\share\\dir"),
    (r"sub\file.txt", "C:\\work\\sub\\file.txt"),
])
def test_windows_resolution(text, expected):
    path = resolve(Text.literal(text), Text.literal("C:\\work"), WINDOWS)
    assert isinstance(path, FsPath) and path.known == expected


@pytest.mark.parametrize("text, expected", [
    # The \\?\ and \\.\ prefixes name the same paths.
    (r"\\?\C:\Windows", "C:\\Windows"),
    (r"\\.\C:\Windows", "C:\\Windows"),
    (r"//?/C:/Windows", "C:\\Windows"),
    (r"\\?\UNC\server\share\x", "\\\\server\\share\\x"),
    # This computer's administrative shares are its drives.
    (r"\\localhost\C$\Windows", "C:\\Windows"),
    (r"\\127.0.0.1\d$\data", "D:\\data"),
    (r"\\?\UNC\localhost\C$\Windows", "C:\\Windows"),
    (r"\\localhost\ADMIN$\System32", "C:\\Windows\\System32"),
    (r"\\other\C$\Windows", "\\\\other\\C$\\Windows"),            # another computer's
    # Windows drops trailing dots and spaces.
    (r"C:\Windows.", "C:\\Windows"),
    (r"C:\Windows. .\System32 ", "C:\\Windows\\System32"),
    (r"C:\Windows\...\System32", "C:\\Windows\\System32"),
    # A default data stream is the file itself; a named one stays.
    (r"C:\Windows::$DATA", "C:\\Windows"),
    (r"C:\Windows::$INDEX_ALLOCATION", "C:\\Windows"),
    (r"C:\Windows:$I30:$INDEX_ALLOCATION", "C:\\Windows"),
    (r"C:\w\a.txt:hidden", "C:\\w\\a.txt:hidden"),
])
def test_windows_path_forms(text, expected):
    path = resolve(Text.literal(text), Text.literal("C:\\work"), WINDOWS)
    assert isinstance(path, FsPath) and path.known == expected


def test_windows_drive_relative_is_unresolved():
    assert isinstance(resolve(Text.literal("D:file"), Text.literal("C:\\work"), WINDOWS), UnresolvedPath)


def _classify(text: str, style: PathStyle, cwd: str):
    root = parse_absolute(cwd, style)
    classifier = TargetClassifier(root, DEFAULT_POLICY)
    return classifier.file(resolve(Text.literal(text), Text.literal(cwd), style))


def test_devices_and_locations():
    assert _classify("/dev/null", POSIX, "/work") == DeviceTarget(parse_absolute("/dev/null", POSIX), DeviceKind.NULL)
    assert isinstance(_classify("/dev/stderr", POSIX, "/work"), TerminalTarget)
    assert _classify("/dev/sda", POSIX, "/work").kind is DeviceKind.RAW_DISK
    assert _classify("out", POSIX, "/work").location is Location.WORKSPACE
    assert _classify("/etc/passwd", POSIX, "/work").location is Location.OUTSIDE
    assert _classify(r"out\nul.txt", WINDOWS, "C:\\work").kind is DeviceKind.NULL
    assert _classify(r"\\.\PhysicalDrive0", WINDOWS, "C:\\work").kind is DeviceKind.RAW_DISK


@pytest.mark.parametrize("text", [
    r"\\?\GLOBALROOT\Device\Harddisk0\Partition0", r"\\.\GLOBALROOT\Device\HarddiskVolume1",
    r"\\?\Volume{1234abcd-0000-1111-2222-333344445555}\\", r"\\.\Harddisk0Partition1", r"\\?\PhysicalDrive1",
])
def test_windows_raw_disks(text):
    assert _classify(text, WINDOWS, "C:\\work").kind is DeviceKind.RAW_DISK


@pytest.mark.parametrize("text", ["COM1", r"out\lpt2.txt", "PRN", "AUX", "CONIN$"])
def test_windows_reserved_names_are_devices(text):
    assert isinstance(_classify(text, WINDOWS, "C:\\work"), DeviceTarget)


@pytest.mark.parametrize("line, expected", [
    ("rm -rf ~/../../etc", "delete <any possible path>/etc (recursive)"),
    ("rm -rf $HOME/../etc", "delete <any possible path>/etc (recursive)"),
    ("rm -rf ~/a/../../x/../etc", "delete <any possible path>/etc (recursive)"),
    ("rm -rf ~/../x", "delete <any possible path>/x (recursive)"),
    ("rm -rf ~/a/../.ssh", "delete ~/.ssh (recursive)"),
], ids=["above", "home-variable", "above-then-down", "parent", "inside"])
def test_above_an_unknown_home_is_any_path(line, expected):
    # A home folder may be at any depth (/usr, /home/u, /data/data/com.termux/files/usr).
    from command_inspector import Analyzer, MemoryEvidence
    effects = Analyzer(evidence=MemoryEvidence({})).trace(line, "/w", env={}).effects
    assert [e.describe() for e in effects if e.action.value == "delete"] == [expected]


def test_above_an_unknown_windows_home_is_any_path():
    from command_inspector import Analyzer, MemoryEvidence
    evidence = MemoryEvidence({}, style=WINDOWS)
    effects = Analyzer(evidence=evidence).trace(r"Remove-Item -Recurse ~\..\..\Windows", "C:\\w", shell="pwsh",
                                                env={}).effects
    assert [e.describe() for e in effects if e.action.value == "delete"] == [
        "delete <any possible path>\\Windows (recursive)"]
