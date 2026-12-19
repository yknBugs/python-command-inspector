"""Policy path patterns against known and partly known paths."""
import pytest

from command_inspector.core.pathmatch import Match, PathPattern, affects, contains, match, shape, within
from command_inspector.core.paths import FsPath, PathStyle, parse_absolute
from command_inspector.core.text import Glob, Text, TextKind

POSIX, WINDOWS = PathStyle.POSIX, PathStyle.WINDOWS
HOME = "/home/u"


def path(text, style=POSIX):
    return shape(parse_absolute(text, style))


def partly(base, *parts, style=POSIX):
    """``base`` followed by components that may hold globs or unknown pieces."""
    built = parse_absolute(base, style)
    for part in parts:
        built = built.child(part)
    return shape(built)


DIGEST = Text.opaque(TextKind.SAFE, "digest")


@pytest.mark.parametrize("pattern, target, expected", [
    ("/", "/", Match.YES),
    ("/", "/etc", Match.NO),
    ("/tmp/*", "/tmp/a/b", Match.YES),
    ("/tmp/*", "/tmp", Match.NO),
    ("*/.git/*", "/work/.git/config", Match.YES),
    ("*/.git/*", "/work/.github/x", Match.NO),
    ("~/.bashrc", "/home/u/.bashrc", Match.YES),
    ("~", "/home/u", Match.YES),
    ("/etc/pass?d", "/etc/passwd", Match.YES),
])
def test_known_paths(pattern, target, expected):
    assert match(PathPattern(pattern), path(target), HOME) is expected


def test_home_patterns_need_a_home():
    assert match(PathPattern("~/.bashrc"), path("/home/u/.bashrc"), None) is Match.NO


@pytest.mark.parametrize("pattern, target, expected", [
    ("?:/Windows", "C:\\WINDOWS", Match.YES),
    ("C:/Windows/*", "c:\\windows\\system32\\x.dll", Match.YES),
    ("?:/", "D:\\", Match.YES),
    ("*/.git/*", "C:\\src\\.git\\HEAD", Match.YES),
    ("/", "C:\\", Match.NO),
    ("~/.ssh/*", "C:\\Users\\u\\.ssh\\id_rsa", Match.YES),
])
def test_windows_paths_fold_case_and_separators(pattern, target, expected):
    assert match(PathPattern(pattern), path(target, WINDOWS), "C:\\Users\\u") is expected


@pytest.mark.parametrize("pattern, target, expected", [
    # A named stream is part of its file.
    ("C:/Windows/System32/*", "C:\\Windows\\System32\\x.dll:evil", Match.YES),
    ("~/.ssh/id_rsa", "C:\\Users\\u\\.ssh\\id_rsa:copy", Match.YES),
    # An 8.3 short name may be any long name it abbreviates.
    ("C:/Program Files", "C:\\PROGRA~1", Match.MAYBE),
    ("C:/Program Files", "C:\\progra~2", Match.MAYBE),
    ("C:/Program Files/*", "C:\\PROGRA~1\\App\\x.exe", Match.MAYBE),
    ("~/Documents", "C:\\Users\\u\\DOCUME~1", Match.MAYBE),
    ("C:/Windows", "C:\\PROGRA~1", Match.NO),
    ("C:/Windows", "C:\\backup~", Match.NO),                    # not a short name
])
def test_windows_streams_and_short_names(pattern, target, expected):
    assert match(PathPattern(pattern), path(target, WINDOWS), "C:\\Users\\u") is expected


def test_partly_known_paths():
    in_etc = partly("/etc", DIGEST)
    assert match(PathPattern("/etc/*"), in_etc, HOME) is Match.YES        # every value is below /etc
    assert match(PathPattern("/etc/passwd"), in_etc, HOME) is Match.NO     # a digest is not a chosen name
    assert match(PathPattern("/"), partly("/", DIGEST), HOME) is Match.NO
    glob = partly("/etc", Text((Glob("*"), ".conf")))
    assert match(PathPattern("/etc/*"), glob, HOME) is Match.YES
    assert match(PathPattern("/etc/x.conf"), glob, HOME) is Match.MAYBE    # a glob matches what exists
    assert match(PathPattern("~"), partly("/home", Text((Glob("*"),))), HOME) is Match.MAYBE
    assert partly("/etc", DIGEST, "x").folder.describe() == "/etc"


def test_recursive_operations_reach_below_the_target():
    pattern = PathPattern("*/.git/*")
    assert affects(pattern, path("/work/.git"), HOME, recursive=True) is Match.YES
    assert affects(pattern, path("/work/.git"), HOME, recursive=False) is Match.NO
    assert affects(pattern, path("/work/build"), HOME, recursive=True) is Match.NO
    assert affects(PathPattern("~/.ssh/*"), path("/home/u"), HOME, recursive=True) is Match.YES
    assert affects(PathPattern("~/.ssh/*"), path("/home"), HOME, recursive=True) is Match.YES
    assert affects(PathPattern("/etc/*"), path("/home"), HOME, recursive=True) is Match.NO


def test_workspace_containment():
    work = parse_absolute("/work", POSIX)
    assert within(path("/work/a"), work) is Match.YES
    assert within(path("/work"), work) is Match.YES
    assert within(path("/workshop"), work) is Match.NO
    assert within(partly("/work", DIGEST), work) is Match.YES
    assert contains(path("/"), work) is Match.YES
    assert contains(path("/work"), work) is Match.YES
    assert contains(path("/work/a"), work) is Match.NO
    assert contains(partly("/", DIGEST), work) is Match.NO
    assert contains(partly("/", Text((Glob("*"),))), work) is Match.MAYBE


@pytest.mark.parametrize("pattern, segments, style", [
    ("/.git", (Glob("*"), "git"), POSIX),
    ("/.git", (Glob("*"), Glob("[abcdefg]"), "it"), POSIX),
    ("/.git", (Glob("*"), Glob("?"), Glob("?")), POSIX),
    ("/etc", (Glob("*"), "xtc"), POSIX),
    ("?:/Windows", (Glob("*"), "xindows"), WINDOWS),
], ids=["star-git", "star-bracket", "star-two-marks", "star-xtc", "star-xindows"])
def test_a_leading_star_never_makes_a_dot_entry_or_a_longer_name(pattern, segments, style):
    base = "C:\\" if style is WINDOWS else "/"
    assert match(PathPattern(pattern), partly(base, Text(segments), style=style), HOME) is Match.NO


@pytest.mark.parametrize("pattern, segments", [
    ("/etc", (Glob("*"), "tc")), ("/etc", (Glob("*"),)), ("/etc", (Glob("*"), Glob("?"), "c")),
], ids=["star-tc", "star", "star-mark"])
def test_a_leading_star_still_matches_what_it_can(pattern, segments):
    assert match(PathPattern(pattern), partly("/", Text(segments)), HOME) is Match.MAYBE


def test_the_root_of_a_unc_share_contains_folders_on_it():
    work = parse_absolute("\\\\server\\share\\a", WINDOWS)
    deep = parse_absolute("\\\\server\\share" + "\\a" * 40, WINDOWS)
    assert contains(path("\\\\server\\share", WINDOWS), work) is Match.YES
    assert contains(path("\\\\server\\share", WINDOWS), deep) is Match.YES
    assert contains(path("\\\\server\\share\\a\\a", WINDOWS), deep) is Match.YES
    assert contains(path("\\\\server\\sha", WINDOWS), work) is Match.NO
    assert contains(path("\\\\server\\share\\b", WINDOWS), deep) is Match.NO


def test_bracket_expressions_and_hidden_entries():
    def glob(*segments):
        return partly("/", Text(segments))
    assert match(PathPattern("/boot"), glob(Glob("[bs]"), Glob("*")), HOME) is Match.MAYBE
    assert match(PathPattern("/boot"), glob(Glob("[!b]"), "oot"), HOME) is Match.NO
    assert match(PathPattern("/sys"), glob(Glob("[a-z]"), "ys"), HOME) is Match.MAYBE
    assert match(PathPattern("/.git"), glob(Glob("?"), "git"), HOME) is Match.NO
    assert match(PathPattern("/.git"), glob(Glob("*")), HOME) is Match.NO
    assert match(PathPattern("/.git"), glob(".g", Glob("?"), "t"), HOME) is Match.MAYBE
    assert match(PathPattern("/"), glob(Glob("*")), HOME) is Match.NO


@pytest.mark.parametrize("pattern, style", [
    ("/etc/*", POSIX), ("*/.git/*", POSIX), ("~/.ssh/*", POSIX), ("/", POSIX), ("/home/?", POSIX),
    ("/tmp/[ab]*", POSIX), ("/tmp/[!a]x", POSIX), ("?:/Windows/*", WINDOWS), ("~/AppData/*", WINDOWS),
])
@pytest.mark.parametrize("text", ["/", "/etc", "/etc/passwd", "/home/u/.ssh/id", "/w/.git/HEAD", "/tmp/ax",
                                  "/tmp/bx", "/tmp/cx", "/home/u", "/home/uu", "C:/Windows/x", "c:/windows",
                                  "C:/Users/u/AppData/x"])
def test_the_literal_fast_path_agrees_with_the_general_match(pattern, style, text, monkeypatch):
    import command_inspector.core.pathmatch as pm
    tokens = PathPattern(pattern).tokens(style, HOME if style is POSIX else "C:/Users/u")
    literal = pm._literal(pm.normalize(text, style))
    fast = (pm._intersects(tokens, literal), pm._intersects(literal, tokens))
    monkeypatch.setattr(pm, "_regex", lambda tokens: None)
    assert fast == (pm._intersects(tokens, literal), pm._intersects(literal, tokens))


@pytest.mark.parametrize("glob, expected", [
    ("[a-z]tc", Match.MAYBE), ("[!" + chr(0x10FFFF) + "]tc", Match.MAYBE), ("[^a-df-z]tc", Match.MAYBE),
    ("[A-" + chr(0x10FFFF) + "]tc", Match.MAYBE), ("[f-z]tc", Match.NO), ("[!e]tc", Match.NO),
    ("[[:digit:]]tc", Match.NO), ("[.e]tc", Match.MAYBE),
], ids=["range", "huge-negated", "negated", "huge", "past-e", "not-e", "class", "dot-member"])
def test_bracket_expressions_of_any_size(glob, expected):
    # A bracket is kept as ranges: [A-\U0010FFFF] is one, not a million members.
    assert match(PathPattern("/etc"), partly("/", Text.pattern(glob)), HOME) is expected


@pytest.mark.skip(reason="wall-clock performance assertion is too flaky on shared CI runners")
def test_a_huge_bracket_matches_quickly():
    import time
    started = time.perf_counter()
    for pattern in ("/etc", "*/.git/*", "~/.ssh/*"):
        match(PathPattern(pattern), partly("/", Text.pattern("[A-" + chr(0x10FFFF) + "]*")), HOME)
    assert time.perf_counter() - started < 1
