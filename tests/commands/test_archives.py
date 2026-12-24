"""Archivers: what they read and write. The entries are never inspected."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle

EXTRACTION = "file.write.unresolved-extraction"
FILES = {"/w": None, "/w/a.tar": "x", "/w/a.zip": "x", "/w/a.cpio": "x", "/w/src": None}


def findings(line, shell="bash"):
    if shell == "bash":
        analyzer = Analyzer(evidence=MemoryEvidence(FILES))
        return analyzer.analyze_report(line, "/w", shell="bash", env={"HOME": "/home/u"}).findings
    analyzer = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS))
    return analyzer.analyze_report(line, "C:\\w", shell=shell).findings


def found(line, shell="bash"):
    return {(f.rule, tuple(f.data.get("targets") or ())) for f in findings(line, shell)}


def rules(line, shell="bash"):
    return {f.rule for f in findings(line, shell)}


@pytest.mark.parametrize("line, folder", [
    ("tar -xPf a.tar", "/w"), ("tar --absolute-names -xf a.tar -C /srv/x", "/srv/x"),
    ("tar xPf a.tar -C /srv/x", "/srv/x"), ("bsdtar -xf a.tar --insecure", "/w"),
    ("unzip -: a.zip", "/w"), ("unzip -o -: a.zip -d /srv/x", "/srv/x"),
    ("7z x a.zip -spf", "/w"), ("cpio -id < a.cpio", "/w"), ("cpio -i -D /srv/x -F a.cpio", "/srv/x"),
    ("unrar x -ep3 a.rar", "/w"),
], ids=["tar-P", "tar-absolute-names", "tar-traditional", "bsdtar-insecure", "unzip-colon", "unzip-folder",
        "7z-full-paths", "cpio", "cpio-folder", "unrar-full-paths"])
def test_an_extraction_that_keeps_entries_leaving_its_folder(line, folder):
    # Shown with the folder the command extracts into.
    assert (EXTRACTION, (folder,)) in found(line)


@pytest.mark.parametrize("line", [
    "tar xf a.tar", "tar -xzf a.tar -C /srv/x", "bsdtar xf a.tar", "unzip a.zip -d /srv/x", "unzip -j -: a.zip",
    "7z x a.zip -o/srv/x", "7z e a.zip -spf", "cpio -id --no-absolute-filenames < a.cpio", "unrar x a.rar",
    "jar xf a.jar", "tar -xOf a.tar", "unzip -p a.zip f",
], ids=["tar", "tar-folder", "bsdtar", "unzip", "unzip-junk-paths", "7z", "7z-flat", "cpio-safe", "unrar", "jar",
        "tar-stdout", "unzip-pipe"])
def test_an_extraction_that_refuses_entries_leaving_its_folder(line):
    assert EXTRACTION not in rules(line)


@pytest.mark.parametrize("line, folder, expected", [
    ("tar -xzf a.tar -C /etc", "/etc", {"file.write.critical", "file.write.sensitive", "file.write.outside-workspace"}),
    ("unzip a.zip -d /srv/x", "/srv/x", {"file.write.outside-workspace"}),
    ("7z x a.zip -o/srv/x", "/srv/x", {"file.write.outside-workspace"}),
    ("unrar x a.rar /srv/x/", "/srv/x", {"file.write.outside-workspace"}),
], ids=["tar-etc", "unzip", "7z", "unrar"])
def test_an_extraction_writes_below_its_folder(line, folder, expected):
    assert {rule for rule, targets in found(line) if targets == (folder,)} == expected
    assert rules("tar xf a.tar") == set()            # into the workspace


def test_an_extraction_into_an_unknown_folder():
    assert {("file.write.unresolved", ("<nonempty $D>",)), (EXTRACTION, ("<nonempty $D>",))} <= \
        found('tar -xPf a.tar -C "$D"')
    assert ("file.write.unresolved", ("<nonempty $D>",)) in found('tar -xf a.tar -C "$D"')
    assert EXTRACTION not in rules('tar -xf a.tar -C "$D"')


def test_named_members_land_where_they_are_written():
    # tar -P keeps an absolute member name: it is written there, which is known.
    assert found("tar xPf a.tar /etc/passwd") >= {("file.write.sensitive", ("/etc/passwd",))}
    assert EXTRACTION not in rules("tar xPf a.tar /etc/passwd")


@pytest.mark.parametrize("line, read", [
    ("tar tf /srv/a.tar", "/srv/a.tar"), ("unzip -l /srv/a.zip", "/srv/a.zip"), ("7z l /srv/a.7z", "/srv/a.7z"),
    ("cpio -it < /srv/a.cpio", "/srv/a.cpio"),
], ids=["tar", "unzip", "7z", "cpio"])
def test_listing_reads_the_archive(line, read):
    assert found(line) == {("file.read.outside-workspace", (read,))}


@pytest.mark.parametrize("line, written", [
    ("tar czf /srv/o.tgz src", "/srv/o.tgz"), ("7z a /srv/o.7z src", "/srv/o.7z"),
    ("rar a /srv/o.rar src", "/srv/o.rar"), ("jar cf /srv/o.jar -C build .", "/srv/o.jar"),
    ("find . | cpio -o -O /srv/o.cpio", "/srv/o.cpio"),
], ids=["tar", "7z", "rar", "jar", "cpio"])
def test_creating_writes_the_archive(line, written):
    assert ("file.write.outside-workspace", (written,)) in found(line)


def test_creating_reads_what_it_archives():
    assert ("file.read.outside-workspace", ("/srv/data",)) in found("tar czf o.tgz /srv/data")
    assert ("file.read.outside-workspace", ("/srv/data",)) in found("zip -r o.zip /srv/data")
    assert ("file.delete.outside-workspace", ("/srv/data",)) in found("tar cf o.tar --remove-files /srv/data")


def test_programs_tar_runs():
    assert "file.delete.outside-workspace" in rules("tar -xf a.tar --to-command='rm -rf /srv/x'")
    assert "file.delete.outside-workspace" in rules("tar -xf a.tar --checkpoint-action=exec='rm -rf /srv/x'")


@pytest.mark.parametrize("line, written", [
    ("lz4 a /srv/b", "/srv/b"), ("lz4 -d /srv/a.lz4", "/srv/a"), ("lz4 /srv/a", "/srv/a.lz4"),
], ids=["output", "decompress", "compress"])
def test_lz4_writes_next_to_its_input(line, written):
    assert ("file.write.outside-workspace", (written,)) in found(line)
    assert not any(rule.startswith("file.write") for rule in rules("lz4 -dc /srv/a.lz4"))


@pytest.mark.parametrize("shell, line", [("cmd", "tar -xPf a.zip"), ("pwsh", "tar -xf a.zip -P")],
                         ids=["cmd", "pwsh"])
def test_windows_tar_is_bsdtar(shell, line):
    assert (EXTRACTION, ("C:\\w",)) in found(line, shell)


def test_a_password_on_the_command_line_is_exposed():
    assert "credentials.exposed" in rules("unzip -P secret a.zip")
    assert "credentials.exposed" in rules("7z x -psecret a.7z")
