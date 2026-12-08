import os

from command_inspector.core.evidence import (Effort, Evidence, FileKind, LocalEvidence, MemoryEvidence, Stat,
                                             Unavailable)
from command_inspector.core.limits import Limits
from command_inspector.core.paths import PathStyle, parse_absolute

FILES = {"/w/a.txt": "hello", "/w/big": "x" * 100, "/w/dir": None}


def _path(text):
    return parse_absolute(text, PathStyle.POSIX)


def test_full_effort_reads_stats_and_lists():
    evidence = Evidence(MemoryEvidence(FILES), Effort.FULL, Limits())
    assert evidence.read(_path("/w/a.txt")) == "hello"
    assert evidence.stat(_path("/w/dir")).kind is FileKind.DIRECTORY
    assert evidence.stat(_path("/w/none")).kind is FileKind.MISSING
    assert evidence.list(_path("/w")) == ("a.txt", "big", "dir")


def test_partial_effort_never_reads_content():
    evidence = Evidence(MemoryEvidence(FILES), Effort.PARTIAL, Limits())
    assert evidence.read(_path("/w/a.txt")) is Unavailable.EFFORT
    assert isinstance(evidence.stat(_path("/w/a.txt")), Stat)


def test_no_effort_touches_nothing():
    evidence = Evidence(MemoryEvidence(FILES), Effort.NONE, Limits())
    assert evidence.stat(_path("/w/a.txt")) is Unavailable.EFFORT
    assert evidence.list(_path("/w")) is Unavailable.EFFORT


def test_file_size_budget():
    evidence = Evidence(MemoryEvidence(FILES), Effort.FULL, Limits(file_bytes=10))
    assert evidence.read(_path("/w/big")) is Unavailable.TOO_LARGE


def test_local_evidence_reads_regular_files_only(tmp_path):
    (tmp_path / "f").write_text("data")
    source = LocalEvidence()
    style = PathStyle.WINDOWS if os.name == "nt" else PathStyle.POSIX
    assert source.read(str(tmp_path / "f"), style, 100) == b"data"
    assert source.stat(str(tmp_path / "missing"), style).kind is FileKind.MISSING
    assert isinstance(source.read(str(tmp_path), style, 100), Unavailable)
