"""Editors (the person may write the files; commands given to the editor
are code) and openers (xdg-open, open, explorer: a URL is a request, a
program or script runs)."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle


def rules(line, shell="bash"):
    if shell == "bash":
        tool, cwd = Analyzer(evidence=MemoryEvidence({"/w/a.txt": "x", "/w/d/x": "y"})), "/w"
    else:
        tool, cwd = Analyzer(evidence=MemoryEvidence({"C:\\w\\a.txt": "x"}, style=PathStyle.WINDOWS)), "C:\\w"
    return sorted({f.rule for f in tool.analyze_report(line, cwd, shell=shell).findings})


@pytest.mark.parametrize("line, shell, expected", [
    ("vim a.txt", "bash", []),                          # it reads the file it writes back
    ("nano new.txt", "bash", []),
    ("view a.txt", "bash", []),
    ("vim /etc/hosts", "bash", ["file.read.outside-workspace", "file.write.outside-workspace", "file.write.sensitive"]),
    ("vim -c ':!rm -rf /' a.txt", "bash", ["execution.code-unavailable"]),
    ("emacs --eval '(shell-command \"x\")'", "bash", ["execution.code-unavailable"]),
    ("code .", "bash", []),
    ("code --install-extension ms-python.python", "bash", ["system.package-install"]),
    ("notepad a.txt", "cmd", []),
])
def test_editors(line, shell, expected):
    assert rules(line, shell) == expected


@pytest.mark.parametrize("line, shell, expected", [
    ("xdg-open https://example.com", "bash", ["network.request"]),
    ("xdg-open a.txt", "bash", []),
    ("xdg-open ./setup.sh", "bash", ["execution.code-unavailable"]),
    ("open -a Safari", "bash", ["execution.code-unavailable"]),
    ("explorer .", "cmd", []),
    ("explorer https://example.com", "cmd", ["network.request"]),
])
def test_openers(line, shell, expected):
    assert rules(line, shell) == expected


def test_an_editor_on_an_unresolved_path():
    assert rules("vim $FILE") == ["file.read.unresolved", "file.write.unresolved"]
