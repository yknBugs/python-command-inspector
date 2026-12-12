"""No finding's text shows a secret: title, detail, data and evidence carry
``<redacted>`` instead, whichever rule wrote them. A secret is what the
policy's patterns find, and every secret the command holds (written in it,
or read from a file), also as a bare value."""
import json

import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle

TOKEN = "ghp_" + "x1Y2z3" * 6
PASSWORD = "hunter2pass"                      # no pattern finds it alone


def report(line, shell="bash", files=None):
    if shell == "bash":
        evidence = MemoryEvidence({"/w": None, "/w/.env": f"API_KEY={PASSWORD}\n", **(files or {})})
        return Analyzer(evidence=evidence).analyze_report(line, "/w", shell=shell)
    evidence = MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS)
    return Analyzer(evidence=evidence).analyze_report(line, "C:\\w", shell=shell)


def shown(found, secret):
    return [f.rule for f in found.findings if secret in json.dumps(f.to_dict())]


@pytest.mark.parametrize("line", [
    "rm -rf /etc/{T}", "echo hi > /etc/{T}", "systemctl stop {T}", "kill {T}", "npm install {T}",
    "settings put secure k {T}", "settings put global http_proxy user:{T}@proxy:8080", "pm grant {T} p",
    "pm install {T}.apk", "appops set com.x CAMERA {T}", "docker exec {T} rm -rf /data", "adb -s {T} shell ls",
    "ssh prod 'rm -rf /srv/{T}'", "echo 'rm -rf /etc' > {T}.sh",
    "git config user.name {T}",                  # git never shows a value: nothing to redact
])
def test_a_secret_written_in_the_command_is_redacted_everywhere(line):
    found = report(line.format(T=TOKEN))
    assert "credentials.exposed" in {f.rule for f in found.findings}
    assert shown(found, TOKEN) == []
    if not line.startswith("git config"):
        assert any("<redacted>" in json.dumps(f.to_dict()) for f in found.findings if f.rule != "credentials.exposed")


@pytest.mark.parametrize("line, shell", [
    ("Remove-Item C:\\{T} -Recurse -Force", "pwsh"),
    ("Stop-Service {T}", "pwsh"),
    ("rd /s /q C:\\{T}", "cmd"),
    ("sc stop {T}", "cmd"),
])
def test_from_windows_shells(line, shell):
    assert shown(report(line.format(T=TOKEN), shell), TOKEN) == []


@pytest.mark.parametrize("line", [
    f"API_KEY={PASSWORD}; rm -rf /etc/$API_KEY",
    f"export API_KEY={PASSWORD}; systemctl stop $API_KEY",
    f"API_KEY={PASSWORD}; settings put secure k $API_KEY",
    f"TOKEN={PASSWORD} ssh prod 'rm -rf /srv/{PASSWORD}'",
])
def test_the_bare_value_of_a_named_secret_is_redacted(line):
    assert shown(report(line), PASSWORD) == []


def test_a_secret_read_from_a_file_is_redacted():
    found = report("source .env; kill $API_KEY; rm -rf /etc/$API_KEY")
    assert {"system.process-termination", "file.delete.outside-workspace"} <= {f.rule for f in found.findings}
    assert shown(found, PASSWORD) == []


def test_the_rest_of_the_text_is_kept():
    [finding] = [f for f in report(f"systemctl stop {TOKEN}").findings if f.rule == "system.service-change"]
    assert finding.data["setting"] == "<redacted>"
    assert finding.title == "Changes a service or scheduled task: service <redacted>"


def test_findings_without_a_secret_are_unchanged():
    assert json.dumps(report("rm -rf /etc/app").to_dict()).count("<redacted>") == 0


def test_short_values_are_not_redacted_as_words():
    # A three-letter value is too common a word to stand for the secret.
    found = report("API_KEY=abc; rm -rf /etc/abc")
    assert any("/etc/abc" in f.title for f in found.findings)
