"""credentials.write (v1 credentials-written and hardcoded-secret), and
encoded PowerShell payloads that cannot be read (v1 obfuscated-payload, now
execution.code-unavailable)."""
import base64

import pytest

from command_inspector import Analyzer, AnalyzerConfig
from command_inspector.policy import load_policy

KEY = "sk-ant-" + "a1" * 12


def findings(line, shell="bash", policy=None):
    analyzer = Analyzer(AnalyzerConfig(policy=policy) if policy is not None else None)
    return analyzer.analyze_report(line, "/w" if shell == "bash" else "C:\\w", shell=shell).findings


def rules(line, shell="bash", policy=None):
    return sorted({f.rule for f in findings(line, shell, policy)})


@pytest.mark.parametrize("line, shell", [
    (f"echo 'ANTHROPIC_API_KEY={KEY}' > .env", "bash"),
    (f"echo 'export TOKEN={KEY}' >> ~/.bashrc", "bash"),
    ("cat > settings.py <<EOF\npassword = \"hunter22\"\nEOF", "bash"),
    ("printf 'token=abcdef12345\\n' | tee cfg.ini", "bash"),
    ("echo password=hunter22>>x.txt", "cmd"),
    ("(echo token=abcdef12345) > x.txt", "cmd"),
    ("Set-Content x.txt 'token=abcdef12345'", "pwsh"),
    ("'api_key: abcd1234efgh' | Out-File cfg.yml", "pwsh"),
])
def test_writing_a_secret(line, shell):
    found = [f for f in findings(line, shell) if f.rule == "credentials.write"]
    assert found and all(f.level.name == "MEDIUM" and f.data["secret"] == "<redacted>" for f in found)
    for finding in found:
        assert KEY not in str(finding.data) + finding.title + finding.detail
        assert "hunter22" not in str(finding.data) + finding.title + finding.detail


@pytest.mark.parametrize("line, shell", [
    ("echo hello > a.txt", "bash"), ("echo 'password = getpass()' > a.py", "bash"),
    ('echo "password: $PW" > cfg.yml', "bash"), ("echo token=abcdef12345", "bash"),   # the terminal, not a file
    ("echo hi > a.txt", "cmd"), ("Set-Content a.txt 'hello'", "pwsh"),
])
def test_no_secret_written(line, shell):
    assert "credentials.write" not in rules(line, shell)


def test_patterns_come_from_the_policy():
    policy = load_policy({"credentials": {"extend_patterns": ["hello"]}})
    assert "credentials.write" in rules("echo hello > a.txt", policy=policy)


def test_cmd_redirect_keeps_the_content():
    trace = Analyzer().trace("echo hi> a.txt", "C:\\w", shell="cmd")
    [write] = [e for e in trace.effects if e.action.value == "write"]
    assert write.content.single.known == "hi\n"


@pytest.mark.parametrize("line, shell", [
    ("powershell -enc $env:X", "pwsh"), ("powershell -EncodedCommand @@@@", "pwsh"),
    ("powershell -enc %X%", "cmd"), ("echo $X | base64 -d | sh", "bash"),
    ("iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)))", "pwsh"),
])
def test_payloads_that_cannot_be_read(line, shell):
    assert "execution.code-unavailable" in rules(line, shell)


def test_a_known_encoded_command_is_decoded():
    encoded = base64.b64encode("Remove-Item -Recurse -Force C:\\Windows".encode("utf-16-le")).decode()
    assert "file.delete.critical" in rules(f"powershell -EncodedCommand {encoded}", "pwsh")
