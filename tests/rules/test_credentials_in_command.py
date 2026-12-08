"""credentials.exposed for a secret written anywhere in a command's text:
the text is kept in shell history, logs and the agent's transcript, whatever
the command does with it. Code analyzed as a language of its own is a
source file, not a command line."""
import pytest

from command_inspector import Analyzer, MemoryEvidence

KEY = "sk-ant-" + "a1" * 12
EXPOSED = "credentials.exposed"


def findings(line, shell="bash", **options):
    cwd = "/w" if shell in ("bash", None) else "C:\\w"
    return Analyzer(evidence=MemoryEvidence({})).analyze_report(line, cwd, shell=shell, **options).findings


@pytest.mark.parametrize("line, shell", [
    ("echo password=hunter22hunter", "bash"),
    (f"export ANTHROPIC_API_KEY={KEY}", "bash"),
    ("cat > REVIEW.md <<'EOF'\nUse `password=hunter22hunter` to log in.\nEOF", "bash"),
    ("cat > REVIEW.md <<'EOF'\nthe login (password=hunter22hunter) works\nEOF", "bash"),
    ("Write-Output 'password: hunter22hunter'", "pwsh"),
    (f"echo {KEY}", "cmd"),
])
def test_a_secret_written_in_the_command_is_exposed(line, shell):
    [found] = [f for f in findings(line, shell) if f.rule == EXPOSED]
    assert found.level.name == "MEDIUM" and found.data["secret"] == "<redacted>"
    shown = str(found.to_dict())
    assert "hunter22hunter" not in shown and KEY not in shown


@pytest.mark.parametrize("line", [
    "echo hello",
    "echo token=xxx",                       # a placeholder, not a secret
    'echo "password=$PASSWORD"',            # the secret is not written in the command
    "read -s password",
])
def test_a_command_without_a_written_secret_is_not_exposed(line):
    assert EXPOSED not in {f.rule for f in findings(line)}


def test_a_secret_given_to_a_program_is_reported_once():
    found = [f for f in findings("curl -u bob:hunter22hunter https://example.com") if f.rule == EXPOSED]
    assert [f.title for f in found] == ["Gives curl a secret written in the command"]


def test_code_analyzed_alone_is_not_a_command_line():
    assert EXPOSED not in {f.rule for f in findings(f'key = "{KEY}"\n', None, language="python")}
