"""gh, the GitHub CLI: github.remote.* (read, change, destructive) and
github.config.* (read, change, sensitive read and change), the files it
reads and writes, and what it cannot know (extensions, aliases)."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle


def rules(line, shell="bash"):
    windows = shell in ("cmd", "pwsh")
    evidence = MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS) if windows else MemoryEvidence({"/w": None})
    cwd = "C:\\w" if windows else "/w"
    report = Analyzer(evidence=evidence).analyze_report(line, cwd, shell=shell, workspace_root=cwd)
    return sorted((f.rule, f.level.name) for f in report.findings)


@pytest.mark.parametrize("line", [
    "gh pr list", "gh pr ls --state open", "gh pr view 12 --json title", "gh pr diff 12", "gh pr checks 12",
    "gh pr status", "gh issue list -R owner/repo", "gh issue view 3 --comments", "gh repo view owner/repo",
    "gh run list", "gh run view 5 --log", "gh run watch 5", "gh release list", "gh release view v1",
    "gh workflow list", "gh workflow view ci.yml", "gh label list", "gh search code foo", "gh search prs bar",
    "gh status", "gh browse", "gh secret list", "gh variable get X", "gh cache list", "gh org list",
    "gh api repos/o/r/pulls", "gh api graphql -f query='query { viewer { login } }'",
])
def test_reading_from_github_is_low(line):
    assert rules(line) == [("github.remote.read", "LOW")]


@pytest.mark.parametrize("line", [
    "gh pr create -t x -b y", "gh pr new -t x -b y", "gh pr comment 12 -b hi", "gh pr review 12 --approve",
    "gh pr merge 12 --squash", "gh pr merge 12 -s", "gh pr close 12", "gh pr ready 12", "gh issue create -t x -b y",
    "gh issue edit 3 --add-label bug", "gh issue close 3", "gh release create v1 --generate-notes",
    "gh workflow run ci.yml", "gh workflow disable ci.yml", "gh run rerun 5", "gh run cancel 5",
    "gh repo create owner/x --private", "gh repo fork owner/x", "gh repo archive owner/x --yes",
    "gh label create bug", "gh variable set X --body 1", "gh api repos/o/r/issues -f title=x",
    "gh api -X PATCH repos/o/r", "gh api graphql -f query='mutation { addStar }'",
])
def test_changing_github_is_medium(line):
    assert rules(line) == [("github.remote.change", "MEDIUM")]


@pytest.mark.parametrize("line", [
    "gh repo delete owner/x --yes", "gh release delete v1 -y", "gh release delete-asset v1 a.zip",
    "gh issue delete 3", "gh label delete bug", "gh run delete 5", "gh cache delete --all", "gh gist delete 1",
    "gh variable delete X", "gh pr merge 12 --delete-branch", "gh pr merge -d 12", "gh pr close 12 -d",
    "gh repo sync --force", "gh api -X DELETE repos/o/r", "gh api --method=delete repos/o/r/hooks/1",
])
def test_deleting_or_overwriting_on_github_is_high(line):
    assert rules(line) == [("github.remote.destructive", "HIGH")]


@pytest.mark.parametrize("line, expected", [
    ("gh auth status", [("github.config.read", "LOW")]),
    ("gh config get git_protocol", [("github.config.read", "LOW")]),
    ("gh config list", [("github.config.read", "LOW")]),
    ("gh alias list", [("github.config.read", "LOW")]),
    ("gh repo set-default --view", [("github.config.read", "LOW")]),
    ("gh config set git_protocol ssh", [("github.config.change", "MEDIUM")]),
    ("gh alias set co 'pr checkout'", [("github.config.change", "MEDIUM")]),
    ("gh repo set-default owner/x", [("github.config.change", "MEDIUM")]),
    ("gh auth switch", [("github.config.change", "MEDIUM")]),
    ("gh auth token", [("github.config.sensitive-read", "MEDIUM")]),
    ("gh auth status --show-token", [("github.config.sensitive-read", "MEDIUM")]),
    ("gh auth status -t", [("github.config.sensitive-read", "MEDIUM")]),
    ("gh config get oauth_token -h github.com", [("github.config.sensitive-read", "MEDIUM")]),
    ("gh auth login --with-token", [("github.config.sensitive-change", "HIGH")]),
    ("gh auth logout", [("github.config.sensitive-change", "HIGH")]),
    ("gh auth refresh -s delete_repo", [("github.config.sensitive-change", "HIGH")]),
    ("gh auth setup-git", [("github.config.sensitive-change", "HIGH")]),
    ("gh secret set TOKEN --body x", [("github.config.sensitive-change", "HIGH")]),
    ("gh secret delete TOKEN", [("github.config.sensitive-change", "HIGH")]),
    ("gh config set editor vim", [("github.config.sensitive-change", "HIGH")]),
    ("gh alias set x '!rm -rf build'", [("github.config.sensitive-change", "HIGH")]),
    ("gh alias set --shell x 'rm -rf build'", [("github.config.sensitive-change", "HIGH")]),
])
def test_settings_and_credentials(line, expected):
    assert rules(line) == expected


@pytest.mark.parametrize("line, expected", [
    ("gh ssh-key add /srv/k.pub", [("file.read.outside-workspace", "LOW"), ("github.config.sensitive-change", "HIGH")]),
    ("gh repo deploy-key add /srv/k.pub", [("file.read.outside-workspace", "LOW"),
                                           ("github.config.sensitive-change", "HIGH")]),
    ("gh gist create /etc/hosts --public", [("file.read.outside-workspace", "LOW"), ("github.remote.change", "MEDIUM")]),
    ("gh pr create -t x -F /srv/body.md", [("file.read.outside-workspace", "LOW"), ("github.remote.change", "MEDIUM")]),
    ("gh release upload v1 /srv/a.zip#Binary", [("file.read.outside-workspace", "LOW"),
                                                ("github.remote.change", "MEDIUM")]),
    ("gh api repos/o/r/issues --input /srv/b.json", [("file.read.outside-workspace", "LOW"),
                                                     ("github.remote.change", "MEDIUM")]),
    ("gh repo clone owner/r /srv/r", [("file.write.outside-workspace", "MEDIUM"), ("github.remote.read", "LOW")]),
    ("gh pr create -t x -F -", [("github.remote.change", "MEDIUM")]),        # the body comes from the input
])
def test_files_gh_reads_and_writes(line, expected):
    assert rules(line) == expected


def test_checking_out_a_pull_request_switches_the_branch():
    expected = [("git.repo.status-change", "LOW"), ("github.remote.read", "LOW")]
    assert rules("gh pr checkout 12") == expected
    assert rules("gh co 12") == expected                                 # gh's own alias


def test_installing_an_extension_installs_code():
    assert rules("gh extension install owner/gh-x") == [("github.config.change", "MEDIUM"),
                                                        ("system.package-install", "MEDIUM")]


@pytest.mark.parametrize("line, expected", [
    # An extension or an alias the user set: what it runs is not known.
    ("gh my-extension run", [("execution.code-unavailable", "MEDIUM")]),
    ("gh pr frobnicate", [("execution.unknown-option", "MEDIUM")]),
    # Possibly a DELETE; empty, it is a GET.
    ("gh api -X \"$M\" repos/o/r", [("github.remote.destructive", "HIGH"), ("github.remote.read", "LOW")]),
])
def test_what_gh_cannot_know(line, expected):
    assert rules(line) == expected


@pytest.mark.parametrize("line", ["gh", "gh --version", "gh --help", "gh pr --help", "gh pr", "gh help pr",
                                  "gh completion -s bash"])
def test_help_and_version_report_nothing(line):
    assert rules(line) == []


@pytest.mark.parametrize("line, shell, expected", [
    ("gh pr list", "pwsh", [("github.remote.read", "LOW")]),
    ("gh.exe repo delete o/r --yes", "cmd", [("github.remote.destructive", "HIGH")]),
    ("gh auth token | Set-Clipboard", "pwsh", [("github.config.sensitive-read", "MEDIUM")]),
])
def test_gh_on_windows(line, shell, expected):
    assert rules(line, shell) == expected
