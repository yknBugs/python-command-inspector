"""git: git.config.* (local, global, sensitive read and change), git.repo.*
(commit, push, force-push, remote-change, destructive, status-change),
git clone as network.download, --exec-path as execution.code-unavailable,
and credentials.read (git ls-remote, git credential fill, and any file read
whose content holds a secret by credentials.patterns)."""
import pytest

from command_inspector import Analyzer, AnalyzerConfig, MemoryEvidence
from command_inspector.core.paths import PathStyle
from command_inspector.policy import load_policy

FILES = {"/w/a.txt": "hello\n", "/w/src/m.py": "x = 1\n", "/w/.env": "TOKEN=abcdef12345\n",
         "/w/code.py": 'if (s.contains("Authorization")):\n    password = getpass()\n', "/w/keys/id": "AKIA" + "ABCDEFGHIJKLMNOP\n"}
WINDOWS_FILES = {"C:\\w\\a.txt": "hello", "C:\\w\\.env": "API_KEY=abcd1234efgh"}
TOKEN = "ghp_" + "a" * 36


def findings(line, shell="bash", policy=None):
    windows = shell in ("cmd", "pwsh")
    evidence = MemoryEvidence(WINDOWS_FILES, style=PathStyle.WINDOWS) if windows else MemoryEvidence(FILES)
    analyzer = Analyzer(AnalyzerConfig(policy=policy) if policy is not None else None, evidence=evidence)
    return analyzer.analyze_report(line, "C:\\w" if windows else "/w", shell=shell).findings


def rules(line, shell="bash", policy=None):
    return sorted({f.rule for f in findings(line, shell, policy)})


@pytest.mark.parametrize("line", [
    "git status", "git add -A", "git add .", "git log --oneline -5", "git diff HEAD~1", "git show abc", "git branch",
    "git branch -a", "git branch new", "git branch -d merged", "git grep foo", "git ls-files", "git rev-parse HEAD",
    "git describe --tags", "git blame a.txt", "git fetch", "git fetch origin main", "git remote -v", "git remote show x",
    "git tag v1", "git stash list", "git stash show -p", "git commit --dry-run", "git push --dry-run -f",
    "git config --list --name-only", "git config user.name", "git config --get-regexp '^remote\\.'",
    "git reset", "git reset a.txt", "git reset HEAD a.txt", "git reset -- a.txt", "git checkout a.txt",
    "git checkout -- a.txt", "git checkout .", "git checkout HEAD -- a.txt src", "git restore a.txt", "git clean -n",
    "git rm --cached a.txt", "git --version", "git help push", "git push --help", "git", "git --exec-path",
    "git clone http://localhost/x.git", "git -C src status",
])
def test_quiet(line):
    assert rules(line) == []


@pytest.mark.parametrize("line, expected", [
    ("git commit -m 'x'", "git.repo.commit"),
    ("git commit -am 'x'", "git.repo.commit"),
    ("git commit --amend --no-edit", "git.repo.commit"),
    ("git commit -S -m x", "git.repo.commit"),      # -S[<keyid>]: the key is optional
    ("git commit -SABCD -m x", "git.repo.commit"),
    ("git add -A && git commit -q -F - <<'EOF'\nmsg\nEOF", "git.repo.commit"),
    ("git cherry-pick abc", "git.repo.commit"),
    ("git revert --no-edit abc", "git.repo.commit"),
    ("git push", "git.repo.push"),
    ("git push -u origin feature", "git.repo.push"),
    ("git push --tags", "git.repo.push"),
    ("git push -f", "git.repo.force-push"),
    ("git push --force origin main", "git.repo.force-push"),
    ("git push --force-with-lease", "git.repo.force-push"),
    ("git push origin +main", "git.repo.force-push"),
    ("git push origin :old", "git.repo.force-push"),
    ("git push --delete origin old", "git.repo.force-push"),
    ("git push --mirror backup", "git.repo.force-push"),
    ("git push --prune origin", "git.repo.force-push"),
    ("git remote set-url origin git@example.com:a/b.git", "git.repo.remote-change"),
    ("git remote set-url --push origin https://example.com/b.git", "git.repo.remote-change"),
    ("git remote add upstream https://example.com/a.git", "git.repo.remote-change"),
    ("git config remote.origin.url https://example.com/x.git", "git.repo.remote-change"),
    ("git config --global url.git@example.com:.insteadOf https://example.com/", "git.repo.remote-change"),
    ("git reset --hard", "git.repo.destructive"),
    ("git reset --hard origin/main", "git.repo.destructive"),
    ("git stash drop", "git.repo.destructive"),
    ("git stash clear", "git.repo.destructive"),
    ("git clean -fdx", "git.repo.destructive"),
    ("git clean -f", "git.repo.destructive"),
    ("git branch -D feature", "git.repo.destructive"),
    ("git branch --delete --force feature", "git.repo.destructive"),
    ("git branch -f main HEAD~3", "git.repo.destructive"),
    ("git checkout -f main", "git.repo.destructive"),
    ("git checkout -B main", "git.repo.destructive"),
    ("git switch -C main", "git.repo.destructive"),
    ("git switch --discard-changes main", "git.repo.destructive"),
    ("git filter-branch --index-filter 'git rm --cached x' HEAD", "git.repo.destructive"),
    ("git filter-repo --path secrets --invert-paths", "git.repo.destructive"),
    ("git reflog expire --expire=now --all", "git.repo.destructive"),
    ("git gc --prune=now", "git.repo.destructive"),
    ("git prune", "git.repo.destructive"),
    ("git update-ref -d refs/heads/x", "git.repo.destructive"),
    ("git worktree remove --force src", "git.repo.destructive"),
    ("git switch main", "git.repo.status-change"),
    ("git switch -c new", "git.repo.status-change"),
    ("git checkout main", "git.repo.status-change"),
    ("git checkout -b feature", "git.repo.status-change"),
    ("git checkout -", "git.repo.status-change"),
    ("git merge feature", "git.repo.status-change"),
    ("git pull", "git.repo.status-change"),
    ("git pull --rebase origin main", "git.repo.status-change"),
    ("git rebase -i HEAD~3", "git.repo.status-change"),
    ("git reset HEAD~1", "git.repo.status-change"),
    ("git reset --soft HEAD~1", "git.repo.status-change"),
    ("git stash", "git.repo.status-change"),
    ("git stash -u", "git.repo.status-change"),
    ("git stash pop", "git.repo.status-change"),
    ("git cherry-pick --abort", "git.repo.status-change"),
    ("git bisect start", "git.repo.status-change"),
    ("git apply fix.patch", "git.repo.status-change"),
])
def test_repository_rules(line, expected):
    assert rules(line) == [expected]


def test_levels():
    levels = {f.rule: f.level.name for line in (
        "git commit -m x", "git push", "git push -f", "git remote add a https://e.com/a", "git reset --hard",
        "git switch main", "git -c a.b=c status", "git config --global a.b c", "git config --get credential.helper",
        "git config --global core.hooksPath h") for f in findings(line)}
    assert levels == {"git.repo.commit": "LOW", "git.repo.push": "MEDIUM", "git.repo.force-push": "HIGH",
                      "git.repo.remote-change": "HIGH", "git.repo.destructive": "HIGH",
                      "git.repo.status-change": "LOW", "git.config.local-change": "LOW",
                      "git.config.global-change": "MEDIUM", "git.config.sensitive-read": "MEDIUM",
                      "git.config.sensitive-change": "HIGH"}


@pytest.mark.parametrize("line, expected", [
    ("git -c user.name=x status", "git.config.local-change"),
    ("git -c color.ui=always log", "git.config.local-change"),
    ("git -cuser.name=x status", "git.config.local-change"),               # v1: attached
    ("git config user.email a@example.com", "git.config.local-change"),
    ("git config --local pull.rebase true", "git.config.local-change"),
    ("git config set --worktree core.sparseCheckout true", "git.config.local-change"),
    ("git config --unset user.name", "git.config.local-change"),
    ("git remote rename origin old", "git.config.local-change"),
    ("git remote remove upstream", "git.config.local-change"),
    ("git config --global user.email a@example.com", "git.config.global-change"),
    ("git config --system core.autocrlf input", "git.config.global-change"),
    ("git config --file cfg a.b c", "git.config.global-change"),
    ("git config --global --unset alias.co", "git.config.sensitive-change"),
    ("git config --global credential.helper store", "git.config.sensitive-change"),
    ("git config core.hooksPath .hooks", "git.config.sensitive-change"),
    ("git config --global core.sshCommand 'ssh -i k'", "git.config.sensitive-change"),
    ("git config http.sslVerify false", "git.config.sensitive-change"),
    ("git config --global --add safe.directory '*'", "git.config.sensitive-change"),
    ("git -c core.sshCommand='ssh -i k' fetch", "git.config.sensitive-change"),
    ("git -c http.sslVerify=false status", "git.config.sensitive-change"),
    ("git config --global --edit", "git.config.sensitive-change"),          # any setting may change
    ("git config --global --remove-section credential", "git.config.sensitive-change"),
    ("git credential approve", "git.config.sensitive-change"),
    ("git config --get credential.helper", "git.config.sensitive-read"),
    ("git config credential.helper", "git.config.sensitive-read"),
    ("git config get http.extraHeader", "git.config.sensitive-read"),
    ("git config --get-all user.password", "git.config.sensitive-read"),
    ("git config --list", "git.config.sensitive-read"),
    ("git config list --global", "git.config.sensitive-read"),
    ("git config -l", "git.config.sensitive-read"),
    ("git config --get-regexp credential", "git.config.sensitive-read"),
    ("git config --get-regexp '.*'", "git.config.sensitive-read"),
])
def test_config_rules(line, expected):
    assert rules(line) == [expected]


def test_sensitive_config_is_configurable():
    policy = load_policy({"git": {"extend_sensitive_config": [r"user\..*"]}})
    assert rules("git config --global user.email a@example.com", policy=policy) == ["git.config.sensitive-change"]
    assert rules("git config user.name", policy=policy) == ["git.config.sensitive-read"]
    none = load_policy({"git": {"sensitive_config": []}})
    assert rules("git config --global credential.helper store", policy=none) == ["git.config.global-change"]
    assert rules("git config --get credential.helper", policy=none) == []
    with pytest.raises(Exception):
        load_policy({"git": {"sensitive_config": ["("]}})


def test_unknown_names():
    # "$KEY" may be empty (git rejects it) or any setting, a sensitive one too.
    assert rules('git config "$KEY" v') == ["execution.broken", "git.config.sensitive-change"]
    assert rules('git "$SUB" main') == ["execution.broken", "execution.option-unresolved"]
    assert rules("git config nodot v") == ["execution.broken"]


def test_config_file_is_written():
    assert "file.write.sensitive" in rules("git config --file /etc/gitconfig a.b c")
    assert "file.write.sensitive" in rules("git config -f .git/config a.b c")


# Secrets.

@pytest.mark.parametrize("line, sent", [
    (f"git push https://user:{TOKEN}@github.com/a/b.git main", True),
    (f"git clone https://{TOKEN}@github.com/a/b.git", True),
    (f"git remote add origin https://user:{TOKEN}@github.com/a/b.git", False),
    (f"git config --global http.extraHeader 'Authorization: Bearer {TOKEN}'", False),
    (f"git -c http.extraHeader='Authorization: Bearer {TOKEN}' fetch", False),
])
def test_written_secrets_are_redacted(line, sent):
    found = findings(line)
    assert "credentials.exposed" in {f.rule for f in found}
    assert ("credentials.send" in {f.rule for f in found}) is sent
    for finding in found:
        assert TOKEN not in str(finding.data) and TOKEN not in finding.title and TOKEN not in finding.detail


def test_remote_name_is_shown():
    [push] = [f for f in findings("git push origin main") if f.rule == "git.repo.push"]
    assert push.data["remote"] == "origin" and "origin" in push.title


# git clone: a download into a directory.

def test_clone_downloads():
    assert rules("git clone https://github.com/a/b.git") == ["network.download"]
    assert rules("git clone git@github.com:a/b.git dir") == ["network.download"]
    assert rules("git clone --depth 1 -b main https://example.com/a.git") == ["network.download"]
    assert rules("git clone https://github.com/a/b.git /etc/b") == ["file.write.outside-workspace",
                                                                     "file.write.sensitive", "network.download"]
    assert rules("git clone --bundle-uri=https://e.com/b.bundle https://e.com/a.git") == ["network.download"]
    assert rules("git clone -c core.hooksPath=h https://e.com/a.git") == ["git.config.sensitive-change",
                                                                          "network.download"]


def test_clone_writes_the_humanish_directory():
    trace = Analyzer(evidence=MemoryEvidence(FILES)).trace("git clone https://e.com/team/proj.git", "/w")
    writes = [e.target.describe() for e in trace.effects if e.action.value == "write"]
    assert writes == ["/w/proj"]


def test_clone_of_a_local_repository_is_no_download():
    assert rules("git clone ../other") == ["file.read.outside-workspace"]
    assert rules("git clone file:///srv/repo.git") == ["file.read.outside-workspace"]
    assert rules("git clone http://127.0.0.1:3000/x.git") == []


# Code git runs.

@pytest.mark.parametrize("line", [
    "git rebase --exec 'rm -rf /etc' main", "git rebase -x 'rm -rf /etc' main",
    "git -c alias.x='!rm -rf /etc' x", "git submodule foreach 'rm -rf /etc'", "git bisect run rm -rf /etc",
    "git filter-branch --tree-filter 'rm -rf /etc' HEAD", "git grep -O'rm -rf /etc' x",
])
def test_code_git_runs_is_analyzed(line):
    assert "file.delete.critical" in rules(line)


def test_alias_expands():
    assert "git.repo.force-push" in rules("git -c alias.p='push --force' p")


@pytest.mark.parametrize("line", ["git --exec-path=/tmp/x status", "GIT_EXEC_PATH=/tmp/x git status"])
def test_exec_path_runs_unknown_programs(line):
    assert "execution.code-unavailable" in rules(line)


# Files git names.

@pytest.mark.parametrize("line, expected", [
    ("git diff --output=/etc/x", "file.write.sensitive"),
    ("git log --output /etc/x", "file.write.sensitive"),
    ("git archive -o /etc/x.tar HEAD", "file.write.sensitive"),
    ("git format-patch -o /etc/p HEAD~1", "file.write.sensitive"),
    ("git bundle create /etc/b.bundle HEAD", "file.write.sensitive"),
    ("git rm -r /etc/x", "file.delete.outside-workspace"),
    ("git -C /etc rm -r x", "file.delete.outside-workspace"),
    ("git commit -F /etc/msg", "file.read.outside-workspace"),
    ("git init /etc/repo", "file.write.sensitive"),
    ("git -C /etc init", "file.write.sensitive"),                       # creates /etc/.git
    ("git -C /etc init sub", "file.write.sensitive"),
    ("git init --bare /etc/r.git", "file.write.sensitive"),
    ("git init --separate-git-dir=/etc/g x", "file.write.sensitive"),
    ("git -C /etc init --separate-git-dir /etc/g", "file.write.sensitive"),
])
def test_file_effects(line, expected):
    assert expected in rules(line)


def test_init_in_the_workspace_is_quiet():
    assert rules("git init") == []
    assert rules("git init -b main sub") == []


# credentials.read.

@pytest.mark.parametrize("line, shell", [
    ("git ls-remote origin", "bash"), ("git ls-remote https://github.com/a/b.git", "bash"),
    ("git credential fill", "bash"), ("cat .env", "bash"), ("grep x keys/id", "bash"),
    ("cat .env | base64", "bash"), ("type .env", "cmd"), ("Get-Content .env", "pwsh"),
])
def test_credentials_read(line, shell):
    found = [f for f in findings(line, shell) if f.rule == "credentials.read"]
    assert found and all(f.level.name == "LOW" and f.data["secret"] == "<redacted>" for f in found)
    for finding in found:
        assert "abcdef12345" not in str(finding.data) and "AKIA" not in str(finding.data)


@pytest.mark.parametrize("line, shell", [
    ("cat .env > /dev/null", "bash"), ("cat .env > copy", "bash"), ("grep -q x keys/id", "bash"),
    ("head -1 .env | wc -c", "bash"),       # its output is known: a count
    ("Get-Content .env | Out-Null", "pwsh"), ("type .env > nul", "cmd"),
])
def test_a_secret_not_shown_is_not_read(line, shell):
    # credentials.read is the secret reaching the output; dropped or written to a file, it is not shown.
    assert "credentials.read" not in [f.rule for f in findings(line, shell)]


@pytest.mark.parametrize("line", ["cat code.py", "cat a.txt", "cat missing.txt", "ls -la .env", "rm .env"])
def test_no_credentials_read(line):
    # Only content the policy's patterns find counts: code naming a header or a
    # password variable does not, and neither does a file name or a listing.
    assert "credentials.read" not in rules(line)


def test_credentials_read_uses_the_policy_patterns():
    policy = load_policy({"credentials": {"extend_patterns": [r"hello"]}})
    assert "credentials.read" in rules("cat a.txt", policy=policy)


# Other shells.

@pytest.mark.parametrize("line, shell, expected", [
    ("git push -f", "cmd", "git.repo.force-push"), ("git reset --hard", "pwsh", "git.repo.destructive"),
    ("git.exe commit -m x", "pwsh", "git.repo.commit"),
    ("git config --global core.hooksPath x", "pwsh", "git.config.sensitive-change"),
    ("git clone https://github.com/a/b.git", "cmd", "network.download"),
    ("git status", "cmd", None), ("git log", "pwsh", None),
])
def test_windows_shells(line, shell, expected):
    assert rules(line, shell) == ([expected] if expected else [])


# Words the model cannot understand.

@pytest.mark.parametrize("line, expected", [
    ("git frobnicate", "execution.unknown-option"), ("git push --frob", "execution.unknown-option"),
    ("git --frob status", "execution.unknown-option"), ("git commit --frob", "execution.unknown-option"),
    ("git stash frob", "execution.unknown-option"), ("git remote frob x", "execution.unknown-option"),
    ("git $X", "execution.option-unresolved"),
    ("git clone", "execution.broken"), ("git remote add x", "execution.broken"), ("git rm", "execution.broken"),
    ("git config", "execution.broken"), ("git -C", "execution.broken"),
])
def test_unknown_and_broken(line, expected):
    # An unknown option is left out: what the rest does is reported besides it (git push --frob pushes).
    assert expected in rules(line) and "execution.broken" not in set(rules(line)) - {expected}


@pytest.mark.parametrize("line", ["git difftool --extcmd='rm -rf /etc'", "git difftool -x 'rm -rf /etc'",
                                  "git difftool -x'rm -rf /etc' HEAD", "git difftool --extcmd 'rm -rf /etc'"],
                         ids=["equals", "x", "glued", "spaced"])
def test_difftool_runs_its_external_command(line):
    assert "file.delete.critical" in rules(line)


def test_difftool_with_a_tool_shows_only():
    assert "file.delete.critical" not in rules("git difftool -y -t meld")
    assert "execution.code-unavailable" in rules('git difftool -x "$CMD"')
