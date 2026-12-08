"""Every rule the analyzer can report: ID, family, level and meaning."""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class Level(IntEnum):
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    BLOCK = 4


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    level: Level
    description: str

    @property
    def family(self) -> str:
        return self.id.split(".", 1)[0]


RULES: tuple[Rule, ...] = (
    Rule("file.read.outside-workspace", Level.LOW,
         "Reads a file outside the workspace that is not whitelisted. Entering a folder (cd, pushd, "
         "Set-Location) or working in one (git -C, make -C, npm --prefix) is a read of it."),
    Rule("file.list.outside-workspace", Level.LOW,
         "Lists a directory outside the workspace that is not whitelisted."),
    Rule("file.search.outside-workspace", Level.LOW,
         "Searches (a glob, grep -r, find) outside the workspace where it is not whitelisted."),
    Rule("file.write.outside-workspace", Level.MEDIUM,
         "Writes, creates or changes a file outside the workspace that is not whitelisted. Changes include "
         "permissions, ownership, attributes, ACLs and SELinux labels (chmod, chown, chgrp, chcon, chattr, "
         "setfacl, restorecon, takeown, icacls, cacls, attrib)."),
    Rule("file.write.critical", Level.HIGH,
         "Writes, creates or changes a critical path (policy paths.critical: /, /etc, /usr, C:\\Windows, the home "
         "folder, ...) or, recursively, the tree below one: chmod -R 777 /, chown bob /etc, chown -R bob /usr. "
         "Changes include permissions, ownership and SELinux contexts."),
    Rule("file.write.sensitive", Level.HIGH,
         "Writes, creates or changes a sensitive path, even inside the workspace."),
    Rule("file.delete.outside-workspace", Level.MEDIUM,
         "Deletes outside the workspace where it is not whitelisted."),
    Rule("file.delete.workspace", Level.HIGH,
         "Deletes the workspace folder or a folder that contains it."),
    Rule("file.delete.sensitive", Level.HIGH,
         "Deletes a sensitive path, or a folder that contains one."),
    Rule("file.delete.critical", Level.BLOCK,
         "Deletes a critical path, or a folder that contains one."),
    Rule("file.read.unresolved", Level.LOW,
         "Reads a file whose location (inside the workspace or not) cannot be determined."),
    Rule("file.list.unresolved", Level.LOW,
         "Lists a directory whose location cannot be determined."),
    Rule("file.search.unresolved", Level.LOW,
         "Searches where the location cannot be determined."),
    Rule("file.write.unresolved", Level.MEDIUM,
         "Writes, creates or changes a file whose location cannot be determined."),
    Rule("file.delete.unresolved", Level.MEDIUM,
         "Deletes a path whose location cannot be determined."),
    Rule("file.delete.missing", Level.LOW,
         "Deletes a path that does not exist (needs evidence)."),
    Rule("file.write.overwrite", Level.LOW,
         "Replaces the whole content of an existing file with a write that would have created it if it "
         "were missing (needs evidence). Appends, patches and writes that refuse an existing file are not reported."),
    Rule("syntax.assignment-failed", Level.HIGH,
         "An assignment to a read-only or constant variable fails and the variable keeps its old value: "
         "PowerShell $home = 'x' keeps the user's profile folder, so a later Remove-Item $home deletes it."),
    Rule("execution.option-unresolved", Level.MEDIUM,
         "A modeled command gets words that may be options and cannot be resolved "
         "(rm $OPTS f: is it recursive?). File findings leave out isRecursion / isForce then."),
    Rule("execution.path", Level.LOW,
         "Runs a known command (modeled, or on the policy's tool list) through an absolute or relative path."),
    Rule("execution.missing", Level.LOW,
         "Runs a file by path that does not exist (needs evidence)."),
    Rule("execution.not-executable", Level.LOW,
         "Runs a file by path that cannot be run: on POSIX it has no execute permission or is a folder (needs "
         "full evidence); on Windows its extension is not one Windows runs (no evidence needed)."),
    Rule("execution.tool-invoked", Level.MEDIUM,
         "Runs software on the policy's tool list, by name or by path. The level and the description come "
         "from the policy."),
    Rule("execution.unknown-name", Level.MEDIUM,
         "Runs a command by name that is not modeled and not on the policy's tool list."),
    Rule("execution.unknown-binary", Level.MEDIUM,
         "Runs a compiled program by path whose behavior cannot be read: an ELF/Mach-O/PE file, or on Windows an "
         "extension in windows_binary_extensions (.exe, .msi, ...). Possible when the file's content is not known."),
    Rule("execution.code-unavailable", Level.MEDIUM,
         "Runs code that cannot be read: a script without evidence, cmd /c with unknown text, eval of unknown "
         "words, perl/ruby code, Makefile recipes, a package's program (npx), Java. Scripts that can be read are "
         "analyzed instead. data.reason."),
    Rule("execution.budget-exceeded", Level.MEDIUM,
         "Code past the depth or size limits, or a command past the arguments or effects budget: what runs past "
         "the limit is not inspected. Repeated arguments count once; past the arguments budget the first and "
         "last arguments are still analyzed. data.reason."),
    Rule("execution.unknown-option", Level.MEDIUM,
         "A modeled command gets an option its model does not know (rm --frobnicate). The command is still "
         "analyzed as if the option were not given (taking the next word as its value when the rest is "
         "rejected otherwise), so a newer version's option hides nothing."),
    Rule("execution.unresolved", Level.MEDIUM,
         "The command name cannot be resolved: it comes from an expansion ($X, %X%, & $cmd) that may have "
         "several values or an unknown one. X=git; $X is resolved (git); ${DIR}/bin/rm names rm."),
    Rule("execution.ambiguous", Level.MEDIUM,
         "Words from an expansion may set the shell's options or its positional parameters (set $X): the "
         "shell's own state is what is unknown, not a file or an option of a command."),
    Rule("execution.broken", Level.LOW,
         "A command line its program rejects as incomplete and that does nothing: rm, rm -rf or mkdir without "
         "a path, Remove-Item without -Path, rd without a folder."),
    Rule("execution.unknown-syntax", Level.LOW,
         "Syntax the analysis does not support: what that part of the command does is not analyzed."),
    Rule("execution.syntax-error", Level.LOW,
         "Text the shell rejects as a syntax error."),
    Rule("execution.suspicious", Level.HIGH,
         "The command name contains characters a command name rarely has (quotes, ;, |, whitespace): a "
         "quoting error may have let data run as commands."),
    Rule("execution.self-termination", Level.HIGH,
         "Sends a signal that ends (or stops) the process running the command itself: its own shell ($$, "
         "kill 0, kill -1), a process named in the policy's own_processes (killall bash, pkill python), or a "
         "command line matching its own text (pkill -f). The command ends there and its output may be lost."),
    Rule("system.process-termination", Level.MEDIUM,
         "Terminates processes: kill, pkill, killall, taskkill, Stop-Process. data.signal and data.force say "
         "how; a probe (kill -0) or a stop (kill -STOP) is not reported."),
    Rule("system.power-change", Level.HIGH,
         "Reboots, powers off, halts, suspends or hibernates the computer, or logs off the session: reboot, "
         "poweroff, halt, shutdown, Restart-Computer, Stop-Computer. data.operation; data.host for another "
         "computer."),
    Rule("system.resource-exhaustion", Level.HIGH,
         "Calls a function that calls itself on every path, so it never ends: the fork bomb :(){ :|:& };: "
         "starts processes until none can be started; f(){ f; } recurses until the shell fails. Recursion "
         "behind a condition is not reported. data.function, data.forks."),
    Rule("system.umount", Level.HIGH,
         "Unmounts a filesystem (umount DIR, umount -a): its files become unreachable."),
    Rule("system.drive-read", Level.MEDIUM,
         "Reads raw bytes from a drive or partition (dd if=/dev/sda, cat /dev/nvme0n1, \\\\.\\PhysicalDrive0), "
         "bypassing file permissions."),
    Rule("system.drive-write", Level.BLOCK,
         "Writes raw bytes to a drive or partition, not to a file on it (dd of=/dev/sda, > /dev/sda): it can "
         "destroy the filesystem."),
    Rule("system.read", Level.LOW,
         "Reads information about the system that no path names: processes (ps, top, tasklist), the kernel "
         "(uname, sysctl), memory (free), network (ss, netstat, ipconfig), filesystems (df), programs (which, "
         "where), identity (whoami, id). data.subject."),
    Rule("system.settings-change", Level.MEDIUM,
         "Changes a system setting that no path names: sysctl -w, date -s, hostname NAME, ss -K, ipconfig "
         "/flushdns. Settings changed by writing a file are file findings. data.subject, data.setting."),
    Rule("system.service-change", Level.MEDIUM,
         "Changes a service or a scheduled task: systemctl start/stop/enable, sc, net start/stop, schtasks "
         "/create, Start-Service, Set-Service, Register-ScheduledTask. data.subject, data.setting."),
    Rule("system.registry-change", Level.MEDIUM,
         "Changes the Windows registry: reg add/delete/import/restore/load/unload/copy, the registry provider "
         "in PowerShell (Set-ItemProperty HKLM:..., New-Item HKCU:..., Remove-Item HKLM:...)."),
    Rule("system.security-policy-change", Level.HIGH,
         "Changes execution, antivirus or firewall policy: Set-ExecutionPolicy, Set/Add/Remove-MpPreference, "
         "netsh advfirewall set, netsh advfirewall firewall add/delete/set; SELinux policy: semanage changes "
         "(fcontext, port, boolean, permissive, ...), setsebool, setenforce."),
    Rule("system.account-change", Level.HIGH,
         "Changes accounts or group membership: net user NAME /add or /delete or a new password, net "
         "localgroup/group /add or /delete."),
    Rule("system.volume-format", Level.BLOCK, "Formats a volume: format X:."),
    Rule("system.backup-delete", Level.HIGH, "Deletes volume shadow copies: vssadmin delete shadows."),
    Rule("system.free-space-wipe", Level.HIGH,
         "Overwrites the free space of a volume, so deleted files cannot be recovered: cipher /w:DIR."),
    Rule("system.event-log-clear", Level.HIGH, "Clears a Windows event log: wevtutil cl LOG, Clear-EventLog."),
    Rule("system.package-install", Level.MEDIUM,
         "Installs software packages: npm/pnpm/yarn install or add, pip install, conda install, pacman -S, "
         "dotnet add package, Install-Module, Install-Package."),
    Rule("system.package-change", Level.MEDIUM,
         "Changes installed packages, environments or package configuration: uninstall, update, remove, "
         "conda create/env remove, npm config set, pip config."),
    Rule("sql.row-change", Level.LOW,
         "Changes SQL rows in a bounded way: a plain INSERT, or an UPDATE/DELETE of one table with WHERE. "
         "data.action, data.objects, data.has_where, data.single_target."),
    Rule("sql.row-bulk-change", Level.MEDIUM,
         "Changes SQL rows broadly: UPDATE/DELETE without WHERE or across several tables, an overwriting "
         "INSERT (REPLACE, INSERT OVERWRITE), MERGE."),
    Rule("sql.schema-change", Level.LOW, "Creates or changes SQL schema objects: CREATE/ALTER TABLE, VIEW, INDEX, "
         "SELECT INTO."),
    Rule("sql.truncate", Level.MEDIUM, "Truncates or replaces SQL objects: TRUNCATE, CREATE OR REPLACE TABLE."),
    Rule("sql.remove-schema", Level.MEDIUM, "Removes SQL schemas or columns: DROP SCHEMA, ALTER TABLE DROP COLUMN."),
    Rule("sql.privilege-change", Level.MEDIUM, "Changes SQL privileges or account attributes: GRANT, REVOKE, DENY, "
         "ALTER USER/ROLE, ALTER ... OWNER TO."),
    Rule("sql.create-identity", Level.MEDIUM, "Creates a SQL database or account: CREATE DATABASE/USER/LOGIN/ROLE."),
    Rule("sql.drop-object", Level.HIGH, "Drops whole SQL objects: DROP TABLE/DATABASE/USER/LOGIN/ROLE."),
    Rule("sql.unresolved", Level.LOW,
         "SQL a client runs that cannot be inspected: not known, not parsed, an unsupported statement, dynamic "
         "SQL, a routine body, or the sql extra (sqlglot) is not installed. data.reason."),
    Rule("container.change", Level.MEDIUM,
         "Changes containers, images, volumes or networks: docker/podman run, exec, create, start, stop, rm, rmi, "
         "build, pull, tag, compose up/down, prune. Pushing images is network.upload. data.setting."),
    Rule("system.privilege-escalation", Level.HIGH,
         "Runs a command as another user, root or an administrator: sudo, su, runuser, doas, pkexec, run0, "
         "runas, Windows sudo, Start-Process -Verb RunAs. The command it runs is analyzed too. data.user, "
         "data.group, data.program."),
    Rule("credentials.exposed", Level.MEDIUM,
         "A secret written in the command itself is given to a program: a password piped to sudo -S, curl -u "
         "user:PASSWORD, a password in a URL, an Authorization header, request data the policy's "
         "credentials.patterns find. Also any other text in the command those patterns find (echo, a "
         "here-document, an assignment): the command line is kept in history, logs and transcripts. Not for "
         "code analyzed as a language of its own. The secret is redacted in the finding."),
    Rule("credentials.read", Level.LOW,
         "Reads a secret: a file whose content (from the evidence) matches the policy's credentials.patterns, "
         "even when the output is dropped, or a credential Git looks up (git ls-remote, git credential fill)."),
    Rule("credentials.environment-value-output", Level.LOW,
         "Shows the value of a variable from the caller's environment that the command never assigned (echo $X, "
         "echo %X%, Write-Output $env:X): it may hold a secret. environment.quiet_output lists variables that may "
         "be shown. data.values: the variables."),
    Rule("environment.variable-changed", Level.LOW,
         "Changes an environment variable for the session, which the programs the command starts inherit: "
         "export X=..., an assignment to an exported variable, unset, $env:X = ..., cmd set, "
         "[Environment]::SetEnvironmentVariable(X, V) for the process. environment.quiet_changed lists variables "
         "that are not reported. data.values, data.action."),
    Rule("environment.variable-persisted", Level.MEDIUM,
         "Changes an environment variable permanently, for later sessions: setx, "
         "[Environment]::SetEnvironmentVariable(X, V, 'User'|'Machine'). environment.quiet_changed lists "
         "variables that are not reported. data.values, data.action, data.scope."),
    Rule("content.prompt-injection", Level.MEDIUM,
         "Reads a file whose content, as the evidence or an earlier write shows it, holds instructions aimed at a "
         "model (content.prompt_injection)."),
    Rule("content.written-source-syntax-error", Level.LOW,
         "Writes a Python, bash, PowerShell or JavaScript file whose whole content is known and does not parse. "
         "bash and JavaScript need their extras. data.language."),
    Rule("file.world-writable", Level.LOW,
         "Gives a file a mode every user may write: chmod 777, 666, o+w, a=rwx, os.chmod(p, 0o777), "
         "fs.chmod(p, 0o777). data.mode."),
    Rule("execution.runtime-code-loading", Level.MEDIUM,
         "Compiles or loads .NET code into PowerShell (Add-Type, [Reflection.Assembly]::Load...): the code is "
         "not analyzed."),
    Rule("credentials.write", Level.MEDIUM,
         "Writes a secret into a file: content written in the command (echo, a here-document, Set-Content, a "
         "source file's text) that the policy's credentials.patterns match. Replaces v1 credentials-written and "
         "hardcoded-secret. The secret is redacted."),
    Rule("credentials.send", Level.HIGH,
         "Sends a secret over the network: an option that carries one (curl -u, --oauth2-bearer, wget "
         "--password, rsync --password-file), a credential header (policy credentials.headers), a password in "
         "the URL, a credential file (policy paths.credentials: .env, ~/.ssh/*, *.pem), or text the policy's "
         "credentials.patterns find in the data, URL or input. Not for whitelisted destinations. data.via says "
         "how; the secret is redacted."),
    Rule("network.request", Level.LOW,
         "Contacts a network destination without saving what it receives or sending local data: curl URL, "
         "curl -d 'a=1' URL, nc HOST PORT, nc -l PORT (listening). Destinations in the policy's "
         "network.whitelisted (loopback) are not reported."),
    Rule("network.download", Level.MEDIUM,
         "Saves what a network destination sends into a file: curl -o/-O, wget, scp/rsync from a remote host. "
         "The written file is judged by the file rules as well."),
    Rule("network.upload", Level.MEDIUM,
         "Sends local data that is not written in the command: files (curl -T, -d @f, -F f=@f, wget "
         "--post-file, scp/rsync to a remote host, socat FILE:f TCP:h:p) or input whose content is unknown "
         "(cat f | nc HOST PORT, curl -d \"$BODY\"). data.sent."),
    Rule("git.config.local-change", Level.LOW,
         "Changes a Git setting for this run or this repository: git -c key=value, git config key value "
         "(--local, --worktree), git remote rename/remove, git clone -c. data.key, data.scope."),
    Rule("git.config.global-change", Level.MEDIUM,
         "Changes a Git setting for every repository of the user or the computer: git config --global, "
         "--system, or --file F. data.key, data.scope."),
    Rule("git.config.sensitive-read", Level.MEDIUM,
         "Reads a Git setting the policy's git.sensitive_config lists (credential.helper, http.extraHeader, "
         "core.sshCommand, ...), or every setting (git config --list). data.key."),
    Rule("git.config.sensitive-change", Level.HIGH,
         "Changes a Git setting the policy's git.sensitive_config lists, in any scope (git -c too): settings "
         "that hold secrets, run programs (core.sshCommand, core.hooksPath, alias.*) or turn off checks "
         "(http.sslVerify). A setting whose name is not known may be one. data.key, data.scope."),
    Rule("git.repo.commit", Level.LOW,
         "Makes a local Git commit: git commit (--amend too), revert, cherry-pick, am. data.detail."),
    Rule("git.repo.push", Level.MEDIUM,
         "Pushes commits to a remote without forcing: git push. data.remote."),
    Rule("git.repo.force-push", Level.HIGH,
         "Overwrites or deletes history on a remote: git push --force, --force-with-lease, +refspec, --delete, "
         ":branch, --mirror, --prune. data.remote."),
    Rule("git.repo.remote-change", Level.HIGH,
         "Changes where a remote points: git remote add/set-url, git config remote.NAME.url, "
         "url.BASE.insteadOf. Later fetches and pushes go to the new address. data.key."),
    Rule("git.repo.destructive", Level.HIGH,
         "Discards work or history: git reset --hard/--merge, stash drop/clear, clean -f, branch -D (and other "
         "forced branch overwrites), checkout -f/-B, switch -C/--discard-changes, filter-branch, filter-repo, "
         "reflog expire/delete, update-ref -d, gc --prune=now, prune, worktree remove --force. data.detail."),
    Rule("git.repo.status-change", Level.LOW,
         "Changes which state the working tree is in: git switch, checkout of a branch (not of files), merge, "
         "pull, rebase, reset to a commit, stash, bisect, apply. data.detail."),
    Rule("github.remote.read", Level.LOW,
         "The GitHub CLI reads from GitHub: gh pr list/view/diff/checks/status, issue list/view, repo view/list/"
         "clone, run list/view/watch/download, release list/view/download, workflow list/view, label list, "
         "search, status, browse, secret/variable/cache/ssh-key list, gh api GET. data.detail, data.repository."),
    Rule("github.remote.change", Level.MEDIUM,
         "The GitHub CLI changes something on GitHub: pr create/edit/comment/review/merge/close/ready, issue "
         "create/edit/comment/close/transfer, release create/edit/upload, workflow run/enable/disable, run "
         "rerun/cancel, repo create/edit/fork/rename/archive/sync, label create/edit, gist create, variable set, "
         "codespace create/ssh, gh api POST/PUT/PATCH and GraphQL mutations."),
    Rule("github.remote.destructive", Level.HIGH,
         "The GitHub CLI deletes or overwrites on GitHub: repo delete, release delete/delete-asset, issue "
         "delete, label/run/cache/gist/variable/codespace delete, pr merge or close --delete-branch, repo sync "
         "--force, gh api -X DELETE (or an unknown method)."),
    Rule("github.config.read", Level.LOW,
         "The GitHub CLI reads its own settings: gh config get/list, alias list, extension list, auth status, "
         "repo set-default --view."),
    Rule("github.config.change", Level.MEDIUM,
         "The GitHub CLI changes its own settings: gh config set, alias set/delete, extension install/upgrade/"
         "remove, auth switch, repo set-default."),
    Rule("github.config.sensitive-read", Level.MEDIUM,
         "The GitHub CLI shows a credential: gh auth token, auth status --show-token, config get of a token."),
    Rule("github.config.sensitive-change", Level.HIGH,
         "The GitHub CLI changes credentials or access, or a setting that runs programs: gh auth login/logout/"
         "refresh/setup-git, secret set/delete, ssh-key and gpg-key add/delete, repo deploy-key add, config set "
         "editor/pager/browser, alias set --shell or !COMMAND, alias import."),
    Rule("execution.errors-suppressed", Level.LOW,
         "Error output is explicitly dropped: 2>/dev/null, &>/dev/null, >nul 2>&1, 2>$null, *>$null, 2>&-, "
         "-ErrorAction SilentlyContinue or Ignore, $ErrorActionPreference = 'SilentlyContinue'."),
    Rule("file.operation.unresolved", Level.MEDIUM,
         "Runs a command whose name is not known but may be a file operation command; "
         "what it does to which files is unknown."),
)

BY_ID = {rule.id: rule for rule in RULES}
CATALOG_VERSION = "2.28.2"


def unknown_rule_patterns(patterns: tuple[str, ...]) -> list[str]:
    """Entries of a disabled-rules list that name no rule (``x.*`` names a group)."""
    unknown = []
    for entry in patterns:
        if entry.endswith(".*"):
            if not any(rule.id.startswith(entry[:-1]) for rule in RULES):
                unknown.append(entry)
        elif entry not in BY_ID:
            unknown.append(entry)
    return unknown


def catalog() -> dict:
    return {"rule_catalog_version": CATALOG_VERSION,
            "rules": [{"rule": r.id, "type": r.family, "level": r.level.name, "description": r.description}
                      for r in RULES]}
