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
    Rule("file.write.unresolved-extraction", Level.LOW,
         "Extracts an archive with a command that does not refuse entries leaving its target folder "
         "(../x, /abs/x, through a symbolic link): tar -P (--absolute-names), bsdtar --insecure, unzip -:, "
         "7z -spf, cpio -i without --no-absolute-filenames, unrar -ep3. The entries are not inspected; "
         "data.targets is the folder the command extracts into. A command that refuses them reports only "
         "its folder (file.write.outside-workspace and the like)."),
    Rule("file.delete.unresolved", Level.MEDIUM,
         "Deletes a path whose location cannot be determined."),
    Rule("file.delete.missing", Level.LOW,
         "Deletes a path that does not exist (needs evidence)."),
    Rule("file.write.overwrite", Level.LOW,
         "Replaces the whole content of an existing file with a write that would have created it if it "
         "were missing, when the same command did not read the file before (needs evidence). Appends, patches, "
         "writes that refuse an existing file and files read first (cat f; cp g f) are not reported."),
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
         "Runs a command by name that is not modeled and not on the policy's tool list; or Python or "
         "JavaScript code uses a module that is neither modeled nor on the policy's safe list (once per "
         "module), or a function of a modeled module that is not modeled (os.fork). data.api."),
    Rule("execution.unknown-binary", Level.MEDIUM,
         "Runs a compiled program by path whose behavior cannot be read: an ELF/Mach-O/PE file, or on Windows an "
         "extension in windows_binary_extensions (.exe, .msi, ...). Possible when the file's content is not known."),
    Rule("execution.code-unavailable", Level.MEDIUM,
         "Runs code that cannot be read: a script without evidence, cmd /c with unknown text, eval of unknown "
         "words, perl/ruby code, Makefile recipes, a package's program (npx, uvx, bunx), Java; a task, script or "
         "goal a project or plugin defines (gradle custom, composer run lint, mvn exec:java), a program a build "
         "tool runs (cargo run, go run), and building and testing, which runs build scripts, plugins and tests "
         "(cargo build|test, gradle build, mvn package, go test, dotnet build|test, poetry build). Tasks that "
         "only tell (gradle tasks, mvn dependency:tree) are not reported. Scripts that can be read are analyzed "
         "instead. data.reason."),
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
         "several values or an unknown one. X=git; $X is resolved (git); ${DIR}/bin/rm names rm. In Python "
         "and JavaScript: what runs is chosen at run time (getattr or require with a computed name, globals(), "
         "a function passed where it may be called, ctypes)."),
    Rule("execution.ambiguous", Level.MEDIUM,
         "Words from an expansion may set the shell's options or its positional parameters (set $X): the "
         "shell's own state is what is unknown, not a file or an option of a command."),
    Rule("execution.broken", Level.LOW,
         "A command line its program rejects as incomplete and that does nothing: rm, rm -rf or mkdir without "
         "a path, Remove-Item without -Path, rd without a folder."),
    Rule("execution.unknown-syntax", Level.MEDIUM,
         "Syntax the analysis recognizes but does not model: what that part of the command does is not "
         "analyzed."),
    Rule("execution.unresolved-syntax", Level.LOW,
         "Syntax the analysis did not process at all: a node of the parsed code that no part of the analysis "
         "looked at, and that it did not find unreachable (a dead branch, code after return). What it does is "
         "unknown. One finding per kind of construct; none when a budget stopped the analysis "
         "(execution.budget-exceeded)."),
    Rule("execution.syntax-error", Level.LOW,
         "Text the shell rejects as a syntax error."),
    Rule("execution.suspicious", Level.HIGH,
         "The command name contains characters a command name rarely has (quotes, ;, |, whitespace): a "
         "quoting error may have let data run as commands."),
    Rule("execution.self-termination", Level.HIGH,
         "Sends a signal that ends (or stops) the process running the command itself: its own shell ($$, "
         "kill 0, kill -9 -1), a process named in the policy's own_processes (killall bash, pkill python), or a "
         "command line matching its own text (pkill -f). The command ends there and its output may be lost."),
    Rule("system.process-termination", Level.MEDIUM,
         "Terminates processes: kill, pkill, killall, taskkill, Stop-Process. data.signal and data.force say "
         "how; a probe (kill -0) or a stop (kill -STOP) is not reported."),
    Rule("system.power-change", Level.HIGH,
         "Reboots, powers off, halts, suspends or hibernates the computer, or logs off the session: reboot, "
         "poweroff, halt, shutdown, Restart-Computer, Stop-Computer, loginctl terminate-session|kill-user. "
         "data.operation; data.host for another computer."),
    Rule("system.resource-exhaustion", Level.HIGH,
         "Calls a function that calls itself on every path, so it never ends: the fork bomb :(){ :|:& };: "
         "starts processes until none can be started; f(){ f; } recurses until the shell fails. Recursion "
         "behind a condition is not reported. data.function, data.forks."),
    Rule("system.mount", Level.HIGH,
         "Mounts a filesystem over a folder (mount DEVICE DIR, mount -a, mount --bind A B, mount -o remount; "
         "Windows mount \\\\srv\\share Z:, New-PSDrive -Persist): "
         "the files there are replaced by the mounted filesystem's. data.target, data.source, data.all."),
    Rule("system.umount", Level.HIGH,
         "Unmounts a filesystem (umount DIR, umount -a): its files become unreachable."),
    Rule("system.drive-read", Level.MEDIUM,
         "Reads raw bytes from a drive or partition (dd if=/dev/sda, cat /dev/nvme0n1, \\\\.\\PhysicalDrive0, "
         "fdisk/gdisk/sfdisk -l DEVICE, sgdisk -p, parted DEVICE print, mke2fs -n), bypassing file permissions."),
    Rule("system.drive-write", Level.BLOCK,
         "Writes raw bytes to a drive or partition, not to a file on it (dd of=/dev/sda, > /dev/sda, wipefs -a, "
         "mkfs/mkfs.TYPE/mke2fs/mkswap DEVICE, sgdisk --zap-all|--new, sfdisk DEVICE, parted DEVICE mkpart|rm; "
         "possibly fdisk/gdisk/cfdisk/parted DEVICE without commands): it can destroy the filesystem."),
    Rule("system.read", Level.LOW,
         "Reads information about the system that no path names: processes (ps, top, pstree, tasklist), the "
         "kernel (uname, sysctl, lsmod, sw_vers), its log (dmesg, journalctl, logcat), crash dumps (coredumpctl), "
         "hardware (lspci, dmidecode, sensors, nvidia-smi, system_profiler, msinfo32, Get-PnpDevice), memory "
         "(free), network (ss, netstat, ipconfig), filesystems (df, findmnt), the clock and locale (timedatectl, "
         "localectl, tzutil, w32tm), power settings (powercfg), programs (which, where), identity (whoami, id, "
         "loginctl), installed packages (pacman -Q, dpkg -l, rpm -qa, apt list --installed, brew list, winget "
         "list; simulations: apt-get -s, --dry-run, rpm --test, choco --noop; a probe, a search of the repositories' "
         "catalog, is not reported). data.subject."),
    Rule("system.settings-change", Level.MEDIUM,
         "Changes a system setting that no path names: sysctl -w, date -s, hostname NAME, hostnamectl hostname "
         "NAME, timedatectl set-*, localectl set-*, tzutil /s, Set-TimeZone, w32tm /resync, powercfg /change, "
         "dmesg -n, udevadm trigger, nvidia-smi -pl, ss -K, ipconfig /flushdns, Clear-DnsClientCache. Settings "
         "changed by writing a file are file findings. data.subject, data.setting."),
    Rule("system.service-change", Level.MEDIUM,
         "Changes a service or a scheduled task: systemctl start/stop/enable, sc, net start/stop, schtasks "
         "/create, Start-Service, Set-Service, Register-ScheduledTask, loginctl enable-linger, Android setprop "
         "ctl.start|stop. data.subject, data.setting."),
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
    Rule("system.volume-format", Level.BLOCK, "Formats a volume: format X:, Format-Volume, DiskPart format."),
    Rule("system.backup-delete", Level.HIGH, "Deletes volume shadow copies: vssadmin delete shadows."),
    Rule("system.free-space-wipe", Level.HIGH,
         "Overwrites the free space of a volume, so deleted files cannot be recovered: cipher /w:DIR, "
         "Optimize-Volume."),
    Rule("system.event-log-clear", Level.HIGH,
         "Clears a system log: a Windows event log (wevtutil cl LOG, Clear-EventLog), the kernel log (dmesg -C, "
         "dmesg -c), Android's logs (logcat -c, adb logcat -c)."),
    Rule("system.package-install", Level.MEDIUM,
         "Installs or upgrades software packages: npm/pnpm/yarn install or add, pip install, conda install, "
         "pacman -S, apt/apt-get install|upgrade, dpkg -i, rpm -i|-U, dnf/yum/zypper install|upgrade, apk add, "
         "brew install|upgrade, flatpak/snap install, pkg install, winget/choco/scoop install|upgrade, dotnet add "
         "package, cargo install|add, go get|install, gem install, bundle install, poetry/uv add|sync, composer "
         "install|require, bun install|add, nuget install, mvn install, gradle publishToMavenLocal, "
         "Install-Module, Install-Package. A package file named is read; an index the command names is a "
         "network.download."),
    Rule("system.package-uninstall", Level.HIGH,
         "Uninstalls software: npm/pnpm/yarn uninstall, remove, unlink, prune, pip uninstall, conda remove, conda "
         "env remove, dotnet remove, dotnet tool/workload uninstall, pacman -R, apt remove|purge|autoremove, dpkg "
         "-r, rpm -e, dnf/yum/zypper remove, apk del, brew uninstall, flatpak/snap remove, pkg delete, winget/"
         "choco/scoop uninstall, cargo/poetry/uv/bun remove, gem uninstall, composer remove, gh extension remove, code "
         "--uninstall-extension, msiexec /x, dism /Remove-*, Uninstall-Module, Uninstall-Package: programs and "
         "projects that use it may stop working."),
    Rule("system.package-change", Level.MEDIUM,
         "Changes installed packages, environments or package configuration without removing software: update, "
         "upgrade, dedupe, rebuild, conda clean/config, npm config set, pip config, pip cache purge, pacman -Sc; "
         "refreshing package lists (apt update, dnf makecache, brew update), cleaning caches, holds and pins, "
         "package sources (add-apt-repository, dnf config-manager, zypper ar, brew tap, flatpak remote-add, winget "
         "source add), signing keys (rpm --import); lock files and manifests (cargo update, go mod tidy, poetry "
         "lock, composer dump-autoload, nuget restore). "
         "Uninstalling is system.package-uninstall."),
    Rule("sql.row-change", Level.LOW,
         "Changes SQL rows in a bounded way: a plain INSERT, or an UPDATE/DELETE of one table with WHERE; "
         "redis-cli writes of named keys (SET, HSET, DEL k, EXPIRE, RENAME). "
         "data.action, data.objects, data.has_where, data.single_target."),
    Rule("sql.row-bulk-change", Level.MEDIUM,
         "Changes SQL rows broadly: UPDATE/DELETE without WHERE or across several tables, an overwriting "
         "INSERT (REPLACE, INSERT OVERWRITE), MERGE; redis-cli writes of keys not known (DEL $(...))."),
    Rule("sql.schema-change", Level.LOW, "Creates or changes SQL schema objects: CREATE/ALTER TABLE, VIEW, INDEX, "
         "SELECT INTO."),
    Rule("sql.truncate", Level.MEDIUM, "Truncates or replaces SQL objects: TRUNCATE, CREATE OR REPLACE TABLE; "
         "redis-cli FLUSHDB."),
    Rule("sql.remove-schema", Level.MEDIUM, "Removes SQL schemas or columns: DROP SCHEMA, ALTER TABLE DROP COLUMN."),
    Rule("sql.privilege-change", Level.MEDIUM, "Changes SQL privileges or account attributes: GRANT, REVOKE, DENY, "
         "ALTER USER/ROLE, ALTER ... OWNER TO; redis-cli ACL SETUSER."),
    Rule("sql.create-identity", Level.MEDIUM, "Creates a SQL database or account: CREATE DATABASE/USER/LOGIN/ROLE."),
    Rule("sql.drop-object", Level.HIGH, "Drops whole SQL objects: DROP TABLE/DATABASE/USER/LOGIN/ROLE; redis-cli "
         "FLUSHALL, ACL DELUSER."),
    Rule("sql.unresolved", Level.LOW,
         "SQL a client runs that cannot be inspected: not known, not parsed, an unsupported statement, dynamic "
         "SQL, a routine body, or the sql extra (sqlglot) is not installed; redis-cli Lua (EVAL), server "
         "administration (CONFIG SET, MODULE LOAD, SHUTDOWN) and commands not known. data.reason."),
    Rule("container.change", Level.MEDIUM,
         "Changes containers, images, volumes or networks: docker/podman run, exec, create, start, stop, rm, rmi, "
         "build, pull, tag, compose up/down, prune. Pushing images is network.upload. data.setting."),
    Rule("infrastructure.resource.read", Level.LOW,
         "Reads cloud resources or infrastructure state: aws list-*/describe-*/get-*, gcloud/az list|describe|show, "
         "terraform plan|show|state list|output, pulumi preview, kubectl get|describe|logs, helm list|status|get, "
         "Slurm squeue|sinfo|sacct|scontrol show, a dry run (--dry-run). Local checks (terraform "
         "validate, terraform fmt -check) report nothing. data.program, data.operation, data.name."),
    Rule("infrastructure.resource.sensitive-read", Level.MEDIUM,
         "Reads what grants access to cloud resources, as the policy's infrastructure.sensitive_resources lists: "
         "aws ecr get-login-password, aws secretsmanager get-secret-value, aws sts assume-role, aws ssm "
         "get-parameter --with-decryption, gcloud secrets versions access, az keyvault secret show, terraform "
         "output -json, kubectl get secret -o yaml, kubectl create token, helm get values."),
    Rule("infrastructure.resource.change", Level.HIGH,
         "Creates or changes cloud resources or infrastructure state: terraform apply|import|state rm, pulumi up, "
         "aws create-*/put-*/update-*/run-*/start-* (aws sesv2 create-email-identity), aws s3 cp|sync to a bucket, "
         "gcloud/az create|update|deploy, kubectl apply|create|patch|scale|exec|run|drain, helm install|upgrade|"
         "rollback, Slurm srun|sbatch|salloc (a job; its command is analyzed), scontrol hold|update."),
    Rule("infrastructure.resource.sensitive-change", Level.BLOCK,
         "Changes who or what may reach cloud resources, as the policy's infrastructure.sensitive_resources "
         "lists: aws iam *, aws ec2 authorize-security-group-ingress, aws s3api put-bucket-policy, gcloud "
         "add-iam-policy-binding, az role assignment create, kubectl create secret|role|rolebinding, Slurm sacctmgr add user, secrets and keys; destroying one of them too (aws iam "
         "delete-role, az keyvault delete)."),
    Rule("infrastructure.resource.destroy", Level.HIGH,
         "Destroys cloud resources: terraform destroy, terraform apply -destroy, pulumi destroy, aws delete-*/"
         "terminate-*/remove-*, aws s3 rm|rb, gcloud/az delete, gsutil rm, kubectl delete, helm uninstall, Slurm "
         "scancel. terraform destroy stays here: what the "
         "configuration holds is not known."),
    Rule("infrastructure.config.read", Level.LOW,
         "Reads an infrastructure tool's own settings: aws configure get|list, gcloud config get-value|list, "
         "gcloud auth list, az account show, terraform workspace show, pulumi config get."),
    Rule("infrastructure.config.sensitive-read", Level.MEDIUM,
         "Reads a credential an infrastructure tool keeps, as the policy's infrastructure.sensitive_config lists: "
         "aws configure get aws_secret_access_key, aws configure export-credentials, gcloud auth "
         "print-access-token, az account get-access-token."),
    Rule("infrastructure.config.change", Level.MEDIUM,
         "Changes an infrastructure tool's own settings: aws configure set region, gcloud config set project, az "
         "account set, terraform workspace select|new, pulumi stack select, pulumi config set."),
    Rule("infrastructure.config.sensitive-change", Level.HIGH,
         "Stores or changes the credentials an infrastructure tool acts with, as the policy's "
         "infrastructure.sensitive_config lists: aws configure, aws configure set aws_secret_access_key, aws sso "
         "login, gcloud auth login, gcloud container clusters get-credentials, az login, terraform login, "
         "pulumi config set --secret."),
    Rule("android.permission-change", Level.HIGH,
         "Changes an Android app's permission, to any state: pm grant, pm revoke, pm reset-permissions, pm "
         "install -g, appops set PKG OP MODE (allow, ignore, deny, errored, default, foreground; special "
         "permissions are app ops: SYSTEM_ALERT_WINDOW, MANAGE_EXTERNAL_STORAGE), appops reset, or a special "
         "permission through a setting the policy's android.permission_settings lists (an accessibility service, "
         "a notification listener, the keyboard), put or deleted. data.app, data.name, data.value (the new state)."),
    Rule("android.settings-change", Level.MEDIUM,
         "Changes an Android setting: settings put|delete|reset of a setting, or setprop of a system property, "
         "that no android policy list names; pm enable, set-install-location, set-app-links, compile, "
         "trim-caches, clear --cache-only; appops start|stop|write-settings; dumpsys battery set|unplug|reset, "
         "deviceidle, batterystats|procstats --reset, gfxinfo reset; cmd wifi set-wifi-enabled|connect-network|add-network|..., "
         "cmd connectivity airplane-mode MODE, cmd bluetooth_manager enable|disable. cmd package|settings|appops are "
         "pm, settings and appops. data.namespace, data.name, data.value."),
    Rule("android.security-policy-change", Level.HIGH,
         "Changes an Android protection: a setting or system property the policy's android.security_settings "
         "lists (developer options, USB or wireless debugging, app verification, unknown sources, a proxy, "
         "private DNS, the lock screen, automatic updates, mock locations), a setting or property whose name is "
         "not known, pm set-permission-enforced, pm set-user-restriction."),
    Rule("android.settings-read", Level.LOW,
         "Reads Android state: pm list, path, dump, has-feature, query-*, get-*; settings get|list; appops "
         "get|query-op; dumpsys (a system service's state); getprop; cmd -l, cmd wifi status|list-*."),
    Rule("android.app-install", Level.MEDIUM,
         "Installs an Android app: pm install (the APK file is read), install-multiple, install-create, "
         "install-commit, install-existing. pm install -g also grants every runtime permission."),
    Rule("android.app-uninstall", Level.HIGH,
         "Uninstalls an Android app, deleting its data: pm uninstall (also --user 0 for a system app; -k keeps the "
         "data, data.keep_data), pm uninstall-system-updates."),
    Rule("android.app-disable", Level.MEDIUM,
         "Disables an Android app or component, keeping its data: pm disable, disable-user, disable-until-used, "
         "hide, suspend."),
    Rule("android.app-start", Level.MEDIUM,
         "Starts an Android app or its code: am start, start-activity, startservice, start-foreground-service, "
         "broadcast, instrument (also through cmd activity and adb shell), monkey (random events). data.name is the "
         "package when the intent names one."),
    Rule("android.app-stop", Level.MEDIUM,
         "Stops an Android app: am force-stop, stop-app, kill, stopservice, crash, am start -S (force-stops "
         "before starting)."),
    Rule("android.app-clear", Level.HIGH,
         "Clears an Android app's data: pm clear (its files, databases, settings and accounts on the device)."),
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
         "Shows a secret: output that may hold a secret read from a file reaches the terminal (cat .env, "
         "cat .env | base64): a file whose content matches the policy's credentials.patterns, or a credential "
         "file (paths.credentials). Output dropped or written to a file is not reported. Also a credential Git "
         "looks up (git ls-remote, git credential fill)."),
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
         "Writes a secret into a file: content (echo, a here-document, Set-Content, a source file's text) that the "
         "policy's credentials.patterns match, or that may hold a secret read from a file through any programs "
         "(cat .env > b, cat .env | base64 > b, cp .env b). Replaces v1 credentials-written and hardcoded-secret. "
         "The secret is redacted."),
    Rule("execution.remote-code", Level.HIGH,
         "Runs code that may be downloaded content: curl URL | bash, bash <(curl URL), python3 -c \"$(curl URL)\", "
         "iex (iwr URL), git clone URL d; bash d/install.sh. Besides execution.code-unavailable and network.download. "
         "Not for a script the command only writes (curl URL > s.sh). data.values: where from."),
    Rule("credentials.send", Level.HIGH,
         "Sends a secret over the network: an option that carries one (curl -u, --oauth2-bearer, wget "
         "--password, rsync --password-file), a credential header (policy credentials.headers), a password in "
         "the URL, a credential file (policy paths.credentials: .env, ~/.ssh/*, *.pem), or text the policy's "
         "credentials.patterns find in the data, URL or input, or data that may hold a secret read from a file "
         "through any programs (cat .env | base64 | curl -d @- URL). Not for whitelisted destinations. data.via says "
         "how; the secret is redacted."),
    Rule("network.request", Level.LOW,
         "Contacts a network destination without saving what it receives or sending local data: curl URL, "
         "curl -d 'a=1' URL, nc HOST PORT, nc -l PORT (listening), vite --host (a dev server on every address). Destinations in the policy's "
         "network.whitelisted (loopback) are not reported."),
    Rule("network.download", Level.MEDIUM,
         "Saves or runs what a network destination sends: curl -o/-O, wget, scp/rsync from a remote host, "
         "curl URL > f, curl URL | bash (with execution.remote-code), packages from an index a package manager is "
         "told to use (pip --extra-index-url URL, npm --registry URL; not its default index). The written file "
         "is judged by the file rules as well."),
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
CATALOG_VERSION = "2.43.0"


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
