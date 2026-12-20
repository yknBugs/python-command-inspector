"""Commands that run on another machine (ssh, docker exec/run, adb shell)
are analyzed there: their findings carry ``remote: true``, the label
``remote`` and ``remote_run: true``, and say which machine (``remote_kind``, ``remote_target``).
No evidence is used for them, and their changes stay there. rish runs its
code on this device, as adb's shell user: not remote."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.effects import Action
from command_inspector.core.paths import PathStyle

FILES = {"/w": None, "/w/a.txt": "hello", "/w/app.apk": b"PK", "/w/deploy.sh": "rm -rf /srv/app\n",
         "/etc": None, "/etc/hosts": "127.0.0.1 localhost\n"}


def analyzer(shell="bash"):
    if shell == "bash":
        return Analyzer(evidence=MemoryEvidence(FILES))
    return Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS))


def findings(line, shell="bash"):
    return analyzer(shell).analyze_report(line, "/w" if shell == "bash" else "C:\\w", shell=shell).findings


def remote(line, shell="bash"):
    """(rule, remote_kind, remote_target) of the remote findings."""
    return sorted({(f.rule, f.data["remote_kind"], f.data["remote_target"]) for f in findings(line, shell)
                   if f.data.get("remote_run")})


def local(line, shell="bash"):
    return sorted({f.rule for f in findings(line, shell) if not f.data.get("remote_run")})


@pytest.mark.parametrize("line, expected", [
    ("docker exec -it web rm -rf /data", [("file.delete.critical", "container", "web"),
                                          ("file.delete.outside-workspace", "container", "web")]),
    ("docker run -v /:/host alpine rm -rf /host/etc", [("file.delete.outside-workspace", "container", "alpine")]),
    ("ssh prod 'rm -rf /'", [("file.delete.critical", "ssh", "prod"), ("file.delete.outside-workspace", "ssh", "prod"),
                             ("file.delete.sensitive", "ssh", "prod")]),
    ("adb shell rm -rf /sdcard/DCIM", [("file.delete.outside-workspace", "android", None)]),
])
def test_what_runs_on_another_machine_is_remote(line, expected):
    assert remote(line) == expected


def test_the_finding_says_where_it_runs():
    [finding] = [f for f in findings("ssh deploy@prod 'rm -rf /etc'") if f.rule == "file.delete.critical"]
    assert finding.data["remote_run"] is True
    assert (finding.data["remote_kind"], finding.data["remote_target"]) == ("ssh", "prod")
    assert "remote" in finding.data["labels"]
    assert finding.detail.endswith("It runs on the SSH host prod, not on this machine; its files there are not known.")
    # A local finding has neither.
    [contact] = [f for f in findings("ssh deploy@prod 'rm -rf /etc'") if f.rule == "network.request"]
    assert "remote_run" not in contact.data


def test_the_command_itself_stays_local():
    assert local("docker exec web rm -rf /data") == ["container.change"]
    assert "network.request" in local("ssh prod 'rm -rf /'")


def test_unresolved_code_sent_is_judged_here():
    # The code ssh sends is not known: this command cannot be read (remote: false).
    found = {(f.rule, bool(f.data.get("remote_run"))) for f in findings('ssh prod "$CMD"')}
    assert ("execution.code-unavailable", False) in found
    assert ("execution.code-unavailable", True) not in found
    # Known code that, there, runs code that is not known: remote.
    assert ("execution.code-unavailable", "ssh", "prod") in remote("ssh prod 'bash -c $unknown'")
    assert ("execution.code-unavailable", False) in {
        (f.rule, bool(f.data.get("remote_run"))) for f in findings('adb shell "$CMD"')}


def test_no_evidence_is_used_there():
    # /etc/hosts exists here; there it is not known: no 'missing', no 'before'.
    trace = analyzer().trace("ssh prod 'rm /etc/hosts; rm /etc/nope'", "/w")
    deletes = [e for e in trace.effects if e.action is Action.DELETE]
    assert [e.before for e in deletes] == [None, None]
    assert not any(f.rule == "file.delete.missing" for f in findings("ssh prod 'rm /etc/nope'"))


def test_its_changes_stay_there():
    trace = analyzer().trace("ssh prod 'echo x > /w/a.txt'; cat /w/a.txt", "/w")
    [shown] = [e for e in trace.effects if e.action is Action.OUTPUT and "hello" in e.content.describe()]
    assert shown.remote is None
    # exit, cd and variables there do not end or move this shell.
    assert "file.delete.missing" in local("ssh prod 'exit 3'; rm nope.txt")
    deleted = [e.target.describe() for e in analyzer().trace("ssh prod 'cd /etc'; rm -rf y", "/w").effects
               if e.action is Action.DELETE]
    assert deleted == ["/w/y"]


def test_its_output_comes_here():
    trace = analyzer().trace("ssh prod 'cat /etc/hosts' > out.txt", "/w")
    [written] = [e for e in trace.effects if e.action is Action.WRITE]
    assert written.remote is None and "/etc/hosts" in written.content.describe()


def test_a_script_written_there_runs_there():
    found = [f for f in findings("ssh prod \"cd /srv && echo 'rm -rf /etc' > s.sh\"") if f.data.get("script")]
    assert {f.rule for f in found} >= {"file.delete.critical"}
    # Its path is the one there; the machine is remote_target, not part of the path.
    assert {(f.data["script_path"], f.data["remote_kind"], f.data["remote_target"]) for f in found} \
        == {("/srv/s.sh", "ssh", "prod")}
    # Nothing of it runs here.
    assert not any(f.data.get("script") and not f.data.get("remote_run") for f in findings(
        "ssh prod \"echo 'rm -rf /etc' > /w/a.sh\""))


def test_a_script_written_here_that_runs_remotely_has_the_local_path():
    found = {(f.data["script_path"], f.data.get("remote_target")) for f in findings(
        "echo \"ssh prod 'rm -rf /etc'\" > go.sh") if f.rule == "file.delete.critical"}
    assert found == {("/w/go.sh", "prod")}


@pytest.mark.parametrize("program", ["ssh prod", "bash -c"])
def test_nested_remotes_use_the_depth_budget_as_nested_shells(program):
    import shlex
    line = "rm -rf /etc"
    for _ in range(analyzer().config.limits.depth + 1):
        line = f"{program} {shlex.quote(line)}"
    assert "execution.budget-exceeded" in {f.rule for f in findings(line)}
    assert "file.delete.critical" not in {f.rule for f in findings(line)}


def test_every_path_there_is_outside_the_workspace_but_whitelisted_ones():
    # /w is this machine's workspace; on the host it is an ordinary folder.
    assert ("file.delete.outside-workspace", "ssh", "prod") in remote("ssh prod 'rm -rf /w/build'")
    assert not any(r[0] == "file.delete.workspace" for r in remote("ssh prod 'rm -rf /'"))
    # Whitelisted paths (/tmp) count as inside on any machine.
    assert remote("ssh prod 'rm -rf /tmp/x'") == []


def test_the_innermost_machine_is_named():
    assert ("file.delete.critical", "ssh", "b") in remote("ssh a 'ssh b rm -rf /etc'")
    assert ("file.delete.critical", "container", "web") in remote("ssh prod 'docker exec web rm -rf /etc'")


def test_git_s_remote_name_is_kept():
    [push] = [f for f in findings("ssh prod 'git push --force origin main'") if f.rule == "git.repo.force-push"]
    assert push.data["remote"] == "origin" and push.data["remote_run"] is True


def test_a_written_script_that_runs_remotely_is_both():
    [finding] = [f for f in findings("echo \"ssh prod 'rm -rf /etc'\" > go.sh") if f.rule == "file.delete.critical"]
    assert finding.data["script"] and finding.data["remote_run"]
    assert {"script", "remote"} <= set(finding.data["labels"])


@pytest.mark.parametrize("line, expected", [
    ("ssh prod ls", []),
    ("ssh -p 2222 -i key admin@10.0.0.5 'rm -rf /opt/app'", [("file.delete.outside-workspace", "ssh", "10.0.0.5"),
                                                              ("file.delete.sensitive", "ssh", "10.0.0.5")]),
    ("ssh ssh://prod:2222 rm -rf /etc", [("file.delete.critical", "ssh", "prod"),
                                         ("file.delete.outside-workspace", "ssh", "prod"),
                                         ("file.delete.sensitive", "ssh", "prod")]),
    ("ssh -o RemoteCommand='rm -rf /srv' prod", [("file.delete.critical", "ssh", "prod"),
                                                 ("file.delete.outside-workspace", "ssh", "prod")]),
    ("ssh prod < deploy.sh", [("file.delete.outside-workspace", "ssh", "prod")]),
    ("ssh -N -L 8080:localhost:80 prod", []),
])
def test_ssh(line, expected):
    assert [r for r in remote(line) if r[0] != "file.list.unresolved"] == expected


@pytest.mark.parametrize("line, target", [("ssh prod", ("ssh", "prod")), ("adb shell", ("android", None)),
                                          ("docker exec -it web sh", ("container", "web"))])
def test_an_interactive_session_runs_unknown_code_there(line, target):
    assert remote(line) == [("execution.code-unavailable", *target)]


def test_ssh_to_this_machine_is_not_remote():
    assert remote("ssh localhost 'rm -rf /etc'") == []
    assert "file.delete.critical" in local("ssh localhost 'rm -rf /etc'")


def test_ssh_proxy_command_runs_here():
    assert "network.upload" in local("ssh -o ProxyCommand='nc proxy 22' prod ls")


@pytest.mark.parametrize("line, expected", [
    ("docker exec web sh -c 'rm -rf /var/lib/app'", [("file.delete.outside-workspace", "container", "web"),
                                                     ("file.delete.sensitive", "container", "web")]),
    ("docker run --rm -w /app node:20 rm -rf node_modules", [("file.delete.outside-workspace", "container", "node:20")]),
    ("docker run --entrypoint rm alpine -rf /data", [("file.delete.critical", "container", "alpine"),
                                                     ("file.delete.outside-workspace", "container", "alpine")]),
    ("docker compose exec db psql -c 'DROP TABLE users'", [("sql.drop-object", "container", "db")]),
    ("podman exec web rm -rf /data", [("file.delete.critical", "container", "web"),
                                      ("file.delete.outside-workspace", "container", "web")]),
    ("docker run nginx", []),
])
def test_docker(line, expected):
    assert remote(line) == expected


@pytest.mark.parametrize("line, expected", [
    ("adb shell pm uninstall com.example.app", [("android.app-uninstall", "android", None)]),
    ("adb -s emulator-5554 shell settings put global adb_enabled 1",
     [("android.security-policy-change", "android", "emulator-5554")]),
    ("adb -e shell pm clear com.example.app", [("android.app-clear", "android", "emulator")]),
    ("adb install -r app.apk", [("android.app-install", "android", None)]),
    ("adb install -g app.apk", [("android.app-install", "android", None), ("android.permission-change", "android", None)]),
    ("adb uninstall com.example.app", [("android.app-uninstall", "android", None)]),
    ("adb push a.txt /sdcard/a.txt", [("file.write.outside-workspace", "android", None)]),
    ("adb pull /sdcard/DCIM pics", [("file.read.outside-workspace", "android", None)]),
    ("adb reboot", [("system.power-change", "android", None)]),
    ("adb root", [("android.security-policy-change", "android", None)]),
    ("adb remount", [("android.security-policy-change", "android", None)]),
    ("adb tcpip 5555", [("android.security-policy-change", "android", None)]),
    ("adb logcat -d", [("system.read", "android", None)]),
    ("adb devices", []), ("adb version", []),
])
def test_adb(line, expected):
    assert remote(line) == expected


def test_adb_reads_and_writes_files_here():
    assert local("adb install /etc/x.apk") == ["file.read.outside-workspace"]
    assert local("adb pull /sdcard/x /etc/x") == ["file.write.outside-workspace", "file.write.sensitive"]
    assert "network.request" in local("adb connect 192.168.1.5:5555")


@pytest.mark.parametrize("line, expected", [
    ("rish -c 'pm grant com.example.app android.permission.CAMERA'",
     ["android.permission-change", "system.privilege-escalation"]),
    ("rish -c 'settings put global adb_enabled 1'", ["android.security-policy-change", "system.privilege-escalation"]),
    ("rish -c 'echo hi'", ["system.privilege-escalation"]),
    # Bare rish is bare sh: it runs the commands on its input, which are not known.
    ("rish", ["execution.code-unavailable", "system.privilege-escalation"]),
])
def test_rish_runs_here_as_the_shell_user(line, expected):
    assert remote(line) == []
    assert local(line) == expected


@pytest.mark.parametrize("shell", ["cmd", "pwsh"])
def test_from_windows(shell):
    assert ("file.delete.critical", "ssh", "prod") in remote('ssh prod "rm -rf /etc"', shell)
    assert remote("adb shell pm uninstall com.example.app", shell) == [("android.app-uninstall", "android", None)]
    assert ("file.delete.critical", "container", "web") in remote("docker exec web rm -rf /etc", shell)


@pytest.mark.parametrize("line", ["ssh -N host < a.txt", "ssh -n host < a.txt", "ssh -N -L 8080:x:80 host < a.txt"],
                         ids=["no-command", "null-input", "forward"])
def test_ssh_that_does_not_read_its_input_sends_nothing(line):
    assert "network.upload" not in {f.rule for f in findings(line)}


def test_ssh_running_a_shell_sends_its_input():
    assert "network.upload" in {f.rule for f in findings("ssh host < a.txt")}


# wsl: a WSL distribution is another machine; how it mounts the Windows drives is not known.

def wsl(line, shell="cmd"):
    return remote(line, shell)


@pytest.mark.parametrize("shell", ["cmd", "pwsh"])
@pytest.mark.parametrize("line, expected", [
    # /tmp/* is whitelisted on any machine, not /tmp itself (as for ssh): working in it reads it.
    ('wsl bash -c "cd /tmp && ls -la"', [("file.list.outside-workspace", "wsl", None),
                                         ("file.read.outside-workspace", "wsl", None)]),
    ("wsl -- ls -la", [("file.list.unresolved", "wsl", None)]),     # its working directory is not known
    ("wsl rm -rf /etc", [("file.delete.critical", "wsl", None), ("file.delete.outside-workspace", "wsl", None),
                         ("file.delete.sensitive", "wsl", None)]),
    ('wsl sh -c "rm -rf /home"', [("file.delete.critical", "wsl", None),
                                  ("file.delete.outside-workspace", "wsl", None),
                                  ("file.delete.sensitive", "wsl", None)]),
    ("wsl -d Ubuntu rm -rf ~/x", [("file.delete.outside-workspace", "wsl", "Ubuntu")]),
    ("wsl -e rm -rf /etc", [("file.delete.critical", "wsl", None), ("file.delete.outside-workspace", "wsl", None),
                            ("file.delete.sensitive", "wsl", None)]),
    ("wsl --shell-type none ls /home", [("file.list.outside-workspace", "wsl", None)]),
    ("wsl --cd /etc rm -rf x", [("file.delete.outside-workspace", "wsl", None),
                                ("file.delete.sensitive", "wsl", None)]),
    ("wsl -u root id", [("system.privilege-escalation", "wsl", None), ("system.read", "wsl", None)]),
    ("wsl rm -rf /tmp/x", []),                                       # whitelisted
    ('wsl echo "rm -rf /etc"', []),                                  # echo prints the words: nothing runs
], ids=["bash-c", "dashdash", "rm", "sh-c", "distro", "exec", "shell-none", "cd", "user", "tmp", "echo"])
def test_wsl_runs_its_command_line_in_a_distribution(line, expected, shell):
    assert wsl(line, shell) == expected


def test_wsl_findings_say_remote():
    found = findings("wsl rm -rf /etc", "pwsh")
    assert found and all(f.data["remote_run"] and "remote" in f.data["labels"] for f in found)
    assert local("wsl rm -rf /etc", "pwsh") == []


def test_wsl_keeps_the_quotes_of_the_windows_command_line():
    # The words are handed to the Linux shell as one line: "a b" stays one word there.
    assert wsl('wsl rm -rf "/srv/my app"') == [("file.delete.outside-workspace", "wsl", None)]
    assert wsl('wsl bash -c "rm -rf /srv/app; ls /home"') == [("file.delete.outside-workspace", "wsl", None),
                                                              ("file.list.outside-workspace", "wsl", None)]


def test_wsl_without_a_command_line_is_a_session():
    # A shell there, reading what is typed: not known (as an ssh session).
    assert wsl("wsl") == [("execution.code-unavailable", "wsl", None)]
    assert wsl("echo 'rm -rf /etc' | wsl", "pwsh") == [("file.delete.critical", "wsl", None),
                                                     ("file.delete.outside-workspace", "wsl", None),
                                                     ("file.delete.sensitive", "wsl", None)]


@pytest.mark.parametrize("line, expected", [
    ("wsl -l -v", ["system.read"]), ("wsl --status", ["system.read"]), ("wsl --version", []),
    ("wsl --shutdown", ["system.power-change"]), ("wsl -t Ubuntu", ["system.power-change"]),
    ("wsl --unregister Ubuntu", ["system.package-uninstall"]), ("wsl --install -d Ubuntu", ["system.package-install"]),
    ("wsl --update", ["system.package-change"]), ("wsl --set-default Ubuntu", ["system.settings-change"]),
    ("wsl --set-version Ubuntu 2", ["system.settings-change"]),
    ("wsl --export Ubuntu D:\\u.tar", ["file.write.outside-workspace", "system.read"]),
    ("wsl --import Deb D:\\deb D:\\deb.tar", ["file.read.outside-workspace", "file.write.outside-workspace",
                                             "system.package-install"]),
    ("wsl --mount \\\\.\\PHYSICALDRIVE1", ["execution.unknown-option"]),
    ("wsl --unregister", ["execution.broken"]),
], ids=["list", "status", "version", "shutdown", "terminate", "unregister", "install", "update", "set-default",
        "set-version", "export", "import", "mount", "incomplete"])
def test_wsl_management(line, expected):
    assert local(line, "cmd") == expected


def test_wsl_is_a_windows_program_and_wsl_exe_is_reached_from_inside_wsl():
    assert local("wsl rm -rf /etc") == ["execution.unknown-name"]            # bash on Linux: no wsl
    assert wsl("wsl.exe rm -rf /etc", "bash") == [("file.delete.critical", "wsl", None),
                                                  ("file.delete.outside-workspace", "wsl", None),
                                                  ("file.delete.sensitive", "wsl", None)]


def test_wsl_code_that_is_not_known_is_judged_here():
    assert local('wsl $env:CMD', "pwsh") == ["execution.code-unavailable"]
