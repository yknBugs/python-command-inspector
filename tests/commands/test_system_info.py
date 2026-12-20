"""Commands with no outstanding effect, system.read for reading system
information, and system.settings-change for a setting no path names.

A file.* rule fires only for a path the command names: ``which python``
reads no file, ``source /home/u/.bashrc`` does."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.effects import Action

READ, CHANGE = "system.read", "system.settings-change"
FILES = {"/home/u/.bashrc": "A=1\n", "/w/.bashrc": "A=1\n", "/w/x": "one\ntwo\nthree\n",
         "/w/list": "/etc\n/var\n"}


def analyzer():
    return Analyzer(evidence=MemoryEvidence(FILES))


def _where(shell):
    """The folder and shell: "winpwsh" is PowerShell on Windows."""
    return ("C:\\w", "pwsh") if shell == "winpwsh" else ("C:\\w" if shell == "cmd" else "/w", shell)


def found(line, shell="bash"):
    cwd, shell = _where(shell)
    return analyzer().analyze_report(line, cwd, shell=shell).findings


def rules(line, shell="bash"):
    return sorted({f.rule for f in found(line, shell)})


def effects(line, shell="bash"):
    cwd, shell = _where(shell)
    return analyzer().trace(line, cwd, shell=shell).effects


@pytest.mark.parametrize("line, shell", [
    ("test -f x", "bash"), ("[ -d x ] && echo ok", "bash"), ("echo hi", "bash"), ("printf '%s\\n' a", "bash"),
    ("true", "bash"), ("false", "bash"), ("source .bashrc", "bash"), ("sleep 1", "bash"), ("sleep 0.5s 1m", "bash"),
    ("head -n 3 x", "bash"), ("tail -n +2 x", "bash"), ("tail -f x", "bash"), ("nl x", "bash"),
    ("cut -d: -f1 x", "bash"), ("du -sh .", "bash"), ("du", "bash"), ("date", "bash"), ("date +%s", "bash"),
    ("timeout 5 sleep 10", "bash"), ("echo a | xargs echo", "bash"),
    ("timeout /t 5 /nobreak", "cmd"), ("Start-Sleep 1", "pwsh"),
])
def test_no_outstanding_effect(line, shell):
    assert rules(line, shell) == []


@pytest.mark.parametrize("line, shell, subject", [
    ("uname -a", "bash", "kernel"), ("which python", "bash", "programs"), ("which -a python3", "bash", "programs"),
    ("ps aux", "bash", "processes"), ("ps -ef --forest", "bash", "processes"), ("top -b -n 1", "bash", "processes"),
    ("free -m", "bash", "memory"), ("ss -tlnp", "bash", "network"), ("netstat -an", "bash", "network"),
    ("df -h", "bash", "filesystems"), ("df -h /etc", "bash", "filesystems"),     # no file content
    ("hostname", "bash", "hostname"), ("whoami", "bash", "identity"), ("id -u", "bash", "identity"),
    ("sysctl -a", "bash", "kernel"), ("nproc", "bash", "hardware"), ("uptime", "bash", "kernel"),
    ("tasklist", "cmd", "processes"), ("systeminfo", "cmd", "kernel"), ("where python", "cmd", "programs"),
    ("ipconfig /all", "cmd", "network"), ("netstat -ano", "cmd", "network"), ("whoami", "cmd", "identity"),
    ("Get-Process", "pwsh", "processes"), ("gps python", "pwsh", "processes"), ("Get-Command python", "pwsh", "programs"),
    ("Get-ComputerInfo", "pwsh", "kernel"), ("Get-NetTCPConnection -State Listen", "pwsh", "network"),
    ("uname -a", "pwsh", "kernel"),
])
def test_reading_system_information(line, shell, subject):
    [finding] = found(line, shell)
    assert (finding.rule, finding.level.name, finding.data["subject"]) == (READ, "LOW", subject)


def test_windows_pwsh_aliases():
    findings = Analyzer().analyze_report("ps", "C:\\w", shell="pwsh").findings
    assert [f.rule for f in findings] == [READ]


@pytest.mark.parametrize("line, shell, subject", [
    ("sysctl -w vm.swappiness=10", "bash", "kernel"), ("sysctl vm.swappiness=10", "bash", "kernel"),
    ("sysctl -p", "bash", "kernel"), ("sysctl --system", "bash", "kernel"),
    ("hostname web1", "bash", "hostname"), ("date -s '2020-01-01 00:00'", "bash", "clock"),
    ("date 010100002020", "bash", "clock"), ("ss -K dst 10.0.0.1", "bash", "network"),
    ("ipconfig /flushdns", "cmd", "network"), ("ipconfig /release", "cmd", "network"),
    ("Set-Date -Date 2020-01-01", "pwsh", "clock"),
])
def test_changing_a_setting(line, shell, subject):
    findings = [f for f in found(line, shell) if f.rule == CHANGE]
    assert [(f.level.name, f.data["subject"]) for f in findings] == [("MEDIUM", subject)]


def test_a_named_path_is_a_file_effect():
    # The settings file is named, so it is read like any file; the setting is still changed.
    assert rules("sysctl -p /etc/sysctl.d/99-x.conf") == ["file.read.outside-workspace", CHANGE]
    assert rules("sysctl -p") == [CHANGE]                       # the default file is named by nobody
    assert rules("hostname -F /etc/hostname") == ["file.read.outside-workspace", CHANGE]
    assert rules("du -sh /etc") == ["file.list.outside-workspace"]
    assert rules("source /home/u/.bashrc") == ["file.read.outside-workspace"]
    assert rules("which bash") == [READ]                          # no file named
    assert rules("where /r C:\\ x.txt", "cmd") == ["file.search.outside-workspace"]


@pytest.mark.parametrize("line, shell", [
    ("Set-Date 2020-01-01 -WhatIf", "pwsh"), ("sysctl --dry-run -w a=1", "bash"), ("uname --help", "bash"),
])
def test_nothing_changes(line, shell):
    assert CHANGE not in rules(line, shell)


# Wrappers: the command they run is analyzed.

@pytest.mark.parametrize("line, expected", [
    ("timeout 5 rm -rf /etc", ["/etc"]), ("timeout -s KILL -k 1 5s rm -rf /etc", ["/etc"]),
    ("echo /etc | xargs rm -rf", ["/etc"]), ("printf '/etc\\0/var\\0' | xargs -0 rm -rf", ["/etc", "/var"]),
    ("xargs -a list rm -rf", ["/etc", "/var"]), ("cat list | xargs -n 1 rm -rf", ["/etc", "/var"]),
    ("echo 'a b' | xargs -I{} rm -rf /tmp/{}", ["/tmp/a b"]),
    ("printf 'a\\nb\\n' | xargs -I % rm /tmp/%", ["/tmp/a", "/tmp/b"]),
    ("echo \"'/e tc'\" | xargs rm", ["/e tc"]),
])
def test_wrapped_commands(line, expected):
    deleted = sorted(e.target.describe() for e in effects(line) if e.action is Action.DELETE)
    assert deleted == expected


def test_xargs_with_unknown_items():
    assert "file.delete.unresolved" in rules("find . -name '*.tmp' | xargs rm -f")
    assert "file.delete.unresolved" in rules('echo "$X" | xargs -I{} rm -rf {}')


@pytest.mark.parametrize("line", ["printf '' | xargs -r rm", "printf '' | xargs -I{} rm {}"])
def test_xargs_with_no_items_runs_nothing(line):
    assert not [e for e in effects(line) if e.action is Action.EXECUTE and e.target.describe().startswith("rm")]


# head and tail keep known text.

@pytest.mark.parametrize("line, expected", [
    ("head -n 1 x", "one\n"), ("head -1 x", "one\n"), ("head -c 3 x", "one"), ("head -n -1 x", "one\ntwo\n"),
    ("tail -n 1 x", "three\n"), ("tail -1 x", "three\n"), ("tail -n +2 x", "two\nthree\n"), ("tail -c 3 x", "ee\n"),
    ("cat x | head -n 2", "one\ntwo\n"),
])
def test_head_and_tail_output(line, expected):
    [write] = [e for e in effects(line + " > out") if e.action is Action.WRITE]
    assert write.content.single.known == expected


def test_a_known_first_line_is_run():
    assert "file.delete.critical" in rules("echo 'rm -rf /etc' | head -1 | sh")


@pytest.mark.parametrize("line, shell", [
    ("uname --frob", "bash"), ("free -X", "bash"), ("head --frob x", "bash"), ("xargs --frob", "bash"),
    ("timeout --frob 5 ls", "bash"), ("ipconfig /frob", "cmd"), ("where /x a", "cmd"), ("df --frob", "bash"),
])
def test_unknown_options(line, shell):
    assert "execution.unknown-option" in rules(line, shell)


@pytest.mark.parametrize("line, shell", [("timeout 5", "bash"), ("sleep", "bash"), ("where", "cmd"),
                                         ("timeout", "cmd")])
def test_incomplete_lines(line, shell):
    assert rules(line, shell) == ["execution.broken"]


# Hardware, kernel, logs, sessions, clock and power programs.

@pytest.mark.parametrize("line, shell, subject", [
    ("pstree -p", "bash", "processes"), ("ipcs -a", "bash", "processes"), ("lsns", "bash", "processes"),
    ("lslocks", "bash", "processes"), ("lsipc", "bash", "processes"), ("sar -u 1 3", "bash", "processes"),
    ("mpstat -P ALL 1", "bash", "processors"), ("iostat -x 1", "bash", "disks"),
    ("lsmod", "bash", "kernel modules"), ("modinfo ext4", "bash", "kernel modules"), ("sw_vers", "bash", "kernel"),
    ("dmesg", "bash", "kernel log"), ("dmesg -T --level err", "bash", "kernel log"),
    ("coredumpctl", "bash", "crash dumps"), ("coredumpctl info 1234", "bash", "crash dumps"),
    ("dmidecode -t memory", "bash", "hardware"), ("lsmem", "bash", "memory"), ("sensors", "bash", "hardware"),
    ("upower -d", "bash", "hardware"), ("acpi -b", "bash", "hardware"), ("glxinfo -B", "bash", "hardware"),
    ("fastfetch", "bash", "hardware"), ("neofetch", "bash", "hardware"), ("rocm-smi", "bash", "hardware"),
    ("system_profiler SPHardwareDataType", "bash", "hardware"), ("ioreg -l", "bash", "hardware"),
    ("vm_stat", "bash", "memory"), ("blkid", "bash", "block devices"), ("findmnt", "bash", "filesystems"),
    ("hostnamectl", "bash", "hostname"), ("hostnamectl hostname", "bash", "hostname"),
    ("scutil --get HostName", "bash", "hostname"), ("timedatectl", "bash", "clock"),
    ("timedatectl list-timezones", "bash", "clock"), ("localectl", "bash", "locale"),
    ("loginctl list-sessions", "bash", "sessions"), ("lastlog -u root", "bash", "identity"),
    ("udevadm info /dev/sda", "bash", "devices"), ("udevadm trigger -n", "bash", "devices"),
    ("nvidia-smi", "cmd", "hardware"), ("nvidia-smi.exe -q", "winpwsh", "hardware"),
    ("powercfg /list", "cmd", "power settings"), ("powercfg -getactivescheme", "winpwsh", "power settings"),
    ("tzutil /g", "cmd", "time zone"), ("w32tm /query /status", "cmd", "clock"), ("msinfo32", "cmd", "hardware"),
    ("dxdiag", "cmd", "hardware"), ("gpresult /r", "cmd", "security policy"), ("quser", "cmd", "sessions"),
    ("Get-PnpDevice -Class Display", "pwsh", "hardware"), ("Get-MpComputerStatus", "pwsh", "security policy"),
    ("Get-WindowsOptionalFeature -Online", "pwsh", "installed software"),
], ids=lambda value: value if " " not in value else value.split()[0] + ("" if value.count(" ") < 1 else "+"))
def test_reading_more_system_information(line, shell, subject):
    [finding] = found(line, shell)
    assert (finding.rule, finding.level.name, finding.data["subject"]) == (READ, "LOW", subject)


@pytest.mark.parametrize("line, shell, subject", [
    ("hostnamectl hostname web1", "bash", "hostname"), ("hostnamectl set-hostname web1", "bash", "hostname"),
    ("hostnamectl chassis laptop", "bash", "machine information"), ("scutil --set HostName web1", "bash", "hostname"),
    ("timedatectl set-timezone UTC", "bash", "time zone"), ("timedatectl set-time '2020-01-01'", "bash", "clock"),
    ("timedatectl set-ntp false", "bash", "clock synchronization"),
    ("localectl set-locale LANG=C.UTF-8", "bash", "locale"), ("localectl set-keymap us", "bash", "keyboard layout"),
    ("loginctl lock-sessions", "bash", "sessions"), ("udevadm trigger", "bash", "devices"),
    ("udevadm control --reload", "bash", "devices"), ("dmesg -n 1", "bash", "kernel log"),
    ("dmesg -D", "bash", "kernel log"), ("sensors -s", "bash", "hardware"), ("rocm-smi --setsclk 3", "bash", "GPU"),
    ("rocm-smi --resetclocks", "bash", "GPU"), ("logcat -G 16M", "bash", "logs"),
    ("nvidia-smi -pl 200", "cmd", "GPU"), ("nvidia-smi -pm 1", "winpwsh", "GPU"),
    ("powercfg -h off", "cmd", "power settings"), ("powercfg /setactive SCHEME_MIN", "cmd", "power settings"),
    ("tzutil /s \"UTC\"", "cmd", "time zone"), ("w32tm /resync", "cmd", "clock synchronization"),
    ("Set-TimeZone -Id UTC", "pwsh", "time zone"), ("Set-TimeZone 'Pacific Standard Time'", "pwsh", "time zone"),
    ("Clear-DnsClientCache", "pwsh", "network"),
], ids=lambda value: value if " " not in value else value.split()[0] + "+" + value.split()[1][:12])
def test_system_programs_change_a_setting(line, shell, subject):
    findings = [f for f in found(line, shell) if f.rule == CHANGE]
    assert [(f.level.name, f.data["subject"]) for f in findings] == [("MEDIUM", subject)]


@pytest.mark.parametrize("line, shell, expected", [
    ("dmesg -C", "bash", ["system.event-log-clear"]),
    ("dmesg -c", "bash", ["system.event-log-clear", READ]),                  # printed, then cleared
    ("logcat -c", "bash", ["system.event-log-clear"]),
    ("loginctl terminate-session 3", "bash", ["system.power-change"]),
    ("loginctl kill-user bob", "bash", ["system.power-change"]),
    ("loginctl enable-linger bob", "bash", ["system.service-change"]),
    ("w32tm /register", "cmd", ["system.service-change"]),
    ("powercfg /setsecuritydescriptor SCHEME_MAX D:P", "cmd", ["system.security-policy-change"]),
    ("Set-TimeZone UTC -WhatIf", "pwsh", []), ("Clear-DnsClientCache -WhatIf", "pwsh", []),
], ids=["dmesg-C", "dmesg-c", "logcat-c", "terminate", "kill-user", "linger", "w32tm", "powercfg-sd", "tz-whatif",
        "dns-whatif"])
def test_system_programs_judged_by_other_rules(line, shell, expected):
    assert rules(line, shell) == expected


@pytest.mark.parametrize("line, shell, expected", [
    ("coredumpctl dump 1234 -o /etc/core", "bash", ["file.write.outside-workspace", "file.write.sensitive", READ]),
    ("coredumpctl --file /var/log/journal/x.journal", "bash", ["file.read.outside-workspace", READ]),
    ("sar -o /etc/sa 1 3", "bash", ["file.write.outside-workspace", "file.write.sensitive", READ]),
    ("sar -f /var/log/sa/sa01", "bash", ["file.read.outside-workspace", READ]),
    ("dmidecode --dump-bin /etc/d.bin", "bash", ["file.write.outside-workspace", "file.write.sensitive", READ]),
    ("dmesg -F /var/log/old.log", "bash", ["file.read.outside-workspace"]),       # that file, not the kernel log
    ("findmnt -F /etc/fstab", "bash", ["file.read.outside-workspace", READ]),
    ("modinfo /lib/modules/m.ko", "bash", ["file.read.outside-workspace", READ]),
    ("sensors -c /etc/s.conf", "bash", ["file.read.outside-workspace", READ]),
    ("blkid /dev/sda1", "bash", ["system.drive-read"]),
    ("logcat -d -f /etc/log.txt", "bash", ["file.write.outside-workspace", "file.write.sensitive", READ]),
    ("powercfg /energy /output D:\\e.html", "cmd", ["file.write.outside-workspace", READ]),
    ("msinfo32 /report D:\\r.txt", "cmd", ["file.write.outside-workspace", READ]),
    ("dxdiag /t D:\\d.txt", "cmd", ["file.write.outside-workspace", READ]),
    ("gpresult /h D:\\g.html /f", "cmd", ["file.write.outside-workspace", READ]),
    ("powercfg /export D:\\s.pow SCHEME_MIN", "cmd", ["file.write.outside-workspace", READ]),
], ids=["core-o", "core-file", "sar-o", "sar-f", "dmi-dump", "dmesg-F", "findmnt-F", "modinfo-path", "sensors-c",
        "blkid-dev", "logcat-f", "energy", "msinfo32", "dxdiag", "gpresult", "export"])
def test_files_named_by_system_programs(line, shell, expected):
    assert rules(line, shell) == expected


def test_a_power_report_is_written_into_the_current_directory():
    writes = [e for e in effects("powercfg /batteryreport", "cmd") if e.action is Action.WRITE]
    assert [e.target.describe() for e in writes] == ["C:\\w\\battery-report.html"]


@pytest.mark.parametrize("line, shell", [
    ("hostnamectl -H host status", "bash"), ("timedatectl -M box status", "bash"),
    ("coredumpctl debug --debugger lldb", "bash"), ("coredumpctl remove", "bash"), ("timedatectl frob", "bash"),
    ("localectl frob", "bash"), ("loginctl frob", "bash"), ("udevadm frob", "bash"), ("dmesg --frob", "bash"),
    ("scutil", "bash"), ("scutil --frob", "bash"), ("lastlog -C", "bash"), ("neofetch --config x", "bash"),
    ("fastfetch -c x.jsonc", "bash"), ("powercfg /frob", "cmd"), ("tzutil /x", "cmd"), ("w32tm /stripchart", "cmd"),
], ids=lambda value: value.replace(" ", "_")[:24])
def test_rare_forms_of_system_programs_are_unknown_options(line, shell):
    assert "execution.unknown-option" in rules(line, shell)


@pytest.mark.parametrize("line", ["hostnamectl set-hostname", "timedatectl set-timezone", "localectl set-locale",
                                  "loginctl terminate-session", "modinfo", "dmesg x"])
def test_incomplete_system_program_lines(line):
    assert rules(line) == ["execution.broken"]


def test_an_unresolved_verb_may_change_the_setting():
    [finding] = [f for f in found("timedatectl $verb UTC") if f.rule == CHANGE]
    assert (finding.rule, finding.data["subject"]) == (CHANGE, "clock")
    assert finding.title.startswith("Possibly")
