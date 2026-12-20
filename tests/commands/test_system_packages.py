"""System package managers (apt, dnf, zypper, apk, brew, flatpak, snap, pkg,
dpkg, rpm; Windows winget, choco, scoop), judged as pacman is: installing and
upgrading is system.package-install, removing system.package-uninstall,
refreshing lists, caches, sources and other configuration
system.package-change. A query of what is installed here is system.read (as
which), and so is a simulation (it tells what is installed and what would
change); a lookup in the repositories' catalog reports nothing (a probe, as
python --version; and as pip install reports no request to its index)."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle

INSTALL, UNINSTALL, CHANGE, READ = ("system.package-install", "system.package-uninstall", "system.package-change",
                                    "system.read")


def findings(line, shell="bash"):
    if shell == "bash":
        return Analyzer(evidence=MemoryEvidence({"/w": None})).analyze_report(line, "/w").findings
    windows = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS))
    return windows.analyze_report(line, "C:\\w", shell=shell).findings


def rules(line, shell="bash"):
    return sorted({f.rule for f in findings(line, shell)})


def _id(value):
    return value.replace(" ", "_")[:28] if isinstance(value, str) else None


@pytest.mark.parametrize("line, expected", [
    # apt, apt-get, aptitude, apt-cache, add-apt-repository
    ("apt install -y curl", [INSTALL]), ("apt-get -qy install --no-install-recommends git", [INSTALL]),
    ("apt reinstall vim", [INSTALL]), ("apt upgrade -y", [INSTALL]), ("apt-get dist-upgrade", [INSTALL]),
    ("apt remove vim", [UNINSTALL]), ("apt purge -y vim", [UNINSTALL]), ("apt autoremove", [UNINSTALL]),
    ("apt update", [CHANGE]), ("apt clean", [CHANGE]), ("aptitude hold vim", [CHANGE]),
    ("apt list --installed", [READ]), ("apt list", []), ("apt search vim", []), ("apt show vim", []),
    ("apt-cache policy vim", []), ("apt-get -s install vim", [READ]), ("apt-get install --dry-run vim", [READ]),
    ("add-apt-repository ppa:x/y", [CHANGE]), ("add-apt-repository -r ppa:x/y", [CHANGE]),
    # dpkg, rpm
    ("dpkg -i x.deb", [INSTALL]), ("dpkg -r vim", [UNINSTALL]), ("dpkg -P vim", [UNINSTALL]),
    ("dpkg --configure -a", [CHANGE]), ("dpkg -l", [READ]), ("dpkg -L vim", [READ]), ("dpkg -S /bin/ls", [READ]),
    ("dpkg -p vim", []), ("dpkg --print-architecture", []), ("dpkg --no-act -i x.deb", [READ]),
    ("rpm -ivh x.rpm", [INSTALL]), ("rpm -Uvh x.rpm", [INSTALL]), ("rpm -e vim", [UNINSTALL]),
    ("rpm -qa", [READ]), ("rpm -qi vim", [READ]), ("rpm -V vim", [READ]), ("rpm --test -i x.rpm", [READ]),
    ("rpm --rebuilddb", [CHANGE]),
    # dnf, yum, zypper, apk
    ("dnf install -y vim", [INSTALL]), ("yum install -y vim", [INSTALL]), ('dnf group install "Dev Tools"', [INSTALL]),
    ("dnf upgrade", [INSTALL]), ("dnf remove vim", [UNINSTALL]), ("dnf autoremove", [UNINSTALL]),
    ("dnf makecache", [CHANGE]), ("dnf clean all", [CHANGE]), ("dnf module enable nodejs:18", [CHANGE]),
    ("dnf history undo 3", [CHANGE]), ("dnf config-manager --add-repo https://r", [CHANGE]),
    ("dnf list", [READ]), ("dnf history", [READ]), ("dnf search vim", []), ("dnf info vim", []),
    ("dnf install --assumeno vim", [READ]),
    ("zypper -n in vim", [INSTALL]), ("zypper dup", [INSTALL]), ("zypper rm vim", [UNINSTALL]),
    ("zypper ref", [CHANGE]), ("zypper ar https://r repo", [CHANGE]), ("zypper lr", [READ]), ("zypper se vim", []),
    ("zypper --dry-run in vim", [READ]),
    ("apk add --no-cache curl", [INSTALL]), ("apk upgrade", [INSTALL]), ("apk del curl", [UNINSTALL]),
    ("apk update", [CHANGE]), ("apk cache clean", [CHANGE]), ("apk info", [READ]), ("apk search curl", []),
    ("apk add -s curl", [READ]),
    # brew, flatpak, snap, pkg
    ("brew install wget", [INSTALL]), ("brew install --cask firefox", [INSTALL]), ("brew upgrade", [INSTALL]),
    ("brew uninstall wget", [UNINSTALL]), ("brew autoremove", [UNINSTALL]), ("brew update", [CHANGE]),
    ("brew cleanup", [CHANGE]), ("brew tap user/repo", [CHANGE]), ("brew list", [READ]), ("brew outdated", [READ]),
    ("brew --prefix", [READ]), ("brew --prefix openssl", [READ]), ("brew info wget", []), ("brew search wget", []),
    ("brew install -n wget", [READ]), ("brew services start postgresql", ["system.service-change"]),
    ("brew services list", [READ]),
    ("flatpak install -y flathub org.x.App", [INSTALL]), ("flatpak update", [INSTALL]),
    ("flatpak uninstall org.x.App", [UNINSTALL]), ("flatpak remote-add flathub https://x", [CHANGE]),
    ("flatpak list", [READ]), ("flatpak search gimp", []), ("flatpak run org.x.App", ["execution.code-unavailable"]),
    ("snap install --classic code", [INSTALL]), ("snap refresh", [INSTALL]), ("snap remove code", [UNINSTALL]),
    ("snap disable code", [CHANGE]), ("snap list", [READ]), ("snap find code", []),
    ("snap run code", ["execution.code-unavailable"]),
    ("pkg install -y vim", [INSTALL]), ("pkg upgrade", [INSTALL]), ("pkg delete vim", [UNINSTALL]),
    ("pkg update", [CHANGE]), ("pkg info", [READ]), ("pkg search vim", []), ("pkg -n install vim", [READ]),
    # wrapped
    ("sudo apt install -y git", ["system.package-install", "system.privilege-escalation"]),
], ids=_id)
def test_posix_package_managers(line, expected):
    assert rules(line) == expected


@pytest.mark.parametrize("shell", ["cmd", "pwsh"])
@pytest.mark.parametrize("line, expected", [
    ("winget install --id Git.Git -e", [INSTALL]), ("winget install Git.Git", [INSTALL]),
    ("WINGET Install vim", [INSTALL]), ("winget upgrade --all", [INSTALL]), ("winget upgrade Git.Git", [INSTALL]),
    ("winget upgrade", [READ]),                      # alone it lists what can be upgraded
    ("winget uninstall Git.Git", [UNINSTALL]), ("winget source add x https://y", [CHANGE]),
    ("winget pin add Git.Git", [CHANGE]), ("winget list", [READ]), ("winget search vim", []),
    ("winget show Git.Git", []), ("winget --version", []),
    ("choco install -y git", [INSTALL]), ("choco upgrade all -y", [INSTALL]), ("choco uninstall git", [UNINSTALL]),
    ("choco source add -n x -s https://y", [CHANGE]), ("choco feature enable -n x", [CHANGE]),
    ("choco list", [READ]), ("choco search git", []), ("choco install git --noop", [READ]),
    ("scoop install git", [INSTALL]), ("scoop update git", [INSTALL]), ("scoop update --all", [INSTALL]),
    ("scoop update", [CHANGE]),                      # alone it updates scoop and its buckets
    ("scoop uninstall git", [UNINSTALL]), ("scoop bucket add extras", [CHANGE]), ("scoop list", [READ]),
    ("scoop search git", []),
], ids=_id)
def test_windows_package_managers(line, expected, shell):
    assert rules(line, shell) == expected


@pytest.mark.parametrize("line, shell, expected", [
    ("apt install /srv/pkgs/x.deb", "bash", ["file.read.outside-workspace", INSTALL]),
    ("dpkg -i /srv/pkgs/x.deb", "bash", ["file.read.outside-workspace", INSTALL]),
    ("rpm -ivh /srv/x.rpm", "bash", ["file.read.outside-workspace", INSTALL]),
    ("rpm -Uvh https://example.com/x.rpm", "bash", ["network.download", INSTALL]),
    ("rpm -qlp /srv/x.rpm", "bash", ["file.read.outside-workspace"]),          # the file, not the database
    ("dpkg -c /srv/x.deb", "bash", ["file.read.outside-workspace"]),
    ("dpkg -x x.deb /etc/out", "bash", ["file.write.outside-workspace", "file.write.sensitive"]),
    ("rpm --import /srv/key.asc", "bash", ["file.read.outside-workspace", CHANGE]),
    ("apk add --allow-untrusted /srv/p.apk", "bash", ["file.read.outside-workspace", INSTALL]),
    ("brew bundle --file /srv/Brewfile", "bash", ["file.read.outside-workspace", INSTALL]),
    ("winget import -i D:\\p.json", "cmd", ["file.read.outside-workspace", INSTALL]),
    ("winget export -o D:\\p.json", "cmd", ["file.write.outside-workspace", READ]),
], ids=_id)
def test_files_package_managers_name(line, shell, expected):
    assert rules(line, shell) == expected


def test_an_upgrade_without_packages_is_the_system_upgrade():
    [finding] = findings("apt upgrade -y")
    assert finding.data["setting"] == "system upgrade"
    [finding] = findings("apt install -y curl git")
    assert finding.data["setting"] == "curl git"


@pytest.mark.parametrize("line, shell", [
    ("apt frob", "bash"), ("apt install --frob x", "bash"), ("dnf frob", "bash"), ("dnf group frob x", "bash"),
    ("brew frob", "bash"), ("snap frob", "bash"), ("dpkg --frob", "bash"), ("rpm --frob x", "bash"),
    ("winget configure -f x.yaml", "cmd"), ("choco frob", "cmd"), ("scoop frob", "cmd"),
], ids=_id)
def test_forms_not_modeled_are_unknown_options(line, shell):
    assert "execution.unknown-option" in rules(line, shell)


@pytest.mark.parametrize("line", ["dpkg", "dpkg -r", "rpm -e", "rpm -i", "rpm", "add-apt-repository"], ids=_id)
def test_incomplete_lines(line):
    assert rules(line) == ["execution.broken"]


def test_an_unresolved_operation_may_do_anything():
    found = {f.rule: f for f in findings("apt $op vim")}
    assert found["execution.code-unavailable"].data["possible"]


def test_windows_managers_are_windows_programs():
    assert rules("winget install x") == ["execution.unknown-name"]
    assert rules("apt install x", "cmd") == ["execution.unknown-name"]
