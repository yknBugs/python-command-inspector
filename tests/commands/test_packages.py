"""Package managers and task runners: npm, npx, pnpm, yarn, pip, twine,
pytest, make, conda, dotnet, pacman, paru (v1 misc/packages.py and the
task programs of misc/common.py)."""
import json

import pytest

from command_inspector import Analyzer, Effort, MemoryEvidence

PACKAGE = json.dumps({"scripts": {
    "build": "tsc", "test": "jest", "pretest": "echo before", "clean": "rm -rf /etc",
    "postinstall": "rm -rf /usr/lib", "argued": "echo"}})
FILES = {"/w": None, "/w/package.json": PACKAGE, "/w/Makefile": "all:\n\techo hi\n",
         "/w/requirements.txt": "requests\n"}


def rules(line, shell="bash", files=None):
    cwd = "/w" if shell == "bash" else "C:\\w"
    analyzer = Analyzer(evidence=MemoryEvidence(FILES if files is None else files))
    return sorted({f.rule for f in analyzer.analyze_report(line, cwd, shell=shell).findings})


def blind(line, shell="bash"):
    cwd = "/w" if shell == "bash" else "C:\\w"
    return {f.rule: f for f in Analyzer().analyze_report(line, cwd, shell=shell, effort=Effort.NONE).findings}


@pytest.mark.parametrize("line", [
    "npm install express", "npm i -D typescript", "npm ci --ignore-scripts", "npm install -g x", "npm link",
    "pnpm add x", "pnpm install", "yarn add react", "yarn global add x", "pip install requests",
    "pip3 install --user -U x", "pip install -r requirements.txt", "pip install -e .", "conda install numpy",
    "conda create -n x python=3.11", "conda env create -f env.yml", "pacman -S vim", "pacman -Syu", "paru",
    "pacman -U x.pkg.tar.zst",
])
def test_install(line):
    assert "system.package-install" in rules(line)


@pytest.mark.parametrize("line", [
    "npm uninstall x", "npm update", "npm audit fix", "npm config set registry https://r.example",
    "npm cache clean --force", "pnpm remove x", "yarn remove x", "yarn upgrade", "pip uninstall -y x",
    "pip cache purge", "pip config set global.index-url https://x.example", "conda remove x", "conda clean --all",
    "conda env remove -n x", "dotnet add package X", "dotnet tool install -g x", "dotnet nuget add source x",
    "dotnet workload install x", "pacman -Rns vim", "pacman -Scc",
])
def test_change(line):
    assert "system.package-change" in rules(line)


@pytest.mark.parametrize("line", [
    "npm ls", "npm view x", "npm outdated", "npm audit", "npm config get registry", "npm install --dry-run x",
    "npm publish --dry-run", "pip list", "pip freeze", "pip show x", "pip install --dry-run x",
    "pip config list", "twine check dist/x.whl", "conda list", "conda env list", "conda info",
    "conda install --dry-run x", "dotnet build", "dotnet test", "dotnet list package", "pacman -Q",
    "pacman -Ss vim", "pacman -Si vim", "make -n", "make -q all", "npm run",
])
def test_quiet(line):
    assert rules(line) == []


def test_levels():
    found = {f.rule: f.level.name for line in ("npm install x", "npm uninstall x")
             for f in Analyzer().analyze_report(line, "/w").findings}
    assert found == {"system.package-install": "MEDIUM", "system.package-change": "MEDIUM"}


# Scripts in package.json are analyzed.

@pytest.mark.parametrize("line", ["npm run clean", "pnpm clean", "pnpm run clean", "yarn clean", "yarn run clean"])
def test_script_is_analyzed(line):
    assert "file.delete.critical" in rules(line)


def test_install_runs_lifecycle_scripts():
    assert "file.delete.critical" in rules("npm install")
    assert "file.delete.critical" not in rules("npm install --ignore-scripts")
    assert "file.delete.critical" not in rules("npm install express")      # dependencies' scripts: not read


def test_script_runs_programs():
    assert rules("npm run build") == ["execution.unknown-name"]           # tsc
    assert rules("npm test") == ["execution.unknown-name"]                # pretest echo, then jest


def test_script_arguments_are_appended():
    assert rules("npm run argued -- hi") == []


def test_missing_script_and_package_json():
    assert rules("npm run nope") == ["execution.broken"]
    assert rules("npm run nope --if-present") == []
    assert rules("npm test", files={"/w": None}) == []          # npm fails: no package.json


def test_unreadable_script_is_possible():
    found = blind("npm run build")
    assert found["execution.code-unavailable"].data["possible"]


# Code that is not read.

@pytest.mark.parametrize("line", ["npx prettier .", "pnpm dlx create-vite", "yarn dlx x", "npm exec x",
                                  "pytest -q", "make", "make -j4 build", "dotnet run", "npm init vite"])
def test_unread_code(line):
    assert "execution.code-unavailable" in rules(line)


def test_makefile_without_evidence_is_possible():
    assert blind("make")["execution.code-unavailable"].data["possible"]
    assert not Analyzer(evidence=MemoryEvidence(FILES)).analyze_report("make", "/w").findings[0].data["possible"]


def test_make_without_makefile_is_broken():
    assert rules("make", files={"/w": None}) == ["execution.broken"]


def test_npx_code_and_wrappers_run_their_command():
    assert "file.delete.critical" in rules("npx -c 'rm -rf /etc'")
    assert "file.delete.critical" in rules("conda run -n x rm -rf /etc")


def test_pytest_basetemp_is_emptied():
    assert "file.delete.critical" in rules("pytest --basetemp=/etc tests")


# Network.

@pytest.mark.parametrize("line, expected", [
    ("npm publish", "network.upload"), ("yarn npm publish", "network.upload"), ("npm unpublish x", "network.upload"),
    ("twine upload dist/x.whl", "network.upload"), ("dotnet nuget push a.nupkg", "network.upload"),
    ("pip install git+https://g.example/x.git", "network.download"),
    ("npx -y https://x.example/p.tgz", "network.download"),
])
def test_network(line, expected):
    assert expected in rules(line)


def test_package_from_url_runs_unread_code():
    assert "execution.code-unavailable" in rules("pip install https://x.example/p.tar.gz")


def test_publish_key_is_redacted():
    findings = Analyzer().analyze_report("dotnet nuget push a.nupkg -k KEY123abc", "/w").findings
    assert {"credentials.exposed", "credentials.send"} <= {f.rule for f in findings}
    assert all("KEY123abc" not in f.title + f.detail + str(f.data) for f in findings)


def test_glob_is_not_a_credential_file():
    assert "credentials.send" not in blind("twine upload dist/*")


# Options and subcommands.

@pytest.mark.parametrize("line", ["npm frob", "npm install --frob", "pip frob", "pip install --frob x",
                                  "conda frob", "conda install --frob x", "dotnet frob", "pacman --frob",
                                  "make --frob", "twine frob", "npx --frob x"])
def test_unknown(line):
    assert "execution.unknown-option" in rules(line)


@pytest.mark.parametrize("line", ["npm", "pip", "pip install", "yarn add", "conda run", "npx"])
def test_broken(line):
    assert rules(line) == ["execution.broken"]


@pytest.mark.parametrize("line", ["npm --version", "pip --version", "pytest --help", "make --version",
                                  "conda --help", "dotnet --info", "pacman -h", "twine --help"])
def test_information(line):
    assert rules(line) == []


@pytest.mark.parametrize("shell", ["cmd", "pwsh"])
def test_windows(shell):
    assert "system.package-install" in rules("npm install x", shell, files={})
    assert "execution.code-unavailable" in rules("pytest", shell, files={})
    assert "execution.unknown-name" in rules("pacman -S vim", shell, files={})     # POSIX only
