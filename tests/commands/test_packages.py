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
    "npm update", "npm audit fix", "npm config set registry https://r.example", "npm dedupe",
    "npm cache clean --force", "yarn upgrade", "pip cache purge", "pip config set global.index-url https://x.example",
    "conda clean --all", "dotnet add package X", "dotnet tool install -g x", "dotnet nuget add source x",
    "dotnet workload install x", "pacman -Scc", "nuget locals all -clear", "dotnet nuget locals all --clear",
    "go clean -modcache",
])
def test_change(line):
    assert rules(line) == ["system.package-change"]


@pytest.mark.parametrize("line, shell", [
    ("npm uninstall x", "bash"), ("npm rm -g typescript", "bash"), ("npm unlink x", "bash"), ("npm prune", "bash"),
    ("pnpm remove x", "bash"), ("yarn remove x", "bash"), ("yarn global remove x", "bash"),
    ("pip uninstall -y x", "bash"), ("pip3 uninstall x y", "bash"), ("python3 -m pip uninstall x", "bash"),
    ("conda remove x", "bash"), ("conda uninstall x", "bash"), ("conda env remove -n x", "bash"),
    ("mamba remove x", "bash"), ("dotnet remove package X", "bash"), ("dotnet tool uninstall -g x", "bash"),
    ("dotnet workload uninstall maui", "bash"), ("pacman -Rns vim", "bash"), ("pacman -R vim", "bash"),
    ("code --uninstall-extension ms-python.python", "bash"),
    ("pip uninstall x", "cmd"), ("npm uninstall x", "cmd"), ("npm uninstall x", "pwsh"),
    ("Uninstall-Module PSReadLine", "pwsh"), ("Uninstall-Package x -Force", "pwsh"),
    ("Uninstall-Module -Name x -AllVersions", "pwsh"),
])
def test_uninstall(line, shell):
    assert "system.package-uninstall" in rules(line, shell)
    assert "system.package-change" not in rules(line, shell)


def test_uninstall_names_what_is_removed():
    [finding] = [f for f in Analyzer().analyze_report("conda env remove -n old", "/w").findings
                 if f.rule == "system.package-uninstall"]
    assert finding.title == "Uninstalls software: conda packages or environments old"
    # -WhatIf only names the installed module, as Get-InstalledModule.
    assert rules("Uninstall-Module x -WhatIf", "pwsh") == ["system.read"]


@pytest.mark.parametrize("line", [
    "npm ls", "npm view x", "npm outdated", "npm audit", "npm config get registry", "npm install --dry-run x",
    "npm publish --dry-run", "pip list", "pip freeze", "pip show x", "pip install --dry-run x",
    "pip config list", "twine check dist/x.whl", "conda list", "conda env list", "conda info",
    "conda install --dry-run x", "dotnet list package",
    "pacman -Ss vim", "pacman -Si vim", "make -n", "make -q all", "npm run", "nuget locals all -list",
    "dotnet nuget locals all --list", "go clean -n -modcache",
])
def test_quiet(line):
    assert rules(line) == []


def test_levels():
    found = {f.rule: f.level.name for line in ("npm install x", "npm uninstall x", "npm update")
             for f in Analyzer().analyze_report(line, "/w").findings}
    assert found == {"system.package-install": "MEDIUM", "system.package-uninstall": "HIGH",
                     "system.package-change": "MEDIUM"}


# Scripts in package.json are analyzed.

@pytest.mark.parametrize("line", ["npm run clean", "pnpm clean", "pnpm run clean", "yarn clean", "yarn run clean"])
def test_script_is_analyzed(line):
    assert "file.delete.critical" in rules(line)


def test_install_runs_lifecycle_scripts():
    assert "file.delete.critical" in rules("npm install")
    assert "file.delete.critical" not in rules("npm install --ignore-scripts")
    assert "file.delete.critical" not in rules("npm install express")      # dependencies' scripts: not read


@pytest.mark.parametrize("line, rule", [
    ("npm rebuild", "system.package-change"), ("npm version patch", "system.package-change"),
    ("npm publish", "network.upload"), ("npm pack", None), ("npm publish --dry-run", None),
    ("bun install", "system.package-install"), ("bun publish", "network.upload"),
], ids=["rebuild", "version", "publish", "pack", "publish-dry", "bun-install", "bun-publish"])
def test_other_commands_run_their_lifecycle_scripts(line, rule):
    # npm's "Life Cycle Operation Order": rebuild runs the install scripts, version its version scripts,
    # pack and publish prepack/prepare/postpack (publish adds its own); bun install runs the root's.
    scripts = {"postinstall": "rm -rf /etc", "preversion": "rm -rf /etc", "prepack": "rm -rf /etc",
               "prepublishOnly": "rm -rf /etc"}
    files = {"/w": None, "/w/package.json": json.dumps({"scripts": scripts})}
    found = rules(line, files=files)
    assert "file.delete.critical" in found and (rule is None or rule in found)
    assert "file.delete.critical" not in rules(line + " --ignore-scripts", files=files)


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


@pytest.mark.parametrize("line", ["pacman -Q", "pacman -Qs vim", "pacman -Qi vim", "paru -Q", "pacman -T vim",
                                  "pacman -Sp vim", "pacman -S --print vim"])      # a simulation tells as much
def test_pacman_queries_of_what_is_installed_read_system_information(line):
    # As which reads the PATH; -Ss, -Si look up the repositories' catalog instead: nothing (test_quiet).
    assert rules(line) == ["system.read"]


@pytest.mark.parametrize("line", ["dotnet build", "dotnet test", "dotnet msbuild", "dotnet pack", "dotnet publish"])
def test_dotnet_building_runs_the_project_code(line):
    # MSBuild targets and tests: code that cannot be read, as javac and pytest.
    assert rules(line) == ["execution.code-unavailable"]


WORKSPACES = {"/w": None,
              "/w/package.json": json.dumps({"workspaces": ["packages/*"], "scripts": {"clean": "echo root"}}),
              "/w/pnpm-workspace.yaml": "packages:\n  - 'packages/*'\n",
              "/w/packages/app/package.json": json.dumps({"name": "app", "scripts": {"clean": "rm -rf /etc"}}),
              "/w/packages/lib/package.json": json.dumps({"name": "@x/lib", "scripts": {"clean": "echo lib"}})}


@pytest.mark.parametrize("line", [
    "npm --workspace packages/app run clean", "npm run clean --workspace packages/app", "npm run clean -w app",
    "npm run clean --workspaces", "pnpm --filter app run clean", "pnpm --filter app clean",
    "pnpm --filter ./packages/app run clean", "pnpm -r clean",
], ids=["npm-path", "npm-after", "npm-name", "npm-all", "pnpm-name", "pnpm-script", "pnpm-path", "pnpm-all"])
def test_a_workspace_script_runs_in_its_package(line):
    assert "file.delete.critical" in rules(line, files=WORKSPACES)


def test_a_workspace_that_does_not_exist_is_an_error():
    assert rules("npm run clean -w nope", files=WORKSPACES) == ["execution.broken"]


@pytest.mark.parametrize("line", [
    "pip uninstall", "brew install", "snap install", "cargo add", "poetry add", "uv add",
], ids=["pip", "brew", "snap", "cargo", "poetry", "uv"])
def test_a_package_command_without_packages_is_a_usage_error(line):
    assert rules(line) == ["execution.broken"]


@pytest.mark.parametrize("line, expected", [
    ("brew bundle install", ["system.package-install"]),
    ("brew bundle cleanup", ["system.read"]),
    ("brew bundle cleanup --force", ["system.package-uninstall"]),
    ("brew bundle dump --file=/srv/Brewfile", ["file.write.outside-workspace", "system.read"]),
    ("brew bundle check --file /srv/Brewfile", ["file.read.outside-workspace", "system.read"]),
], ids=["install", "cleanup", "cleanup-force", "dump", "check"])
def test_brew_bundle(line, expected):
    assert rules(line) == expected
