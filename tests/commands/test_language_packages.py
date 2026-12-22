"""Programming-language package managers and build tools, judged as pip:
installing is system.package-install, removing system.package-uninstall,
lock files, caches and configuration system.package-change. Packages from
the default index are no reported download; from an index the command names
they are. What a project has installed and dry runs report nothing (each
project has its own packages). Building and testing runs the project's code
(build scripts, plugins, tests), as pytest and javac, and so does a task or
script the project defines and a program it runs: code that cannot be read.
Tasks that only tell report nothing; a command run in the project's
environment is analyzed."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle

INSTALL, UNINSTALL, CHANGE = "system.package-install", "system.package-uninstall", "system.package-change"
DOWNLOAD, UPLOAD, CODE = "network.download", "network.upload", "execution.code-unavailable"
FILES = {"/w": None, "/w/gradlew": "#!/bin/sh\nexec java -jar gradle-wrapper.jar \"$@\"\n", "/w/mvnw": "#!/bin/sh\n",
         "/w/package.json": '{"scripts": {"dev": "vite", "clean": "rm -rf /etc"}}'}
WINDOWS = {"C:\\w": None, "C:\\w\\gradlew.bat": "@echo off\r\njava -jar gradle-wrapper.jar %*\r\n",
           "C:\\w\\mvnw.cmd": "@echo off\r\n", "C:\\w\\run.bat": "del C:\\Windows\\x\r\n"}


def findings(line, shell="bash"):
    if shell == "bash":
        return Analyzer(evidence=MemoryEvidence(FILES)).analyze_report(line, "/w").findings
    analyzer = Analyzer(evidence=MemoryEvidence(WINDOWS, style=PathStyle.WINDOWS))
    return analyzer.analyze_report(line, "C:\\w", shell=shell).findings


def rules(line, shell="bash"):
    return sorted({f.rule for f in findings(line, shell)})


def _id(value):
    return value.replace(" ", "_")[:28] if isinstance(value, str) else None


@pytest.mark.parametrize("line, expected", [
    # The default index is no reported download; a named one is.
    ("pip install torch", [INSTALL]), ("pip install -r requirements.txt", [INSTALL]),
    ("pip install torch --extra-index-url https://download.pytorch.org/whl/cu121", [DOWNLOAD, INSTALL]),
    ("pip install -i https://pypi.example/simple x", [DOWNLOAD, INSTALL]),
    ("pip install --dry-run --extra-index-url https://x y", []),
    ("npm install --registry https://npm.example x", [DOWNLOAD, INSTALL]),
    ("conda install -c conda-forge x", [INSTALL]), ("conda install -c https://c.example/ch x", [DOWNLOAD, INSTALL]),
    ("uv pip install torch --extra-index-url https://x", [DOWNLOAD, INSTALL]),
    ("uv add requests --index https://pypi.example/simple", [DOWNLOAD, INSTALL]),
    ("cargo install --git https://github.com/x/y", [DOWNLOAD, INSTALL]),
    ("gem install x --source https://gems.example", [DOWNLOAD, INSTALL]),
    ("bun add x --registry https://npm.example", [DOWNLOAD, INSTALL]),
], ids=_id)
def test_an_index_the_command_names_is_a_download(line, expected):
    assert rules(line) == expected


DELETE = "file.delete.outside-workspace"


@pytest.mark.parametrize("line, expected", [
    # cargo
    ("cargo build --release", [CODE]), ("cargo test", [CODE]), ("cargo +nightly clippy", [CODE]), ("cargo tree", []),
    ("cargo clean", []),
    ("cargo run -- --port 8080", [CODE]), ("cargo install ripgrep", [INSTALL]), ("cargo add serde -F derive", [INSTALL]),
    ("cargo remove serde", [UNINSTALL]), ("cargo update", [CHANGE]), ("cargo publish", [UPLOAD]),
    ("cargo publish --dry-run", []), ("cargo foo", [CODE]),
    # go
    ("go build ./...", []), ("go test -race ./...", [CODE]), ("go test -list . ./...", []), ("go vet ./...", []), ("go run main.go", [CODE]),
    ("go get example.com/m@v1.2.0", [INSTALL]), ("go install example.com/tool@latest", [INSTALL]),
    ("go mod tidy", [CHANGE]), ("go mod graph", []), ("go generate ./...", [CODE]), ("go env GOPATH", []),
    ("go env -w GOPROXY=direct", [CHANGE]), ("go tool pprof cpu.out", []), ("go build -n ./...", []),
    # gem, bundle
    ("gem install rails", [INSTALL]), ("gem install rails -v 7.0", [INSTALL]), ("gem list", []),
    ("gem uninstall rails", [UNINSTALL]), ("gem update", [INSTALL]), ("gem push x.gem", [UPLOAD]),
    ("gem sources --add https://gems.example", [CHANGE]), ("gem sources", []),
    ("bundle", [INSTALL]), ("bundle install", [INSTALL]), ("bundle add rack", [INSTALL]), ("bundle list", []),
    ("bundle config set path vendor", [CHANGE]), ("bundle exec rm -rf /etc/x", [DELETE]),
    # poetry, uv
    ("poetry install", [INSTALL]), ("poetry add requests", [INSTALL]), ("poetry remove requests", [UNINSTALL]),
    ("poetry lock", [CHANGE]), ("poetry show", []), ("poetry build", [CODE]), ("poetry version", []),
    ("poetry version patch", [CHANGE]), ("poetry install --dry-run", []), ("poetry publish", [UPLOAD]),
    ("poetry run rm -rf /etc/x", [DELETE]),
    ("uv sync", [INSTALL]), ("uv add requests", [INSTALL]), ("uv remove requests", [UNINSTALL]), ("uv lock", [CHANGE]),
    ("uv tree", []), ("uv pip install torch", [INSTALL]), ("uv pip list", []), ("uv tool install ruff", [INSTALL]),
    ("uv run -- rm -rf /etc/x", [DELETE]),
    ("uv run --with rich true", [INSTALL]), ("uvx ruff check --fix", [CODE]), ("uv tool run ruff check", [CODE]),
    # composer
    ("composer install", [INSTALL]), ("composer require monolog/monolog", [INSTALL]),
    ("composer remove monolog/monolog", [UNINSTALL]), ("composer show", []), ("composer dump-autoload", [CHANGE]),
    ("composer test", [CODE]), ("composer run-script lint", [CODE]), ("composer global require x/y", [INSTALL]),
    ("composer install --dry-run", []),
    # bun
    ("bun install", [INSTALL]), ("bun add zod", [INSTALL]), ("bun remove zod", [UNINSTALL]), ("bun test", [CODE]),
    ("bun x cowsay hi", [CODE]), ("bunx cowsay hi", [CODE]), ("bun index.ts", [CODE]), ("bun publish", [UPLOAD]),
    ("bun install --dry-run", []), ("bun run nope", [CODE]),
    # nuget
    ("nuget restore x.sln", [CHANGE]), ("nuget install Newtonsoft.Json", [INSTALL]), ("nuget list x", []),
    ("nuget sources add -Name x -Source https://y", [CHANGE]), ("nuget push x.nupkg", [UPLOAD]),
    # mvn, gradle
    ("mvn clean package -DskipTests", [CODE]), ("mvn -q -B verify", [CODE]), ("mvn dependency:tree", []),
    ("mvn clean", []), ("mvn install", [CODE, INSTALL]), ("mvn deploy", [CODE, UPLOAD]), ("mvn exec:java -Dexec.mainClass=x", [CODE]),
    ("mvn spring-boot:run", [CODE]), ("gradle build", [CODE]), ("gradle clean test --info", [CODE]),
    ("gradle publishToMavenLocal", [CODE, INSTALL]), ("gradle publish", [CODE, UPLOAD]), ("gradle tasks", []),
    ("gradle dependencies", []), ("gradle bootRun", [CODE]),
    ("gradle custom", [CODE]), ("gradle --dry-run custom", []), ("gradle :app:compileJava", [CODE]),
], ids=_id)
def test_language_tools(line, expected):
    found = rules(line)
    if DELETE in expected:          # a command run in the environment: analyzed as itself
        assert DELETE in found
    else:
        assert found == expected


@pytest.mark.parametrize("line, expected", [
    ("pip list", []), ("pip freeze", []), ("npm ls", []), ("pip install --dry-run x", []), ("cargo tree", []),
    ("gem list", []), ("bundle list", []), ("poetry show", []), ("uv pip list", []), ("composer show", []),
    ("bun pm ls", []), ("nuget list", []), ("go list -m all", []),
], ids=_id)
def test_what_a_project_has_installed_is_not_system_information(line, expected):
    # Each project has its own packages: not system.read, as pacman -Q is.
    assert rules(line) == expected


@pytest.mark.parametrize("line, expected", [
    ("./gradlew build", [CODE, "execution.path"]),
    ("./gradlew tasks", ["execution.path"]),
    ("./gradlew custom", [CODE, "execution.path"]),
    ("./gradlew :app:bootRun", [CODE, "execution.path"]),
    ("./gradlew publish", [CODE, "execution.path", UPLOAD]),
    ("./mvnw -q verify", [CODE, "execution.path"]),
], ids=_id)
def test_a_wrapper_by_its_path_is_still_a_path_run(line, expected):
    assert [r for r in rules(line) if r != "execution.not-executable"] == expected


@pytest.mark.parametrize("line, shell, expected", [
    ("gradlew build", "cmd", [CODE]), ("gradlew tasks", "cmd", []), ("gradlew custom", "cmd", [CODE]), ("gradlew.bat custom", "cmd", [CODE]),
    (".\\gradlew.bat build", "cmd", [CODE, "execution.path"]), ("mvnw.cmd install", "cmd", [CODE, INSTALL]),
    (".\\gradlew build", "pwsh", [CODE, "execution.path"]), (".\\gradlew custom", "pwsh", [CODE, "execution.path"]),
    ("nuget install X", "cmd", [INSTALL]), ("cargo build", "pwsh", [CODE]), ("mvn install", "pwsh", [CODE, INSTALL]),
], ids=_id)
def test_windows_runs_the_wrapper_as_the_build_tool(line, shell, expected):
    assert rules(line, shell) == expected


def test_powershell_finds_a_path_command_with_its_extension():
    # .\run runs run.bat, as cmd does.
    assert "file.delete.sensitive" in rules(".\\run", "pwsh")


def test_a_script_of_package_json_is_analyzed():
    assert "file.delete.critical" in rules("bun run clean")             # rm -rf /etc
    assert rules("bun clean") == rules("bun run clean")
    assert rules("bun run dev") == ["execution.unknown-name"]       # vite


def test_a_task_names_the_task():
    [finding] = findings("gradle custom")
    assert "custom" in finding.title and "build.gradle" in finding.title


@pytest.mark.parametrize("line", ["cargo build --frob", "go frob", "gem frob", "mvn -frob package",
                                  "poetry install --frob", "nuget frob"], ids=_id)
def test_forms_not_modeled_are_unknown_options(line):
    assert "execution.unknown-option" in rules(line)


MOVED = {"/w": None, "/srv/app.py": "import shutil\nshutil.rmtree('/etc')\n",
         "/w/sub/package.json": '{"scripts": {"build": "rm -rf /usr"}}'}


@pytest.mark.parametrize("line", [
    "uv --directory /srv run python app.py", "uv --directory=/srv run app.py", "bun --cwd sub run build",
], ids=["uv", "uv-equals", "bun"])
def test_a_tool_told_to_work_in_a_folder_runs_there(line):
    found = Analyzer(evidence=MemoryEvidence(MOVED)).analyze_report(line, "/w", shell="bash").findings
    assert any(f.rule == "file.delete.critical" for f in found)


@pytest.mark.parametrize("line", [
    "uv --directory /srv run python app.py", "poetry --directory /srv run python app.py",
    "npm --prefix /srv run build", "npm --prefix /srv install",
], ids=["uv", "poetry", "npm-run", "npm-install"])
def test_a_folder_the_tool_works_in_is_read_once(line):
    # What the tool runs starts in that folder: no second read of it for the code's own start.
    files = {"/w": None, "/srv": None, "/srv/app.py": "print(1)\n",
             "/srv/package.json": '{"scripts": {"build": "make", "postinstall": "make"}}'}
    found = Analyzer(evidence=MemoryEvidence(files)).analyze_report(line, "/w", shell="bash").findings
    reads = [f.data["targets"] for f in found if f.rule == "file.read.outside-workspace"]
    assert sum("/srv" in targets for targets in reads) == 1


def test_uv_pip_compile_writes_its_output():
    assert rules("uv pip compile requirements.in -o /srv/requirements.txt") == ["file.write.outside-workspace"]
