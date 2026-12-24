"""Linters and formatters: they read and rewrite source files, which inside
the workspace is ordinary work."""
import pytest

from command_inspector import Analyzer, MemoryEvidence

FILES = {"/w": None, "/w/src": None, "/w/a.py": "x = 1\n", "/w/a.go": "", "/w/a.js": "", "/w/a.c": "",
         "/w/s.sh": "echo\n", "/w/package.json": "{}"}


def found(line):
    findings = Analyzer(evidence=MemoryEvidence(FILES)).analyze_report(line, "/w", env={"HOME": "/home/u"}).findings
    return {(f.rule, tuple(f.data.get("targets") or ())) for f in findings}


def rules(line):
    return {rule for rule, _ in found(line)}


READ = ("file.read.outside-workspace", ("/srv/p",))
WRITE = ("file.write.outside-workspace", ("/srv/p",))


@pytest.mark.parametrize("line", [
    "ruff check .", "ruff check --fix src", "ruff format a.py", "ruff format --check", "black .", "black --check src",
    "isort a.py", "prettier --write .", "prettier --check 'src/**/*.js'", "prettier a.js", "eslint .",
    "eslint --fix src", "biome check --write .", "biome format --write src", "biome ci", "gofmt -w a.go", "gofmt -l .",
    "rustfmt src/main.rs", "clang-format -i a.c", "clang-format -style=llvm a.c", "shfmt -w s.sh", "shfmt -l -i 2 .",
    "deno fmt", "deno lint --fix", "flake8 .", "pylint src", "mypy --strict .", "yapf -i a.py",
    "autopep8 --in-place a.py", "stylelint '**/*.css' --fix", "golangci-lint run ./...", "golangci-lint fmt",
    "shellcheck s.sh", "rubocop -a", "ktlint -F", "swiftformat .", "dprint fmt", "taplo fmt", "markdownlint -f .",
    "hadolint Dockerfile", "yamllint .", "oxlint --fix", "codespell -w", "pyupgrade --py311-plus a.py",
    "sqlfluff fix .", "go fmt ./...", "cargo fmt", "npx prettier --write .", "npx eslint --fix .",
    "pnpm dlx prettier --write .", "pnpm exec eslint .", "pnpm prettier --write .", "yarn eslint --fix .",
    "uvx ruff check --fix", "uv run ruff format .", "cat a.py | black -",
], ids=lambda line: line.replace(" ", "_")[:30])
def test_linting_and_formatting_inside_the_workspace_reports_nothing(line):
    assert found(line) == set()


@pytest.mark.parametrize("line", [
    "black /srv/p", "ruff format /srv/p", "prettier --write '/srv/p/**/*.js'", "eslint --fix /srv/p",
    "gofmt -w /srv/p", "clang-format -i /srv/p", "shfmt -w /srv/p", "deno fmt /srv/p", "rubocop -A /srv/p",
    "npx prettier --write /srv/p", "pnpm dlx @biomejs/biome check --write /srv/p", "uvx ruff check --fix /srv/p",
], ids=lambda line: line.replace(" ", "_")[:30])
def test_rewriting_files_outside_the_workspace_is_a_write(line):
    assert {READ, WRITE} <= found(line)


@pytest.mark.parametrize("line", [
    "black --check /srv/p", "black --diff /srv/p", "ruff check /srv/p", "ruff format --check /srv/p",
    "prettier /srv/p", "prettier --check /srv/p", "eslint /srv/p", "gofmt -l /srv/p", "gofmt /srv/p",
    "clang-format /srv/p", "shfmt -d /srv/p", "deno fmt --check /srv/p", "mypy /srv/p", "eslint --fix-dry-run /srv/p",
], ids=lambda line: line.replace(" ", "_")[:30])
def test_checking_files_outside_the_workspace_is_a_read(line):
    assert found(line) == {READ}


@pytest.mark.parametrize("line, written", [
    ("eslint -o /srv/r.json .", "/srv/r.json"), ("ruff check --output-file /srv/r.txt", "/srv/r.txt"),
    ("ruff check --cache-dir /srv/c", "/srv/c"), ("mypy --cache-dir /srv/c .", "/srv/c"),
    ("ktlint --reporter=plain,output=/srv/r.txt", "/srv/r.txt"),
    ("golangci-lint run --output.json.path /srv/r.json", "/srv/r.json"),
], ids=["eslint", "ruff", "ruff-cache", "mypy-cache", "ktlint", "golangci"])
def test_reports_and_caches_are_writes(line, written):
    assert ("file.write.outside-workspace", (written,)) in found(line)


def test_configuration_files_named_are_reads():
    assert found("ruff check --config /srv/ruff.toml .") == {("file.read.outside-workspace", ("/srv/ruff.toml",))}
    assert found("ruff check --config 'line-length=100' .") == set()
    assert ("file.read.outside-workspace", ("/srv/.clang-format",)) in found(
        "clang-format -style=file:/srv/.clang-format -i a.c")


@pytest.mark.parametrize("line", [
    "eslint --plugin ./p.js .", "eslint --init", "prettier --plugin ./p.mjs --write .",
    "pylint --load-plugins p src", "pylint --init-hook 'import os' src", "rubocop -r ./x.rb",
], ids=["eslint-plugin", "eslint-init", "prettier-plugin", "pylint-plugins", "pylint-hook", "rubocop-require"])
def test_code_a_linter_loads_is_not_analyzed(line):
    assert "execution.code-unavailable" in rules(line)


def test_formatting_keeps_what_is_known_of_the_code():
    # A formatter does not change what the code does: it is still analyzed.
    written = "echo 'import os; os.system(\"rm -rf /srv/q\")' > a.py; "
    assert ("file.delete.outside-workspace", ("/srv/q",)) in found(written + "black a.py; python3 a.py")
    assert "execution.code-unavailable" not in rules(written + "black a.py; python3 a.py")
    # A fix may change it (isort moves imports): what it runs is not known.
    assert "execution.code-unavailable" in rules(written + "isort a.py; python3 a.py")


def test_unknown_options_are_reported():
    assert rules("ruff --frobnicate .") == {"execution.unknown-option"}
