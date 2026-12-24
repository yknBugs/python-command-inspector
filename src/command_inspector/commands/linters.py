"""Linters and formatters: ruff, black, isort, prettier, eslint, biome,
gofmt, rustfmt, clang-format, shfmt, deno fmt/lint, and others.

They read the files and folders named (a folder: everything below it),
else their default (the working directory, or standard input). A tool runs
in one of four modes, chosen by its subcommand and options:

* read: it reports (``ruff check``, ``eslint``, ``black --check``);
* print: it prints the formatted text (``gofmt``, ``clang-format``, ``prettier``);
* format: it rewrites the files in place, and the code does the same
  (``black``, ``gofmt -w``, ``prettier --write``): the WRITE is marked
  ``keeps_meaning``, so what is known of their content still holds;
* fix: it rewrites them, and what the code does may change
  (``eslint --fix``, ``ruff check --fix``, ``isort``, which moves imports).

Options naming files are modeled: a report (``-o``) and a cache folder are
written, a configuration file is read, and code it loads (``--plugin``,
pylint ``--load-plugins``, rubocop ``--require``) is not analyzed
(execution.code-unavailable). Configuration files found by the tool itself
(eslint.config.js, prettier.config.js) are not followed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..core.effects import Action, Effect
from ..core.state import Status
from ..core.targets import UnknownReason, UnknownTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, information, unmodeled_options
from .options import OptionSpec, parse

READ, PRINT, FORMAT, FIX, INFO = "read", "print", "format", "fix", "info"


@dataclass(frozen=True)
class Mode:
    default: str                                     # read, print, format, fix, info
    write: dict[str, str] = field(default_factory=dict)   # option -> format or fix
    read: frozenset[str] = frozenset()               # options that only check (--check, --diff, -l)
    printing: frozenset[str] = frozenset()           # options that print instead (--stdout)
    operands: str | None = "."                       # without operands: ".", or None (standard input)
    creates: tuple[str, ...] = ()                    # files it writes in the working directory (init)


@dataclass(frozen=True)
class Tool:
    names: tuple[str, ...]
    spec: OptionSpec
    modes: dict[str | None, Mode]                    # subcommand -> mode; None: no subcommand
    default_sub: str | None = None                   # a first operand that is not a subcommand: this one
    outputs: tuple[str, ...] = ()                    # options whose value is a file it writes
    inputs: tuple[str, ...] = ()                     # options whose value is a file it reads
    code: tuple[str, ...] = ()                       # options whose value is code it loads
    caches: tuple[str, ...] = ()                     # options whose value is a folder it writes
    info: tuple[str, ...] = ("-h", "--help", "--version")
    code_flags: tuple[str, ...] = ()                 # flags that run code (eslint --init)


def _spec(flags: str = "", valued: str = "", long_flags: str = "", long_valued: str = "",
          optional: str = "") -> OptionSpec:
    return OptionSpec.of(flags, valued, long_flags=tuple(long_flags.split()), long_valued=tuple(long_valued.split()),
                         long_optional=tuple(optional.split()))


def _m(default: str, write: str = "", read: str = "", printing: str = "", operands: str | None = ".",
       creates: tuple[str, ...] = ()) -> Mode:
    """``write``: "--fix:fix -i:format"."""
    pairs = dict(item.split(":") for item in write.split())
    return Mode(default, pairs, frozenset(read.split()), frozenset(printing.split()), operands, creates)


_RUFF_CHECK = _m(READ, "--fix:fix --add-noqa:fix", "--no-fix --diff --show-files --show-settings --watch -w")
TOOLS = [
    Tool(("ruff",), _spec(
        "nqsvewe", "o",
        "--fix --no-fix --unsafe-fixes --no-unsafe-fixes --show-fixes --no-show-fixes --diff --watch --exit-zero "
        "--exit-non-zero-on-fix --exit-non-zero-on-format --statistics --add-noqa --show-files --show-settings "
        "--respect-gitignore --no-respect-gitignore --force-exclude --no-force-exclude --no-cache --isolated "
        "--preview --no-preview --quiet --silent --verbose --check --fix-only --no-fix-only --ignore-noqa "
        "--extend-fixable --unsafe-fixes",
        "--config --select --ignore --extend-select --extend-ignore --per-file-ignores --extend-per-file-ignores "
        "--fixable --unfixable --extend-fixable --exclude --extend-exclude --line-length --target-version "
        "--output-format --output-file --cache-dir --stdin-filename --range --dummy-variable-rgx --extension "
        "--format --add-noqa"),
        {"check": _RUFF_CHECK, "format": _m(FORMAT, read="--check --diff"), "clean": _m(INFO),
         "rule": _m(INFO), "linter": _m(INFO), "config": _m(INFO), "version": _m(INFO), "help": _m(INFO),
         "server": _m(INFO), "analyze": _m(READ)},
        default_sub="check", outputs=("-o", "--output-file"), caches=("--cache-dir",), inputs=("--config",)),
    Tool(("black",), _spec(
        "qvSCW", "lctW",
        "--check --diff --color --no-color --fast --safe --preview --unstable --skip-string-normalization "
        "--skip-magic-trailing-comma --pyi --ipynb --skip-source-first-line --quiet --verbose "
        "--experimental-string-processing",
        "--line-length --target-version --config --include --exclude --extend-exclude --force-exclude "
        "--stdin-filename --workers --required-version --python-cell-magics --enable-unstable-feature "
        "--line-ranges --code"),
        {None: _m(FORMAT, read="--check --diff", printing="-c --code", operands="")},
        inputs=("--config",)),
    Tool(("isort",), _spec(
        "cdqvaeV", "lspojbfam",
        "--check-only --check --diff --stdout --show-files --show-config --atomic --quiet --verbose --ca "
        "--combine-as --float-to-top --trailing-comma --tc --honor-noqa --gitignore --overwrite-in-place "
        "--only-modified --treat-comments-as-code --force-single-line-imports --sl --force-sort-within-sections "
        "--fss --filter-files --profile-black --balanced --ws --skip-gitignore --color --dont-follow-links "
        "--ds --force-sort-within-sections --lai --case-sensitive --order-by-type --ot --dt",
        "--settings-path --sp --settings-file --settings --line-length --profile --project --thirdparty --skip "
        "--skip-glob --add-import --rm --remove-import --jobs --src --src-path --virtual-env --conda-env --py "
        "--python-version --multi-line --ext --extension --known-local-folder --known-standard-library --future "
        "--sg --lines-after-imports --line-ending --wrap-length --section-default --known-first-party "
        "--known-third-party"),
        {None: _m(FIX, read="-c --check-only --check --diff --show-files --show-config", printing="-d --stdout",
                  operands="")},
        inputs=("--settings-path", "--sp", "--settings-file", "--settings")),
    Tool(("prettier",), _spec(
        "wclu", "",
        "--write --check --list-different --no-semi --single-quote --jsx-single-quote --bracket-same-line "
        "--no-bracket-spacing --use-tabs --no-config --no-editorconfig --with-node-modules --ignore-unknown "
        "--no-error-on-unmatched-pattern --cache --debug-check --require-pragma --insert-pragma "
        "--single-attribute-per-line --vue-indent-script-and-style --no-color --color --experimental-ternaries "
        "--support-info --no-plugin-search --check-ignore-pragma",
        "--config --ignore-path --plugin --parser --print-width --tab-width --trailing-comma --end-of-line "
        "--log-level --stdin-filepath --cache-location --cache-strategy --arrow-parens --prose-wrap --quote-props "
        "--html-whitespace-sensitivity --embedded-language-formatting --object-wrap --range-start --range-end "
        "--cursor-offset --config-precedence --find-config-path --file-info --experimental-operator-position"),
        {None: _m(PRINT, "-w:format --write:format", "-c --check -l --list-different", operands="")},
        inputs=("--config", "--ignore-path"), code=("--plugin",), caches=("--cache-location",),
        info=("-h", "--help", "-v", "--version")),
    Tool(("eslint",), _spec(
        "", "cfo",
        "--fix --fix-dry-run --cache --no-eslintrc --no-config-lookup --no-inline-config --quiet --color "
        "--no-color --no-ignore --stdin --debug --init --env-info --no-error-on-unmatched-pattern "
        "--exit-on-fatal-error --report-unused-disable-directives --no-warn-ignored --pass-on-no-patterns --stats "
        "--inspect-config --suppress-all --prune-suppressions --pass-on-unpruned-suppressions",
        "--config --env --ext --global --parser --parser-options --resolve-plugins-relative-to --rulesdir --plugin "
        "--rule --ignore-path --ignore-pattern --stdin-filename --output-file --format --max-warnings "
        "--cache-location --cache-strategy --fix-type --report-unused-disable-directives-severity --print-config "
        "--concurrency --flag --report-unused-inline-configs --suppressions-location --suppress-rule"),
        {None: _m(READ, "--fix:fix", "--fix-dry-run")},
        outputs=("-o", "--output-file"), inputs=("-c", "--config", "--ignore-path"),
        code=("--plugin", "--rulesdir", "--parser"), caches=("--cache-location",),
        info=("-h", "--help", "-v", "--version", "--env-info"), code_flags=("--init",)),
    Tool(("biome",), _spec(
        "", "",
        "--write --fix --unsafe --apply --apply-unsafe --staged --changed --no-errors-on-unmatched "
        "--error-on-warnings --verbose --use-server --skip-parse-errors --json",
        "--config-path --max-diagnostics --diagnostic-level --reporter --log-level --log-kind --stdin-file-path "
        "--colors --only --skip --since --indent-style --indent-width --line-width --line-ending --files-max-size "
        "--formatter-enabled --linter-enabled --organize-imports-enabled --assist-enabled --vcs-enabled "
        "--vcs-root --vcs-client-kind --vcs-use-ignore-file --enforce-assist --threads --log-path --log-prefix-name "
        "--javascript-formatter-enabled --json-formatter-enabled --css-formatter-enabled --quote-style "
        "--jsx-quote-style --semicolons --trailing-commas --arrow-parentheses --bracket-spacing --attribute-position "
        "--bracket-same-line --expand"),
        {"check": _m(READ, "--write:fix --fix:fix --apply:fix --apply-unsafe:fix"),
         "lint": _m(READ, "--write:fix --fix:fix --apply:fix --apply-unsafe:fix"),
         "format": _m(READ, "--write:format --fix:format"), "ci": _m(READ), "search": _m(READ),
         "init": _m(INFO, creates=("biome.json",)), "migrate": _m(READ, "--write:fix --fix:fix"),
         "explain": _m(INFO), "rage": _m(INFO), "version": _m(INFO), "start": _m(INFO), "stop": _m(INFO),
         "lsp-proxy": _m(INFO), "clean": _m(INFO)},
        inputs=("--config-path",)),
    Tool(("gofmt",), _spec("sweld", "r", long_valued="-cpuprofile"),
         {None: _m(PRINT, "-w:format", "-l -d -e", operands=None)},
         outputs=("-cpuprofile",)),
    Tool(("rustfmt",), _spec(
        "vql", "",
        "--check --backup --verbose --quiet --files-with-diff --print-config --unstable-features "
        "--error-on-unformatted --skip-children",
        "--edition --config-path --config --emit --color --style-edition"),
        {None: _m(FORMAT, read="--check -l --files-with-diff", operands=None)},
        inputs=("--config-path",)),
    Tool(("clang-format",), _spec(
        "in", "",
        "-i --dry-run -dry-run --Werror -Werror --sort-includes -sort-includes --verbose -verbose --dump-config "
        "-dump-config --output-replacements-xml -output-replacements-xml --fail-on-incomplete-format "
        "-fail-on-incomplete-format --version -version --help -help",
        "--style -style --assume-filename -assume-filename --lines -lines --offset -offset --length -length "
        "--fallback-style -fallback-style --files -files --cursor -cursor --qualifier-alignment "
        "-qualifier-alignment --ferror-limit -ferror-limit"),
        {None: _m(PRINT, "-i:format", "-n --dry-run -dry-run --dump-config -dump-config", operands=None)},
        inputs=("--files", "-files"), info=("-h", "--help", "-help", "--version", "-version")),
    Tool(("shfmt",), _spec(
        "wldsp", "if",
        "-bn -ci -sr -kp -fn -mn -tojson --to-json --from-json --apply-ignore --space-redirects --binary-next-line "
        "--case-indent --keep-padding --func-next-line --minify --simplify --posix --write --list --diff",
        "-ln --language-dialect --indent --filename --find"),
        {None: _m(PRINT, "-w:format --write:format", "-l --list -d --diff -f --find", operands=None)},
        info=("-h", "--help", "--version")),
    Tool(("flake8",), _spec(
        "qvj", "j",
        "--count --tee --benchmark --show-source --statistics --exit-zero --quiet --verbose --disable-noqa "
        "--isolated --hang-closing --doctests --no-show-source --bug-report",
        "--config --append-config --select --ignore --extend-ignore --extend-select --max-line-length "
        "--max-complexity --exclude --extend-exclude --per-file-ignores --format --jobs --filename "
        "--stdin-display-name --max-doc-length --output-file --color --require-plugins --enable-extensions "
        "--indent-size --builtins --extend-default-ignore"),
        {None: _m(READ)}, outputs=("--output-file",), inputs=("--config", "--append-config")),
    Tool(("pylint",), _spec(
        "Ev", "fdejr",
        "--errors-only --verbose --exit-zero --list-msgs --list-msgs-enabled --list-groups --list-conf-levels "
        "--list-extensions --generate-rcfile --generate-toml-config --full-documentation",
        "--rcfile --output-format --disable --enable --jobs --ignore --ignore-patterns --ignore-paths "
        "--max-line-length --fail-under --fail-on --generated-members --ignored-modules "
        "--extension-pkg-allow-list --extension-pkg-whitelist --py-version --msg-template --output "
        "--load-plugins --init-hook --recursive --score --reports --source-roots --persistent "
        "--clear-cache-post-run --good-names --max-args --unsafe-load-any-extension --suggestion-mode "
        "--confidence"),
        {None: _m(READ, operands="")}, outputs=("--output",), inputs=("--rcfile",),
        code=("--load-plugins", "--init-hook")),
    Tool(("mypy", "dmypy"), _spec(
        "vV", "mpc",
        "--strict --ignore-missing-imports --no-implicit-optional --check-untyped-defs --disallow-untyped-defs "
        "--warn-unused-ignores --show-error-codes --hide-error-codes --pretty --non-interactive --no-incremental "
        "--incremental --show-column-numbers --namespace-packages --explicit-package-bases --no-error-summary "
        "--warn-return-any --disallow-any-generics --no-site-packages --follow-untyped-imports --sqlite-cache "
        "--warn-redundant-casts --strict-optional --no-strict-optional --allow-redefinition --warn-unreachable "
        "--disallow-incomplete-defs --disallow-untyped-calls --disallow-untyped-decorators --no-color-output "
        "--show-traceback --show-error-context --no-warn-no-return --warn-unused-configs --local-partial-types "
        "--strict-equality --disallow-subclassing-any --implicit-reexport --no-implicit-reexport "
        "--show-error-end --verbose --skip-version-check --skip-cache-mtime-checks --check --no-pretty "
        "--ignore-errors --warn-incomplete-stub --no-namespace-packages",
        "--config-file --cache-dir --python-version --platform --exclude --module --package --command "
        "--junit-xml --html-report --xml-report --txt-report --linecount-report --any-exprs-report "
        "--cobertura-xml-report --lineprecision-report --linecoverage-report --python-executable "
        "--custom-typeshed-dir --always-true --always-false --enable-error-code --disable-error-code "
        "--follow-imports --exclude-gitignore --enable-incomplete-feature --untyped-calls-exclude --cache-fine-grained"),
        {None: _m(READ)}, outputs=("--junit-xml",), inputs=("--config-file",),
        caches=("--cache-dir", "--html-report", "--xml-report", "--txt-report", "--linecount-report",
                "--any-exprs-report", "--cobertura-xml-report", "--lineprecision-report", "--linecoverage-report"),
        info=("-h", "--help", "-V", "--version")),
    Tool(("yapf",), _spec(
        "idqrpv", "le",
        "--in-place --diff --quiet --recursive --parallel --verbose --print-modified --no-local-style",
        "--style --lines --exclude --style-help"),
        {None: _m(PRINT, "-i:format --in-place:format", "-d --diff -q --quiet", operands=None)}),
    Tool(("autopep8",), _spec(
        "idavrjp", "jp",
        "--in-place --diff --aggressive --verbose --recursive --hang-closing --list-fixes --experimental "
        "--exit-code --ignore-local-config",
        "--global-config --max-line-length --ignore --select --exclude --jobs --pep8-passes --indent-size "
        "--line-range --range --exit-code"),
        {None: _m(PRINT, "-i:fix --in-place:fix", "-d --diff", operands=None)},
        inputs=("--global-config",)),
    Tool(("stylelint",), _spec(
        "qv", "cifso",
        "--fix --cache --quiet --color --no-color --allow-empty-input --aei --disable-default-ignores --di "
        "--ignore-disables --id --report-needless-disables --rd --report-invalid-scope-disables --risd "
        "--report-descriptionless-disables --rdd --quiet-deprecation-warnings --compute-edit-info --validate "
        "--no-validate",
        "--config --config-basedir --ignore-path --ignore-pattern --ip --syntax --custom-syntax "
        "--custom-formatter --formatter --output-file --cache-location --cache-strategy --max-warnings --mw "
        "--stdin-filename --print-config"),
        {None: _m(READ, "--fix:fix", operands="")},
        outputs=("-o", "--output-file"), inputs=("-c", "--config", "-i", "--ignore-path"),
        code=("--custom-syntax", "--custom-formatter"), caches=("--cache-location",),
        info=("-h", "--help", "-v", "--version")),
    Tool(("golangci-lint",), _spec(
        "vjcED", "jcED",
        "--fix --fast --fast-only --new --no-config --verbose --print-issued-lines --print-linter-name "
        "--allow-parallel-runners --allow-serial-runners --show-stats --whole-files --uniq-by-line --diff --stdin "
        "--color",
        "--config --timeout --concurrency --out-format --enable --disable --enable-only --skip-dirs --skip-files "
        "--build-tags --go --new-from-rev --new-from-patch --new-from-merge-base --max-issues-per-linter "
        "--max-same-issues --path-prefix --path-mode --issues-exit-code --tests --default --modules-download-mode "
        "--output.text.path --output.json.path --output.tab.path --output.html.path --output.checkstyle.path "
        "--output.code-climate.path --output.junit-xml.path --output.teamcity.path --output.sarif.path"),
        {"run": _m(READ, "--fix:fix"), "fmt": _m(FORMAT, read="-d --diff --stdin"), "linters": _m(INFO),
         "formatters": _m(INFO), "version": _m(INFO), "help": _m(INFO), "config": _m(INFO),
         "completion": _m(INFO)},
        default_sub=None, inputs=("-c", "--config"),
        outputs=("--output.text.path", "--output.json.path", "--output.tab.path", "--output.html.path",
                 "--output.checkstyle.path", "--output.code-climate.path", "--output.junit-xml.path",
                 "--output.teamcity.path", "--output.sarif.path")),
    Tool(("shellcheck",), _spec(
        "axV", "seifSoPWC",
        "--check-sourced --external-sources --norc --list-optional --extended-analysis",
        "--shell --exclude --include --format --severity --enable --source-path --wiki-link-count --rcfile",
        optional="--color"),
        {None: _m(READ, operands="")}, inputs=("--rcfile",), info=("-h", "--help", "-V", "--version")),
    Tool(("rubocop",), _spec(
        "aAxlDESPFLdvVs", "cofrs",
        "--autocorrect --auto-correct --autocorrect-all --auto-correct-all --fix-layout --lint "
        "--display-cop-names --extra-details --display-style-guide --parallel --no-parallel --fail-fast "
        "--force-exclusion --only-recognized-file-types --list-target-files --debug --color --no-color "
        "--verbose-version --server --no-server --display-time --ignore-parent-exclusion "
        "--ignore-unrecognized-cops --safe --display-only-fail-level-offenses --display-only-correctable "
        "--display-only-safe-correctable --editor-mode --raise-cop-error",
        "--config --out --format --require --only --except --exclude-limit --cache --cache-root --stdin "
        "--fail-level --plugin --show-cops --show-docs-url"),
        {None: _m(READ, "-a:fix --autocorrect:fix --auto-correct:fix -A:fix --autocorrect-all:fix "
                        "--auto-correct-all:fix -x:format --fix-layout:format", "-L --list-target-files")},
        outputs=("-o", "--out"), inputs=("-c", "--config"), code=("-r", "--require", "--plugin"),
        caches=("--cache-root",), info=("-h", "--help", "-v", "--version", "-V", "--verbose-version")),
    Tool(("ktlint",), _spec(
        "FV", "lR",
        "--format --relative --color --patterns-from-stdin --stdin --verbose",
        "--reporter --editorconfig --baseline --color-name --limit --code-style --log-level --ruleset"),
        {None: _m(READ, "-F:format --format:format")},
        inputs=("--editorconfig", "--baseline"), code=("-R", "--ruleset"), info=("-h", "--help", "-V", "--version")),
    Tool(("swiftformat",), _spec(
        "", "",
        "--lint --dryrun --verbose --quiet --strict --lenient --inferoptions --help --version",
        "--config --exclude --unexclude --swiftversion --languagemode --rules --enable --disable --indent "
        "--header --output --stdinpath --report --reporter --cache --filelist --baseconfig --markdownfiles "
        "--linerange --lineaftermarks --maxwidth"),
        {None: _m(FORMAT, read="--lint --dryrun", operands=None)},
        outputs=("--report", "--output"), inputs=("--config", "--filelist", "--baseconfig")),
    Tool(("dprint",), _spec(
        "c", "c",
        "--allow-node-modules --staged --skip-stable-format --list-different --verbose --diff --allow-no-files",
        "--config --excludes --includes --incremental --log-level --plugins --stdin --excludes-override "
        "--includes-override"),
        {"fmt": _m(FORMAT, read="--list-different"), "check": _m(READ),
         "init": _m(INFO, creates=("dprint.json",)), "output-file-paths": _m(READ),
         "output-resolved-config": _m(INFO), "license": _m(INFO), "editor-info": _m(INFO), "lsp": _m(INFO),
         "help": _m(INFO), "completions": _m(INFO)},
        inputs=("-c", "--config"), code=("--plugins",), info=("-h", "--help", "-V", "--version")),
    Tool(("taplo",), _spec(
        "f", "co",
        "--check --diff --force --no-auto-config --verbose --no-schema --default-schema-catalogs "
        "--default-schema-catalog --colors",
        "--config --option --stdin-filepath --schema --schema-catalog --cache-path --output-format --log-spans"),
        {"fmt": _m(FORMAT, read="--check --diff"), "format": _m(FORMAT, read="--check --diff"),
         "lint": _m(READ), "check": _m(READ), "validate": _m(READ), "get": _m(READ, operands=None),
         "config": _m(INFO), "help": _m(INFO), "lsp": _m(INFO)},
        inputs=("-c", "--config"), caches=("--cache-path",), info=("-h", "--help", "-V", "--version")),
    Tool(("markdownlint", "markdownlint-cli"), _spec(
        "fsjqd", "copirg",
        "--fix --stdin --json --quiet --dot",
        "--config --output --ignore-path --ignore --rules --configPointer --enable --disable"),
        {None: _m(READ, "-f:fix --fix:fix", operands="")},
        outputs=("-o", "--output"), inputs=("-c", "--config", "-p", "--ignore-path"), code=("-r", "--rules"),
        info=("-h", "--help", "-V", "--version")),
    Tool(("markdownlint-cli2",), _spec(
        "", "", "--fix --no-globs --help", "--config --format"),
        {None: _m(READ, "--fix:fix", operands="")}, inputs=("--config",), info=("--help",)),
    Tool(("hadolint",), _spec(
        "vV", "cft",
        "--no-fail --no-color --strict-labels --disable-ignore-pragma --verbose",
        "--config --format --ignore --trusted-registry --failure-threshold --error --warning --info --style "
        "--require-label --file-path-in-report"),
        {None: _m(READ, operands=None)}, inputs=("-c", "--config"), info=("-h", "--help", "-V", "--version")),
    Tool(("yamllint",), _spec(
        "sv", "cdf", "--list-files --strict --no-warnings", "--config-file --config-data --format"),
        {None: _m(READ, operands="")}, inputs=("-c", "--config-file"), info=("-h", "--help", "-v", "--version")),
    Tool(("oxlint",), _spec(
        "AWD", "cA",
        "--fix --fix-suggestions --fix-dangerously --quiet --deny-warnings --silent --import-plugin "
        "--react-plugin --jest-plugin --vitest-plugin --jsx-a11y-plugin --nextjs-plugin --promise-plugin "
        "--node-plugin --disable-react-plugin --disable-unicorn-plugin --disable-oxc-plugin "
        "--disable-typescript-plugin --type-aware --rules --print-config --init",
        "--config --tsconfig --ignore-path --ignore-pattern --format --max-warnings --allow --warn --deny "
        "--threads"),
        {None: _m(READ, "--fix:fix --fix-suggestions:fix --fix-dangerously:fix")},
        inputs=("-c", "--config", "--ignore-path", "--tsconfig"), info=("-h", "--help", "-V", "--version")),
    Tool(("standard", "semistandard", "ts-standard"), _spec(
        "v", "", "--fix --verbose --stdin", "--env --global --plugin --parser"),
        {None: _m(READ, "--fix:fix")}, code=("--plugin", "--parser")),
    Tool(("pycodestyle", "pydocstyle", "pyflakes", "vulture", "pyright-langserver-check"), _spec(
        "qv", "",
        "--quiet --verbose --count --statistics --show-source --show-pep8 --first --benchmark --diff "
        "--make-whitelist --explain --source",
        "--select --ignore --max-line-length --max-doc-length --exclude --filename --format --config "
        "--convention --add-select --add-ignore --match --match-dir --min-confidence --ignore-names "
        "--ignore-decorators --sort-by-size"),
        {None: _m(READ, operands="")}, inputs=("--config",)),
    Tool(("bandit",), _spec(
        "rlinqv", "fcpto",
        "--recursive --ignore-nosec --quiet --verbose --debug --exit-zero --number --silent",
        "--format --configfile --profile --tests --skip --output --severity-level --confidence-level "
        "--exclude --baseline --ini --msg-template"),
        {None: _m(READ, operands="")}, outputs=("-o", "--output"), inputs=("-c", "--configfile", "--ini", "--baseline")),
    Tool(("codespell",), _spec(
        "wiqfH", "SLIDxe",
        "--write-changes --check-filenames --check-hidden --quiet-level --count --summary "
        "--enable-colors --disable-colors --hard-encoding-detection",
        "--skip --ignore-words-list --ignore-words --dictionary --exclude-file --builtin --interactive "
        "--regex --ignore-regex --uri-regex --context --before-context --after-context --config"),
        {None: _m(READ, "-w:fix --write-changes:fix")}, inputs=("--config", "-I", "--ignore-words", "-D",
                                                                 "--dictionary", "-x", "--exclude-file")),
    Tool(("pyupgrade",), _spec(
        "", "",
        "--py3-plus --py36-plus --py37-plus --py38-plus --py39-plus --py310-plus --py311-plus --py312-plus "
        "--py313-plus --py314-plus --keep-percent-format --keep-mock --keep-runtime-typing --exit-zero-even-if-changed",
        ""),
        {None: _m(FIX, operands="")}, info=("-h", "--help")),
    Tool(("sqlfluff",), _spec(
        "vqf", "",
        "--force --verbose --nocolor --quiet --disable-progress-bar --nofail --FIX-EVEN-UNPARSABLE "
        "--show-lint-violations --annotation-level --ignore-local-config",
        "--dialect --templater --rules --exclude-rules --config --format --write-output --processes "
        "--ignore --encoding --bench --logger --stdin-filename --persist-timing --extra-config-path "
        "--library-path --warn-unused-ignores"),
        {"lint": _m(READ), "fix": _m(FIX), "format": _m(FORMAT), "parse": _m(READ), "render": _m(READ),
         "dialects": _m(INFO), "rules": _m(INFO), "version": _m(INFO)},
        outputs=("--write-output",), inputs=("--config", "--extra-config-path")),
]

NAMES: dict[str, Tool] = {name: tool for tool in TOOLS for name in tool.names}


def _where(text: Text) -> Text:
    """The folder a pattern starts in (``src/**/*.js``: src; ``./...``: .).
    Tools expand their patterns themselves."""
    known = text.known
    if known is None:
        return text
    if known.endswith("/...") or known == "...":
        return Text.literal(known[:-4] or ".")
    if not any(c in known for c in "*?[{!"):
        return text
    parts = []
    for part in known.split("/"):
        if any(c in part for c in "*?[{!"):
            break
        parts.append(part)
    return Text.literal("/".join(parts) or ".")


def _code(call: Invocation, what: str) -> Effect:
    return Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE, f"{call.name}: {what}"))


class Linters:
    """The linters and formatters of :data:`TOOLS`."""
    names = frozenset(NAMES)

    def run(self, call: Invocation) -> CommandResult:
        return run_tool(call, NAMES[call.name], call.args)


def run_tool(call: Invocation, tool: Tool, args: tuple[Arg, ...]) -> CommandResult:
    words = _split_attached(args, tool.spec)
    parsed = parse(words, tool.spec)
    operands = list(parsed.operands)
    mode: Mode | None = tool.modes.get(None)
    if None not in tool.modes:
        sub = operands[0].known if operands else None
        if sub in tool.modes:
            mode = tool.modes[sub]
            operands = operands[1:]
        elif tool.default_sub is not None and (sub is None or sub not in tool.modes):
            mode = tool.modes[tool.default_sub]
        elif not operands:
            return information(call)
        else:
            return unmodeled_options(call, [operands[0].describe()])
    assert mode is not None
    if parsed.unknown:
        return unmodeled_options(call, parsed.unknown)
    if parsed.has(*tool.info) or mode.default == INFO and not mode.creates:
        return information(call)
    result = CommandResult(stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                           stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)
    effects = result.effects
    for name in tool.code_flags:
        if parsed.has(name):
            effects.append(_code(call, name))
    for name in tool.code:
        for value in parsed.options.get(name, []):
            if value is not None:
                effects.append(_code(call, f"{name} {value.describe()}"))
    for name in tool.inputs:
        for value in parsed.options.get(name, []):
            if value is not None and value.known != "-" and not (value.known or "").count("="):
                effects.append(Effect(Action.READ, call.paths.target(value.text)))
    for name in tool.outputs:
        for value in parsed.options.get(name, []):
            if value is not None and value.known not in ("-", "stdout", "stderr"):
                effects.append(Effect(Action.WRITE, call.paths.target(value.text),
                                      Value.opaque(TextKind.ANY, f"report of {call.name}")))
    for name in tool.caches:
        for value in parsed.options.get(name, []):
            if value is not None:
                effects.append(Effect(Action.WRITE, call.paths.target(value.text),
                                      Value.opaque(TextKind.ANY, f"cache of {call.name}"), recursive=True))
    for value in parsed.options.get("--reporter", []) if tool.names[0] == "ktlint" else []:
        known = value.known if value is not None else None
        match = re.search(r"(?:^|,)output=([^,]+)", known or "")
        if match:
            effects.append(Effect(Action.WRITE, call.paths.target(Text.literal(match.group(1))),
                                  Value.opaque(TextKind.ANY, f"report of {call.name}")))
    for value in parsed.options.get("--style", []) + parsed.options.get("-style", []) \
            if tool.names[0] == "clang-format" else []:
        known = value.known if value is not None else None
        if known is not None and known.startswith("file:"):
            effects.append(Effect(Action.READ, call.paths.target(Text.literal(known[5:]))))
    for name in mode.creates:
        effects.append(Effect(Action.WRITE, call.paths.target(Text.literal(name)),
                              Value.opaque(TextKind.ANY, f"configuration of {call.name}")))
    if mode.default == INFO:
        return result
    kind = mode.default
    if any(parsed.has(name) for name in mode.write):
        kind = next(mode.write[name] for name in mode.write if parsed.has(name))
    elif any(parsed.has(name) for name in mode.read):
        kind = READ
    elif any(parsed.has(name) for name in mode.printing):
        kind = PRINT
    if kind == FORMAT and tool.names[0] == "gofmt" and parsed.has("-r"):
        kind = FIX                           # a rewrite rule changes the code
    if kind in (FORMAT, FIX) and tool.names[0] == "swiftformat" and parsed.has("--output"):
        kind = PRINT                         # --output FILE: the result goes there
    files = [a for a in operands if a.known != "-"]
    if not operands:
        if mode.operands == ".":
            files = [Arg(Text.literal("."))]
        else:
            files = []                       # standard input, or nothing to do
    stdin = not files and mode.operands is None or any(a.known == "-" for a in operands)
    if stdin:
        _ = call.stdin                       # it reads its input
    for arg in files:
        text = _where(arg.text) if not arg.spread else Text.opaque(TextKind.ANY, "files")
        target = call.paths.target(text)
        effects.append(Effect(Action.READ, target, recursive=True))
        if kind in (FORMAT, FIX):
            effects.append(Effect(Action.WRITE, target,
                                  Value.opaque(TextKind.ANY, "formatted source" if kind == FORMAT else "fixed source"),
                                  recursive=True, clobbers=False, keeps_meaning=kind == FORMAT))
    if kind == PRINT or stdin:
        result.stdout = Value.opaque(TextKind.ANY, f"formatted source from {call.name}")
    return result


def _split_attached(args: tuple[Arg, ...], spec: OptionSpec) -> tuple[Arg, ...]:
    """``-style=llvm``: a long option written with one dash and its value."""
    out: list[Arg] = []
    for arg in args:
        known = arg.known
        if known is not None and known.startswith("-") and not known.startswith("--") and "=" in known:
            name, _, value = known.partition("=")
            if name in spec.valued:
                out += [Arg(Text.literal(name)), Arg(Text.literal(value))]
                continue
        out.append(arg)
    return tuple(out)


def run_deno(call: Invocation, verb: str, args: tuple[Arg, ...]) -> CommandResult:
    """``deno fmt`` (format; --check reads) and ``deno lint`` (--fix fixes)."""
    return run_tool(call, _DENO[verb], args)


_DENO_SPEC = _spec(
    "qc", "c",
    "--check --watch --no-semicolons --single-quote --use-tabs --quiet --fix --json --compact --rules "
    "--unstable --unstable-component --unstable-sql --no-config --permit-no-files --no-clear-screen",
    "--config --ext --ignore --indent-width --line-width --prose-wrap --rules-tags --rules-include "
    "--rules-exclude --log-level --watch-exclude")
_DENO = {"fmt": Tool(("deno",), _DENO_SPEC, {None: _m(FORMAT, read="--check")}, inputs=("-c", "--config")),
         "lint": Tool(("deno",), _DENO_SPEC, {None: _m(READ, "--fix:fix")}, inputs=("-c", "--config"))}


MODELS = (Linters(),)
