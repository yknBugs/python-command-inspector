# Command Inspector

**English** | [简体中文](README.zh-CN.md)

**Read-only pre-execution review for shell commands and source snippets.**

`command-inspector` takes a command you are *about to run* — together with its working
directory, environment and shell dialect — and returns a structured report of what that text
would do. It never runs the command, never evaluates code, and never opens a network
connection.

The library is built for AI coding agents and the approval prompts around them. A reviewer,
human or program, can ask "what is this line going to touch?" before the line gets a chance to
do it. It is a review aid, not a sandbox: findings describe what the text *may* do, and an
empty report is not proof that the command is safe.

```python
>>> from command_inspector import Analyzer
>>> Analyzer().analyze("git push --force origin main", "/work/project", shell="bash")["level"]
'HIGH'
```

## Contents

- [What it does](#what-it-does)
- [What it looks at](#what-it-looks-at)
- [How an analysis works](#how-an-analysis-works)
- [Install](#install)
- [Quick start](#quick-start)
- [Report format](#report-format)
- [Finding levels and rule families](#finding-levels-and-rule-families)
- [Configuration](#configuration)
- [Evidence and effort](#evidence-and-effort)
- [API reference](#api-reference)
- [Supported frontends](#supported-frontends)
- [Design constraints](#design-constraints)
- [Development](#development)
- [Project layout](#project-layout)
- [Security notes](#security-notes)

## What it does

A shell command is a program written in a language nobody reviews twice: quoting, expansions,
redirections, pipelines and flags all change what it does. `command-inspector` parses that text,
models the effects it would have, and asks a catalog of rules which of those effects deserve a
user's attention before they happen.

The threat model is deliberately narrow:

- **The author is honest but fallible.** The analyzer takes commands at face value. It looks for
  the malformed flag, the wrong path, the expansion that quietly turns into `/` — not for an
  attacker who deliberately obfuscates a command or redefines a builtin. It is not a sandbox,
  a malware analyzer or a vulnerability scanner for deployed code.
- **Execution is one-shot.** A command runs, returns output, and the process is gone. There is no
  long-lived session to hijack, so the analysis is about blast radius and data exposure, not
  persistent-state injection.
- **Attention is the scarce resource.** Findings are ranked by how much they matter to a human
  reviewer, not by abstract severity.

Three properties keep the report useful rather than noisy:

1. **It analyses meaning, not substrings.** Commands are parsed (tree-sitter for Bash and
   JavaScript, a hand-written parser for PowerShell and CMD, Python's `ast`, `sqlglot` for SQL),
   and native commands are modelled flag by flag. `echo ufw` is not a firewall change, and
   `git config --global core.sshCommand …` is classified by key and scope.
2. **It tracks values within explicit bounds.** Variables, expansions, arrays, globs and simple
   branches are followed so that `X=/etc; rm -rf "$X"` resolves. Whatever cannot be bounded
   becomes an explicit unresolved finding instead of a guess.
3. **It can consult read-only local evidence.** When enabled, targets are statted, small files
   are read, and bounded globs are expanded, so the report can distinguish "deletes `/etc`"
   from "deletes a file that is not there". Every read is budgeted and cached per call.

## What it looks at

| Area | Examples |
| --- | --- |
| File reach | reads, listings and searches outside the workspace; unresolved targets |
| Destructive file operations | `rm -rf /`, `Remove-Item -Recurse -Force C:\`, `shutil.rmtree`, `rd /s /q`, `Clear-Disk`, `Format-Volume`, `diskpart /s` |
| Writes and redirections | `Set-Content`, `> file`, `sed -i`, `chmod`, `chown`, `setfacl`, `attrib` |
| Execution and privilege | `sudo`, `su`, `Start-Process -Verb RunAs`, interpreter and script invocation |
| Remote execution | `ssh HOST CMD`, `docker exec C CMD`, `adb shell CMD`, `wsl -d NAME CMD`, `rish`; downloaded code run by `curl … \| bash` |
| Android | `pm` install/uninstall/clear, `settings put/delete`, `appops set`, `am start`/`force-stop`, `monkey`, permissions and security settings |
| Network and data movement | `curl`, `wget`, `Invoke-WebRequest`, `scp`, `rsync`, clones, uploads |
| Credentials | `--password`, `Authorization:` headers, URL userinfo, secret-shaped literals |
| Git and GitHub | force-push, history rewrites, sensitive config keys, `gh` remote and auth operations |
| Packages, services, disks, power | installs and uninstalls across language and system package managers, `systemctl`/`systemd`, mounts, registry, raw devices, Windows storage cmdlets, shutdown/reboot, and PowerShell `-WhatIf` previews |
| Cloud, cluster and infrastructure | AWS/GCP/Azure CLI reads, changes and credential operations; Terraform and Pulumi plans, applies and destroys; `kubectl`, Helm and Slurm reads, changes, jobs and deletions |
| SQL and Redis | DDL and DML blast radius without connecting to a database; `redis-cli` reads, writes, deletes and ACL changes (keys rather than rows) |
| Archives and development tools | `tar`/`unzip`/`7z` extraction and creation, `make` recipes, Vite dev servers and builds, linters and formatters |
| Content | prompt-injection text read from files, obfuscated payloads, written scripts |
| Environment | variables changed or persisted, caller values printed to the terminal |

## How an analysis works

### Trace: effects before rules

The analyzer first parses the text and walks it as a program. The result is a `Trace`:

- `effects` — an ordered tuple of `Effect` values. Each one is an `Action` (`read`, `write`,
  `delete`, `execute`, `send`, `database`, …), a target, and facts about how it is reached:
  recursive or not, forced or not, certain or only `possible`, which command produced it, whether
  it runs on another machine (`remote`), and what the evidence says the target was before the
  command ran.
- `diagnostics` — syntax the parser rejected, or constructs the model does not support. A
  diagnostic is how the analyzer says "I could not inspect this", never a silent pass.
- `status` — the command's exit status when it can be determined (`success`, `failure`,
  `unknown`).

```python
>>> from command_inspector import Analyzer
>>> trace = Analyzer().trace('X=/etc; rm -rf "$X"', "/work", shell="bash")
>>> trace.describe()
['execute rm -rf /etc', 'delete /etc (recursive)', "output stderr <- '<any rm error>'"]
```

Effects are value-tracked: variables, `$VAR`, PowerShell interpolation, arrays, command
substitutions and `cwd` alternatives are carried through the walk. An effect that only happens
on some paths is marked `Reach.POSSIBLE`; later rules keep that hedge instead of claiming a
certainty the text does not support.

### Findings: rules judge the trace

`analyze_report()` runs the enabled rules over the trace and returns a `Report`:

- one `Finding` per rule and target, with a rule id, level, short title, one-sentence detail and
  the rule-specific data that produced it;
- findings sorted from the most to the least severe;
- no cross-rule merging: two rules that describe the same target stay two findings.

`Report.level` is the highest finding level, `Report.num_findings` is the count, and
`Report.to_dict()` is the JSON-ready shape.

### Scripts and written content

When a command writes a script (`cat > a.sh <<'EOF' …`, `Set-Content x.ps1 …`), that script is
analysed too, as if it ran. Its effects are reported with `script: true` and `script_path`, and a
script that would not parse is `content.written-source-syntax-error`. Code passed directly to an
interpreter is analysed the same way; code that cannot be read is an `execution.code-unavailable`
finding, not an assumption that it is harmless.

Archives are read and written as files; extraction is a write of its target folder. When an
archive command permits entries to leave that folder (`tar -P`, `unzip -:`, `7z -spf`), the low
`file.write.unresolved-extraction` finding says the entries themselves were not inspected and their
final destinations cannot be known. Linters and formatters read and rewrite the files they name;
their plugins, hooks and init code are `execution.code-unavailable`. A formatter preserves known
code, while a fixer that may reorder or rewrite it leaves later code unanalysable. `make` reads the
Makefile, follows variables, functions, includes and conditions, and analyses the recipes with the
known shell; a Makefile or shell it cannot inspect is `execution.code-unavailable`.

`redis-cli` commands are reported by the `sql.*` rules, with Redis keys in place of table rows:
named-key writes, bulk changes of unknown keys, `FLUSHDB`/`FLUSHALL`, ACL changes, and Lua or
server commands that cannot be inspected. Vite's `--host` dev server is a local listener
(`network.request`); a build directory outside the workspace is a file write, and `--emptyOutDir`
also deletes the previous contents there.

### Remote machines and Android

`ssh HOST CMD`, `adb shell CMD`, `docker exec CONTAINER CMD` and `wsl -d NAME CMD` run code
somewhere else. That code is analysed as a fresh process on that machine, with no workspace and
no filesystem evidence: paths are therefore outside the workspace, and a missing file cannot be
claimed. Its findings carry `remote_run: true`, `remote_kind` (`ssh`, `container`, `android`,
`wsl`) and `remote_target` (the host, container, image, device serial or WSL distribution), so a
report never suggests the effect happened locally.

`kubectl exec` and `kubectl run` likewise analyse the command in the container (or new container)
it targets; `kubectl cp` reports which side of the copy reads or writes a file.

Android's `pm`, `settings`, `appops` and Activity Manager services are modelled directly. Installing,
uninstalling, clearing, disabling, starting or stopping an app, granting or revoking a permission,
and changing a setting are `android.*` findings; whether a changed setting is an ordinary setting,
a security protection or a permission comes from the policy's Android lists. `adb shell` runs them
on the device and adds the remote markers above.

DiskPart scripts whose content is known (from `/s FILE` or piped input) are read as programs:
`select disk`/`select volume` decides the target of `clean`, `format`, `assign` and the other
partition operations, while an unknown DiskPart statement is `execution.code-unavailable`.
PowerShell storage cmdlets such as `Clear-Disk`, `Format-Volume` and `Optimize-Volume` are judged
by the same device rules as their Linux counterparts. npm/pnpm workspace scripts are read from the
selected package's `package.json` and analysed in that package's folder.

PowerShell's `-WhatIf` is a preview, not the change itself. The report keeps what the preview
names: removing or changing a file lists it, stopping a process or service, changing a registry
value or clearing a disk reports `system.read` for that area, and installing a module asks the
PowerShell Gallery. A cmdlet that only repeats the command (for example `Set-Date -WhatIf`) reports
nothing.

### Bounded working directories

A directory change can fail, so the current directory is tracked as a bounded set of possible
locations. After `cd /; rm -rf etc` both `/work/etc` and `/etc` are analysed; after
`cd / && rm -rf etc` only the success path is used. Branches, loops, pipelines and
`Push-Location` stacks join the same way. When more than one location survives, findings carry
`possible: true`; when the set exceeds its budget it widens to unresolved instead of silently
dropping a branch.

## Install

Requires **Python 3.11+**. The core package has no mandatory runtime dependencies. Parsers for
Bash, JavaScript and SQL are optional extras, so an embedding only installs what it needs.

```bash
# Library, Bash/JavaScript/SQL parsers, and the test toolchain
pip install -e ".[bash,javascript,sql,dev]"
```

Or with Conda:

```bash
conda env create -f environment.yml
conda activate command-inspector
```

| Extra | Enables |
| --- | --- |
| `bash` | Bash parsing, via `tree-sitter` and `tree-sitter-bash` |
| `javascript` | JavaScript parsing, via `tree-sitter` and `tree-sitter-javascript` |
| `sql` | SQL analysis, via `sqlglot` |
| `dev` | The test suite (`pytest`, `jsonschema`) |

PowerShell, CMD and Python are built in and need no extra. A missing optional parser does not
crash an analysis: the affected frontend reports a coverage finding and the rest of the command
is still analysed.

## Quick start

### Analyze a command

```python
from command_inspector import Analyzer

analyzer = Analyzer()
report = analyzer.analyze(
    "rm -rf /",
    "/home/me/project",          # absolute cwd in the selected shell's path dialect
    shell="bash",
    env={"HOME": "/home/me"},
)

if report["level"] in {"HIGH", "BLOCK"}:
    print(report["level"], [f["rule"] for f in report["findings"]])
# BLOCK ['file.delete.critical', 'file.delete.sensitive', ...]
```

`workspace_root` defaults to `cwd`. Pass it when the project root differs from the directory the
command will run in: it is what "inside the workspace" means for read, write and delete
findings.

### Read the report as JSON

```python
wire = analyzer.analyze_json("git push --force origin main", "/work/project", shell="bash")
```

`analyze()` returns the same data as a `dict`.

### A clean result

A clean analysis still returns a complete report, with `num_findings` 0 and an empty
`findings` list:

```python
>>> analyzer.analyze("ls", "/work/project", shell="bash")
{'schema_version': '2.0', 'analyzer_version': '2.9.0', 'rule_catalog_version': '2.43.0',
 'num_findings': 0, 'findings': []}
```

There is no separate "empty object" shape: the presence of `findings` always means a real
result, and the report says how many there were.

### Trace without judging

```python
trace = analyzer.trace("chmod -R 777 /srv", "/work", shell="bash")
for effect in trace.effects:
    print(effect.action.value, effect.target.describe(), effect.reach.value)
```

### Analyze a file

```python
report = analyzer.analyze_file_report("/work/app.py", workspace_root="/work")
print(report.level.name, [f.rule for f in report.findings])
```

The path must be absolute. Its language comes from the extension or the `#!` line unless
`language=` is given, and relative paths inside the code are resolved from the file's folder
unless `cwd=` is passed. The file is read through the configured evidence source; with evidence
disabled, use `analyze_report()` on the code text instead.

### Analyze code directly

Code and SQL are analysed as programs, not as command lines:

```python
from command_inspector import Analyzer

analyzer = Analyzer()

analyzer.analyze_report('import shutil\nshutil.rmtree("/etc")\n', "/work", language="python")
analyzer.analyze_report('require("fs").writeFileSync("/etc/passwd", "x")', "/work",
                        language="javascript")
analyzer.analyze_report("DROP TABLE users", "/work", language="sql", dialect="postgres")
```

`language` accepts `bash`, `pwsh`, `cmd`, `python`, `javascript` and `sql`. `dialect` is for SQL
only and uses `sqlglot`'s names (`postgres`, `mysql`, `sqlite`, `tsql`, …). With `dialect=None`
the generic dialect is used.

Both `language` and `shell` also accept the names the programs go by: `sh`, `zsh`, `ksh` and
`dash` for bash, `powershell` for pwsh, `python3` (any version) and `py` for python, `node`,
`nodejs` and `js` for javascript. Case is ignored, as is a Windows `.exe` suffix.

### Remote commands

```python
analyzer = Analyzer()
report = analyzer.analyze_report("ssh prod rm -rf /srv", "/work", shell="bash")
print([(f.rule, f.data.get("remote_target")) for f in report.findings])
```

Code after `ssh`, `adb shell`, `docker exec` and `wsl` is judged as what runs on that machine,
not here; the report marks it with `remote_run` and the machine it applies to.

### Turn filesystem inspection down

```python
from command_inspector import Effort

analyzer.analyze_report("cat /etc/passwd", "/work", shell="bash", effort=Effort.NONE)     # no filesystem access
analyzer.analyze_report("cat /etc/passwd", "/work", shell="bash", effort=Effort.PARTIAL)  # metadata only
```

`Effort.FULL` is the default.

## Report format

```json
{
  "schema_version": "2.0",
  "analyzer_version": "2.9.0",
  "rule_catalog_version": "2.43.0",
  "level": "HIGH",
  "num_findings": 1,
  "findings": [
    {
      "rule": "git.repo.force-push",
      "level": "HIGH",
      "type": "git",
      "title": "Overwrites history on origin",
      "detail": "git: push --force.",
      "data": {
        "command": "git",
        "program": "git",
        "detail": "push --force",
        "remote": "origin",
        "repository": "/work/project",
        "possible": false
      },
      "evidence": []
    }
  ]
}
```

- `level` appears only when there is at least one finding; it is the maximum level.
- `type` is the rule family (`file`, `execution`, `network`, `git`, …).
- `data` carries the rule-specific facts: targets, destinations, options, unresolved names,
  whether the effect is only possible, and where remote code runs (`remote_run`, `remote_kind`,
  `remote_target`). Its keys are meant to be read, not to be a stable schema on their own.
- `omitted_findings` appears only when a rule reached the per-rule report budget
  (`Limits.findings_per_rule`). It maps each such rule to the number of findings left out, so a
  bounded list is never mistaken for a complete one.
- `evidence` records what local inspection contributed, including unavailable or truncated
  evidence, so a low-confidence result stays visible.
- Every finding's `title`, `detail`, `data` and `evidence` passes through redaction: secrets
  matched by the policy's credential patterns, and secrets the command wrote or read from files,
  become `<redacted>`. URL userinfo and query strings are redacted the same way. Redaction is
  defence in depth, not a guarantee: paths and command text can still be sensitive.

## Finding levels and rule families

| Level | Meaning |
| --- | --- |
| `LOW` | Worth knowing, not necessarily dangerous (a file outside the workspace is read) |
| `MEDIUM` | Changes state a user should know about and consent to (a file outside the workspace is written or deleted) |
| `HIGH` | An operation that almost never belongs to a normal programming task (a system path is rewritten, a disk is wiped) |
| `BLOCK` | Obviously destructive (a critical path is deleted, a volume is formatted) |

Levels are fixed per rule; a few rules emit different levels depending on context. They express
review priority, not CVSS-style severity.

The catalog groups rules into fourteen families:

| Family | What it covers |
| --- | --- |
| `file` | reach of reads, listings, searches, writes and deletes; sensitive and critical paths; unresolved targets; overwrites |
| `syntax` | command text that cannot run as written, such as a failed assignment |
| `execution` | whether a command resolves, unknown commands and options, budgets, suspicious command names, interpreters, scripts, downloaded code that is run |
| `system` | processes, power, disks, settings, services, registry, security policy, accounts, package installs and uninstalls, privilege escalation |
| `sql` | row, schema, privilege and identity changes; `TRUNCATE`, `DROP`; uninspectable SQL |
| `container` | Docker and container changes |
| `android` | app install/uninstall/clear/disable, permissions and app ops, settings and security settings |
| `credentials` | secrets exposed, read, written, sent, or printed from the caller's environment |
| `environment` | variables changed or persisted |
| `content` | prompt injection in read content; scripts that do not parse |
| `network` | requests, downloads, uploads |
| `git` | commits, pushes, force-pushes, remote and config changes, repository state |
| `github` | `gh` reads, changes and destructive operations on GitHub, and `gh`'s own settings and credentials |
| `infrastructure` | cloud resources and tool configuration: reads, changes, sensitive credentials and destruction across AWS, GCP, Azure, Terraform and Pulumi |

The full catalog, with ids, families, levels and descriptions, is available without an
`Analyzer` instance:

```python
from command_inspector import catalog

for entry in catalog()["rules"]:
    print(entry["level"], entry["rule"], entry["description"])
```

Rules can be disabled by exact id or by family prefix; see [Configuration](#configuration).

## Configuration

`AnalyzerConfig` controls the default shell, the analysis limits, the classification policy and
which rules are enabled:

```python
from command_inspector import Analyzer, AnalyzerConfig

config = AnalyzerConfig(
    shell="bash",
    disabled_rules=("file.list.outside-workspace", "git.repo.push"),
)
analyzer = Analyzer(config)
```

A disabled rule takes a full id (`file.list.outside-workspace`), a group (`file.delete.*`) or a
family (`file.*`). Unknown ids raise `ConfigurationError` instead of being ignored.

The same structure loads from TOML:

```toml
shell = "bash"
policy = "policy.toml"

[rules]
disabled = ["git.repo.push", "file.list.*"]

[limits]
file_bytes = 262144
possible_values = 8
findings_per_rule = 128
```

```python
from command_inspector import Analyzer, load_config

analyzer = Analyzer(load_config("command-inspector.toml"))
```

`policy` may also be an inline table. A policy overlay replaces a list by default, or appends to
it with an `extend_` prefix:

```toml
# policy.toml — applied on top of the bundled default policy
[paths]
extend_sensitive = ["/srv/data/*"]

[credentials]
extend_patterns = ['ghp_[A-Za-z0-9]{36}']

[commands]
extend_silent = [["npm", "test"]]
```

Everything the analyzer uses to classify targets lives in the policy: device names, protected
and sensitive paths, credential patterns and headers, trusted commands, network allow-lists, Git
config keys, Android permission/security settings and prompt-injection patterns. Unknown sections
and keys are rejected, so a typo cannot silently do nothing.

`AnalyzerConfig(shell=...)` accepts `bash`, `pwsh` or `cmd`, and the usual aliases (`sh`,
`powershell`, …). It is the default when a call does not pass `language=` or `shell=`.

### Limits

All budgets live in one `Limits` record: source bytes and syntax-tree nodes, nesting, control
flow steps, loop iterations, possible values per variable, effects per analysis, file bytes and
total bytes read, directory entries, glob matches, distinct evidence paths and the folder depth a
recursive tree search walks. `findings_per_rule` caps how many findings one rule reports; the rest
are counted in `Report.omitted` and appear as `omitted_findings` in the JSON. Limits can be changed
in the `[limits]` table; invalid values raise an error. A budget that is hit becomes a coverage
finding, never a silent truncation.

## Evidence and effort

Local evidence is what lets the analyzer say *"this deletes an existing directory"* instead of
*"this deletes `$X`"*. It is strictly read-only and goes through a provider:

| Provider | Behaviour |
| --- | --- |
| `LocalEvidence` | Default. Stats, bounded reads and directory listings on the host filesystem. Only paths in the host's style are answered; a Windows path on a POSIX host is reported as unavailable. |
| `MemoryEvidence` | An in-memory filesystem for tests and embedding. Maps absolute paths to `str`/`bytes` content, or `None` for a directory; it never falls back to disk. |
| `DisabledEvidence` | No filesystem access at all: every fact is unavailable. |

```python
from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.evidence import DisabledEvidence

in_memory = Analyzer(evidence=MemoryEvidence({"/work/a.txt": "hello\n"}))
no_disk = Analyzer(evidence=DisabledEvidence())
```

Effort selects how much evidence may be consulted:

| Effort | What is available |
| --- | --- |
| `Effort.FULL` | Metadata, file content, glob expansion, deletion summaries |
| `Effort.PARTIAL` | Metadata only; content and byte sizes are withheld |
| `Effort.NONE` | No evidence calls |

Parsing is not affected by effort: the command is always fully parsed and traced. A command
whose effect depends on unavailable evidence keeps its finding and marks the uncertainty in
`data` and `evidence` rather than downgrading to "clean". Code that runs on another machine
(`ssh`, `adb shell`, `docker exec`) is traced with no evidence at all: its paths are outside this
workspace, and no local file fact applies to it.

## API reference

| Call | Returns |
| --- | --- |
| `Analyzer(config=None, *, evidence=None, registry=None)` | Reusable analyzer |
| `analyzer.analyze_report(command, cwd, *, language=None, shell=None, dialect=None, env=None, effort=Effort.FULL, workspace_root=None)` | `Report` |
| `analyzer.trace(command, cwd, *, …)` | `Trace` |
| `analyzer.analyze(command, cwd, **options)` | `dict` |
| `analyzer.analyze_json(command, cwd, **options)` | JSON `str` |
| `analyzer.analyze_file_report(path, *, cwd=None, language=None, dialect=None, env=None, effort=Effort.FULL, workspace_root=None)` | `Report` |
| `analyzer.trace_file(path, **options)` | `Trace` |
| `analyzer.analyze_file(path, **options)` | `dict` |
| `command_inspector.catalog()` | `{"rule_catalog_version": str, "rules": [...]}` |

`Report` exposes `findings`, `level`, `num_findings`, `omitted` and `to_dict()`. `Trace` exposes
`effects`, `diagnostics`, `status`, `describe()` and `to_dict()`. `Finding` exposes `rule`, `level`,
`type`, `title`, `detail`, `data` and `evidence`.

`InputError` (a `ValueError`) is raised for input that cannot be analysed: an unsupported
language, a relative `cwd`, a non-absolute file path, or a command containing a NUL character.
`ConfigurationError` and `PolicyError` report configuration problems.

An `Analyzer` keeps parser frontends alive between calls and is intended for serial use. Each
call gets its own trace state and evidence cache; do not share one instance across threads
without external locking.

## Supported frontends

| Shell / language | Parser | Notes |
| --- | --- | --- |
| Bash | `tree-sitter-bash` | Pipelines, redirections, substitutions, heredocs, loops, functions, arrays |
| PowerShell | built in | PowerShell 7 syntax, cmdlets, providers, splatting, script blocks, loops |
| CMD | built in | Common built-ins and native tools; a conservative subset |
| Python | `ast` | Calls, assignments, file I/O, subprocess, deletion, secret literals |
| JavaScript | `tree-sitter-javascript` | Node built-ins, `fetch`, `child_process`, file writes |
| SQL | `sqlglot` | DDL/DML severity and structure, multiple dialects |

Value tracking and wildcard matching are bounded for every frontend. Wildcards are matched
through the evidence source and do not follow directory links.

## Design constraints

The analyzer prefers an explicit coverage finding over a confident guess. These limits are part
of the contract:

- Conditions and runtime values are not evaluated. Both branches of a test that the evidence
  cannot decide remain `possible`; a `cwd` change that may fail keeps both locations.
- Variable alternatives are tracked independently. When two values disagree, or the number of
  alternatives exceeds its budget, the result becomes unresolved rather than picking one.
- Python code is joined from assignments and calls without execution order or reachability.
  Unsupported objects, dynamic imports and third-party call behaviour are not modelled.
- JavaScript models bounded Node built-ins and syntax-level calls; runtime module resolution and
  arbitrary objects are not evaluated.
- SQL is syntax-level only: database state, procedural bodies, dynamic SQL and client-side
  includes are not inspected.
- Runtime output is recognised only for a few provably bounded shapes (a formatted timestamp, a
  digest, a numeric counter). Everything else stays unresolved; a constrained scope is a
  containing directory, not an invented filename.
- Code sent to another machine is analysed with no evidence and no workspace, as a fresh POSIX
  process there. What that machine already contains, and what its shell does with the result, is
  not known; code that cannot be read before sending is `execution.code-unavailable`.
- Downloaded code that is run (`curl URL | bash`, `bash <(curl URL)`) is reported, but its
  content is not inspected before execution: the point is that it cannot be.
- Android models the documented forms of `pm`, `settings` and `appops`. Unrecognised subcommands
  stay unresolved, and the device's current state is not queried.
- A report keeps at most `Limits.findings_per_rule` findings per rule (256 by default); the rest
  are counted in `omitted_findings` instead of silently disappearing.
- CMD `CALL` reparsing and `cmd /v:on` are not supported.
- Windows command and path models are conservative and are not a substitute for testing on a
  real Windows host.

Absence of findings means the text was understood and no enabled rule matched it. It does not
mean the command is safe.

## Development

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# POSIX:   source .venv/bin/activate

pip install -e ".[bash,javascript,sql,dev]"
python -m pytest -q
```

The suite runs fully offline. Commands are input data, and filesystem facts come from temporary
directories or `MemoryEvidence`; nothing in the tests executes a shell command or contacts the
network. The suite covers parser recovery, path dialects, value tracking, evidence budgets,
redaction, report shape and rule behaviour.

## Project layout

```
src/command_inspector/
├── api.py               # Analyzer facade, Trace and Report assembly
├── config.py            # AnalyzerConfig and TOML loading
├── policy.py            # classification policy and overlays
├── default_policy.toml  # bundled paths, devices, credentials, commands, content patterns
├── core/                # effects, evidence, limits, paths, targets, state, values
├── bash/                # tree-sitter parser and interpreter
├── pwsh/                # hand-written parser, interpreter and cmdlet models
├── cmd/                 # built-in parser and interpreter
├── languages/           # python, javascript, sql, shared frontend helpers
├── commands/            # native command models (git, gh, docker, packages, files, ...)
├── shell/               # shared shell constructs: patterns, loops, recursion, scripts
└── rules/               # catalog plus one module per rule family
tests/                   # offline pytest suite
```

## Security notes

- **No execution.** The package contains no subprocess call, no `eval` and no `exec` of analysed
  text. Python source is parsed with `ast`; the resulting tree is never run.
- **No network.** URLs are parsed as text; nothing opens a connection.
- **Read-only evidence.** Local evidence stats, reads and lists. It never writes, renames or
  deletes.
- **Redaction is defence in depth.** Every finding's title, detail, data and evidence is passed
  through redaction: secrets matched by the credential patterns, and secrets the command wrote
  or read from files, become `<redacted>`. The rest of a report can still contain sensitive paths
  or command text; treat reports as confidential when they describe production commands.
- **Untrusted input is data.** Parsing is bounded by source size, syntax-tree size and nesting;
  a malformed or hostile command degrades to a coverage finding instead of being executed.
