"""SQL clients: psql, mysql, mariadb, sqlite3, sqlcmd (v1 ``sql/clients.py``).

The SQL comes from options (``psql -c``, ``mysql -e``, ``sqlcmd -Q/-q``,
``sqlite3 DB SQL...``/``-cmd``), files (``psql -f``, ``sqlite3 -init``,
``sqlcmd -i``) or standard input, and is judged statement by statement
(``languages.sql``, with sqlglot from the optional ``sql`` extra): each
change is a DATABASE effect on a ``SqlTarget`` (the sql.* rules). SQL that is
not known, or cannot be parsed, is sql.unresolved.

The clients' own commands are read too (new in v2): shell escapes run
commands (``\\!`` in psql and mysql, ``system`` in mysql, ``.shell``/
``.system`` in sqlite3, ``!!`` in sqlcmd), include files are read and
analyzed (``\\i``, ``source``, ``.read``, ``:r``), output files are written
(``-o``, ``\\o``, ``.output``, ``:out``; ``|command`` runs a command), and
``\\copy``/``.import`` read or write files. A password written in the command
(``mysql -pPASS``, ``sqlcmd -P PASS``) is credentials.exposed, never shown.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from ..core.effects import Action, Effect, Reach
from ..core.network import marked, url
from ..core.state import Status
from ..core.targets import CredentialTarget, SqlTarget, UnknownReason, UnknownTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CodeRun, CommandResult, Invocation, information, unmodeled_options


@dataclass
class _Spec:
    flags: set[str]
    valued: set[str]
    code: set[str]               # options whose value is SQL
    files: set[str]              # options whose value is a SQL file
    outputs: set[str]            # options whose value is an output file
    appends: set[str] = field(default_factory=set)
    database: set[str] = field(default_factory=set)
    passwords: set[str] = field(default_factory=set)
    dialect: str = "postgres"


_PSQL = _Spec(
    flags={"-a", "-A", "-b", "-e", "-E", "-H", "-l", "-n", "-q", "-s", "-S", "-t", "-w", "-W", "-x", "-X", "-z", "-0",
           "-1", "-?", "-V", "--echo-all", "--no-align", "--echo-errors", "--echo-queries", "--echo-hidden", "--html",
           "--list", "--no-readline", "--quiet", "--single-step", "--single-line", "--tuples-only", "--no-password",
           "--password", "--expanded", "--no-psqlrc", "--field-separator-zero", "--record-separator-zero",
           "--single-transaction", "--help", "--version", "--csv"},
    valued={"-c", "-f", "-h", "-p", "-U", "-d", "-v", "-F", "-L", "-o", "-P", "-R", "-T", "--command", "--file",
            "--host", "--port", "--username", "--dbname", "--set", "--variable", "--output", "--log-file",
            "--field-separator", "--pset", "--record-separator", "--table-attr"},
    code={"-c", "--command"}, files={"-f", "--file"}, outputs={"-o", "--output"}, appends={"-L", "--log-file"},
    database={"-d", "--dbname"}, dialect="postgres")
_MYSQL = _Spec(
    flags={"-A", "-B", "-b", "-c", "-E", "-f", "-H", "-n", "-N", "-q", "-r", "-s", "-S", "-t", "-v", "-V", "-w",
           "-X", "-?", "--batch", "--silent", "--skip-column-names", "--help", "--version", "--force", "--table",
           "--raw", "--vertical", "--xml", "--html", "--unbuffered", "--verbose", "--no-auto-rehash",
           "--skip-ssl", "--ssl", "--compress", "--quick", "--safe-updates", "--i-am-a-dummy", "--wait",
           "--no-defaults", "--skip-pager", "--comments", "--line-numbers", "--column-names"},
    valued={"-e", "-D", "-h", "-P", "-u", "-S", "--execute", "--database", "--host", "--port", "--user", "--socket",
            "--protocol", "--default-character-set", "--defaults-file", "--defaults-extra-file", "--init-command",
            "--ssl-ca", "--ssl-cert", "--ssl-key", "--ssl-mode", "--connect-timeout", "--max-allowed-packet",
            "--login-path", "--tee", "--pager", "--delimiter"},
    code={"-e", "--execute", "--init-command"}, files=set(), outputs={"--tee"}, database={"-D", "--database"},
    passwords={"--password"}, dialect="mysql")
_SQLITE = _Spec(
    flags={"-readonly", "-readwrite", "-batch", "-bail", "-echo", "-header", "-noheader", "-csv", "-json", "-line",
           "-list", "-column", "-table", "-box", "-markdown", "-html", "-quote", "-ascii", "-tabs", "-interactive",
           "-memtrace", "-safe", "-stats", "-append", "-deserialize", "-nofollow", "-nonce", "-zip",
           "-help", "--help", "-version", "--version"},
    valued={"-cmd", "-init", "-separator", "-newline", "-nullvalue", "-vfs", "-maxsize", "-mmap", "-lookaside",
            "-pagecache"},
    code={"-cmd"}, files={"-init"}, outputs=set(), dialect="sqlite")
_SQLCMD = _Spec(
    flags={"-b", "-C", "-e", "-E", "-g", "-I", "-j", "-k", "-K", "-m", "-N", "-p", "-r", "-R", "-W", "-x", "-X",
           "-?", "--help", "--version", "-z", "-Z"},
    valued={"-i", "-Q", "-q", "-S", "-U", "-d", "-P", "-H", "-s", "-w", "-t", "-v", "-V", "-o", "-f", "-y", "-Y",
            "-l", "-L", "-A", "-a", "-c", "-G", "-D", "-M"},
    code={"-q", "-Q"}, files={"-i"}, outputs={"-o"}, database={"-d"}, passwords={"-P"}, dialect="tsql")


class _Run:
    def __init__(self, call: Invocation, spec: _Spec):
        self.call, self.spec = call, spec
        self.effects: list[Effect] = []
        self.runs: list[CodeRun] = []
        self.database: Text | None = None
        self.depth = 0

    def change(self, operation: str, objects=(), kind="statement", flags=frozenset(), reason=None) -> None:
        if operation == "sql-unprocessed":
            # A nested statement the SQL layer does not process (languages/sql.py).
            self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(
                UnknownReason.UNRESOLVED_SYNTAX, f"SQL {reason} statement inside another"), reach=Reach.POSSIBLE))
            return
        self.effects.append(Effect(Action.DATABASE, SqlTarget(self.call.name, operation, tuple(objects), kind,
                                                              frozenset(flags), reason, self.database)))

    def unresolved(self, reason: str) -> None:
        self.change("sql-unresolved", reason=reason)

    def sql(self, text: Text | None, *, origin: str = "") -> None:
        if text is None or text.known is None:
            self.unresolved("unresolved_source")
            return
        statements = self.meta(text.known)
        if statements.strip():
            from ..languages.sql import facts
            for fact in facts(statements, self.spec.dialect):
                self.change(fact.operation, fact.objects, fact.kind, fact.flags, fact.reason)

    def file(self, text: Text) -> None:
        if text.known == "-":
            self.stdin()
            return
        target = self.call.paths.target(text)
        self.effects.append(Effect(Action.READ, target))
        from ..languages.python import read_source
        source = read_source(self.call, target)
        if self.depth > 4:
            self.unresolved("inspection_budget")
            return
        self.depth += 1
        try:
            self.sql(Text.literal(source) if source is not None else None)
        finally:
            self.depth -= 1

    def stdin(self) -> None:
        if not self.call.piped:
            return                                  # an interactive session
        single = self.call.stdin.single
        self.sql(single if single is not None else None)

    def output(self, text: Text, *, append: bool = False) -> None:
        known = text.known
        if known is not None and known.startswith("|"):
            self.runs.append(CodeRun(known[1:]))
            return
        self.effects.append(Effect(Action.APPEND if append else Action.WRITE, self.call.paths.target(text),
                                   Value.opaque(TextKind.ANY, "query results")))

    def meta(self, text: str) -> str:
        """Run the client's own commands; return the SQL left."""
        name = self.call.name
        kept = []
        for line in text.split("\n"):
            stripped = line.strip()
            # The command word ends at any blank (.shell<TAB>rm ...).
            word, rest = (stripped.split(None, 1) + [""])[:2] if stripped else ("", "")
            rest = rest.strip()
            argument = Text.literal(rest.strip("'\""))
            if name == "psql" and stripped.startswith("\\"):
                if word == "\\!":
                    self.runs.append(CodeRun(rest)) if rest else None
                elif word in ("\\i", "\\include", "\\ir", "\\include_relative") and rest:
                    self.file(argument)
                elif word in ("\\o", "\\out") and rest:
                    self.output(Text.literal(rest.strip("'\"")) if not rest.startswith("|") else Text.literal(rest))
                elif word in ("\\g", "\\gx") and rest.startswith("|"):
                    self.runs.append(CodeRun(rest[1:].strip()))
                elif word == "\\copy":
                    self.copy(rest)
                continue
            if name in ("mysql", "mariadb") and (stripped.startswith("\\!") or word.lower() == "system"):
                command = stripped[2:].strip() if stripped.startswith("\\!") else rest
                if command:
                    self.runs.append(CodeRun(command))
                continue
            if name in ("mysql", "mariadb") and (word.lower() == "source" or word == "\\.") and rest:
                self.file(Text.literal(rest.rstrip(";").strip("'\"")))
                continue
            if name == "sqlite3" and stripped.startswith("."):
                self.sqlite_dot(word, rest)
                continue
            if name == "sqlcmd" and (stripped.startswith("!!") or stripped.lower().startswith(":!!")):
                command = stripped.split("!!", 1)[1].strip()
                if command:
                    self.runs.append(CodeRun(command))
                continue
            if name == "sqlcmd" and stripped.startswith(":"):
                lowered = word.lower()
                if lowered == ":r" and rest:
                    self.file(argument)
                elif lowered == ":out" and rest and rest.lower() not in ("stdout", "stderr"):
                    self.output(argument)
                continue
            kept.append(line)
        return "\n".join(kept)

    def sqlite_dot(self, word: str, rest: str) -> None:
        word = _sqlite_command(word)
        argument = Text.literal(rest.strip("'\""))
        if word in (".shell", ".system") and rest:
            self.runs.append(CodeRun(rest))
        elif word == ".read" and rest:
            if rest.startswith("|"):
                self.runs.append(CodeRun(rest[1:]))
                self.unresolved("unresolved_source")
            else:
                self.file(argument)
        elif word in (".output", ".once", ".log") and rest and rest not in ("stdout", "off"):
            for flag in ("-e", "-x", "--bom"):
                rest = rest.replace(flag, "").strip()
            self.output(Text.literal(rest.strip("'\"")) if not rest.startswith("|") else Text.literal(rest))
        elif word in (".import",):
            parts = [p for p in rest.split() if not p.startswith("-")]
            if len(parts) >= 2:
                self.effects.append(Effect(Action.READ, self.call.paths.target(Text.literal(parts[0].strip("'\"")))))
                self.change("sql-row-change", (parts[1],), "table", frozenset({"insert"}))
        elif word in (".restore",):
            self.change("sql-truncate", ("main",), "database", frozenset({"action:restore"}))
        elif word in (".backup", ".save", ".dump") and rest and word != ".dump":
            self.effects.append(Effect(Action.WRITE, self.call.paths.target(Text.literal(rest.split()[-1].strip("'\""))),
                                       Value.opaque(TextKind.ANY, "a database backup")))
        elif word in (".load",):
            from ..core.targets import UnknownReason, UnknownTarget
            self.effects.append(Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE,
                                                                     f"sqlite3: the extension {rest}")))

    def copy(self, rest: str) -> None:
        # \copy (SELECT ... FROM t) TO 'f': the query's own FROM is not the direction.
        head = _query_length(rest)
        lowered = rest.lower()
        for direction in (" from ", " to "):
            at = lowered.find(direction, head)
            if at >= 0:
                table = rest[:at].strip().split("(")[0].strip() or "(query)"
                where = rest[at + len(direction):].strip().split()[0].strip("'\"")
                if where.lower() in ("stdin", "stdout", "pstdin", "pstdout"):
                    return
                if where.lower() == "program":
                    self.unresolved("copy_program")
                    return
                if direction == " from ":
                    self.effects.append(Effect(Action.READ, self.call.paths.target(Text.literal(where))))
                    self.change("sql-row-change", (table,), "table", frozenset({"insert"}))
                else:
                    self.effects.append(Effect(Action.WRITE, self.call.paths.target(Text.literal(where)),
                                               Value.opaque(TextKind.ANY, "table rows")))
                return
        self.unresolved("unsupported_statement")


def _query_length(text: str) -> int:
    """The length of a leading parenthesized query (``(SELECT ...)``), quotes
    and nested parentheses included; 0 without one."""
    stripped = text.lstrip()
    if not stripped.startswith("("):
        return 0
    depth, quote = 0, None
    for index, char in enumerate(stripped):
        if quote is not None:
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return len(text) - len(stripped) + index + 1
    return len(text)


def _parse(call: Invocation, spec: _Spec):
    """(options in order as (name, value), operands, unknown)."""
    options: list[tuple[str, Arg | None]] = []
    operands: list[Arg] = []
    unknown: list[str] = []
    args = list(call.args)
    index = 0
    mysql = call.name in ("mysql", "mariadb")
    while index < len(args):
        arg = args[index]
        word = arg.known
        index += 1
        if word is None or not word.startswith("-") or word == "-":
            operands.append(arg)
            continue
        if word == "--":
            operands.extend(args[index:])
            break
        name, sep, value = word.partition("=")
        if mysql and word.startswith("-p") and not word.startswith("--"):
            options.append(("-p", Arg(Text.literal(word[2:])) if len(word) > 2 else None))
            continue
        if name in spec.passwords or mysql and name == "--password":
            if sep:
                options.append((name, Arg(Text.literal(value))))
            elif name in spec.valued or call.name == "sqlcmd":
                options.append((name, args[index] if index < len(args) else None))
                index += 1
            else:
                options.append((name, None))
            continue
        if name in spec.valued:
            if sep:
                options.append((name, Arg(Text.literal(value))))
            elif index < len(args):
                options.append((name, args[index]))
                index += 1
            else:
                unknown.append(name)
            continue
        attached = next((v for v in spec.valued if len(v) == 2 and word.startswith(v) and len(word) > 2 and
                         call.name != "sqlite3"), None)
        if attached is not None and word not in spec.flags:
            options.append((attached, Arg(Text.literal(word[2:]))))
            continue
        if word in spec.flags:
            options.append((word, None))
            continue
        if not word.startswith("--") and call.name != "sqlite3" and len(word) > 2 and \
                all(f"-{c}" in spec.flags for c in word[1:]):
            options.extend((f"-{c}", None) for c in word[1:])
            continue
        unknown.append(name)
    return options, operands, unknown


def sql_code(call: Invocation, source: str, dialect: str | None = None) -> CommandResult:
    """What the SQL ``source`` changes, statement by statement, in ``dialect``
    (sqlglot's name: postgres, mysql, sqlite, tsql...; None: generic). No
    client runs it, so no client command (``\\!``, ``.shell``) is read."""
    if len(source.encode("utf-8", "surrogatepass")) > call.limits.source_bytes:
        return CommandResult(effects=[Effect(Action.UNKNOWN, UnknownTarget(
            UnknownReason.BUDGET_EXCEEDED, f"SQL: source exceeds {call.limits.source_bytes} bytes"))],
            status=Status.UNKNOWN, stdout=Value.opaque(TextKind.ANY, "query results"))
    run = _Run(call, _Spec(set(), set(), set(), set(), set(), dialect=dialect))      # type: ignore[arg-type]
    run.sql(Text.literal(source))
    return CommandResult(effects=run.effects, runs=run.runs, status=Status.UNKNOWN,
                         stdout=Value.opaque(TextKind.ANY, "query results"))


_CONNINFO_PASSWORD = re.compile(r"(?:^|\s)password\s*=\s*(?:'(?:[^'\\]|\\.)+'|[^\s']+)", re.IGNORECASE)


def _connection_password(text: Text) -> bool:
    """A PostgreSQL connection string written with a password: a URI's
    ``user:PASSWORD@`` or its ``?password=``, or ``password=`` in key=value
    form. A password from a variable is not written in the command."""
    value = marked(text)
    if re.match(r"(?i)postgres(?:ql)?://", value):
        endpoint = url(text)
        if endpoint.password == "visible":
            return True
        query = value.partition("?")[2]
        return any(p.casefold().startswith("password=") and len(p) > 9 and "\x00" not in p[9:]
                   for p in query.split("&"))
    match = _CONNINFO_PASSWORD.search(value)
    return match is not None and "\x00" not in match.group(0)


class SqlClient:
    """psql, mysql/mariadb, sqlite3, sqlcmd."""
    names = frozenset({"psql", "mysql", "mariadb", "sqlite3", "sqlcmd"})
    _SPECS = {"psql": _PSQL, "mysql": _MYSQL, "mariadb": _MYSQL, "sqlite3": _SQLITE, "sqlcmd": _SQLCMD}

    def run(self, call: Invocation) -> CommandResult:
        call = replace(call, name=call.name.casefold())        # Windows: SQLCMD, Sqlcmd
        spec = self._SPECS[call.name]
        options, operands, unknown = _parse(call, spec)
        if unknown:
            return unmodeled_options(call, unknown)
        names = {n for n, _ in options}
        if names & {"--help", "--version", "-?", "-help", "-version"} or \
                call.name in ("psql", "mysql", "mariadb") and "-V" in names:
            return information(call)
        run = _Run(call, spec)
        for name, value in options:
            if name in spec.database and value is not None:
                run.database = value.text
        if call.name == "sqlite3" and operands:
            run.database = operands[0].text
        elif call.name in ("psql", "mysql", "mariadb") and operands and run.database is None:
            run.database = operands[0].text
        if call.name == "psql":
            # A connection string holds a password: postgres://user:PASSWORD@host/db, "password=PASSWORD".
            connections = [*operands, *(v for n, v in options if n in spec.database and v is not None)]
            if any(_connection_password(c.text) for c in connections):
                run.effects.append(Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "argument", True)))
        for name, value in options:
            # -p is the password only for mysql (psql's port; sqlcmd's statistics flag).
            if (name in spec.passwords or name == "-p" and call.name in ("mysql", "mariadb")) and \
                    value is not None and value.known != "":
                run.effects.append(Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "argument", True)))
            if name in spec.outputs | spec.appends and value is not None:
                if call.name == "psql" and name in ("-L", "--log-file") and \
                        any(n in ("-L", "--log-file") for n, _ in options[options.index((name, value)) + 1:]):
                    continue
                run.output(value.text, append=name in spec.appends)
        sources = 0
        for name, value in options:
            if value is None:
                continue
            if name in spec.code:
                run.sql(value.text)
                sources += 1
            elif name in spec.files:
                paths = [Text.literal(p) for p in value.known.split(",")] if call.name == "sqlcmd" and \
                    value.known else [value.text]
                for path in paths:
                    run.file(path)
                sources += 1
        if call.name == "sqlite3":
            for extra in operands[1:]:
                run.sql(extra.text)
                sources += 1
            if operands:
                run.effects.insert(0, Effect(Action.READ, call.paths.target(operands[0].text)))
        stdin_too = call.name == "sqlite3" and len(operands) <= 1 and sources == sum(
            1 for n, v in options if n in spec.code | spec.files and v is not None) or \
            call.name == "sqlcmd" and "-q" in names
        if not sources or stdin_too and call.piped:
            run.stdin()
        if call.name == "sqlite3" and operands and any(
                e.action is Action.DATABASE and isinstance(e.target, SqlTarget) and
                e.target.operation != "sql-unresolved" for e in run.effects):
            run.effects.append(Effect(Action.WRITE, call.paths.target(operands[0].text),
                                      Value.opaque(TextKind.ANY, "changed database pages"), clobbers=False))
        return CommandResult(effects=run.effects, runs=run.runs,
                             stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                             stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)


class WindowsSqlClient(SqlClient):
    platform = "windows"


# sqlite3 takes a dot-command by a prefix of its name (.sh is .shell): each
# command the model handles, with the shortest prefix taken as it (counting
# the dot; shorter ones name a command checked before it, .s is .schema). The
# lengths err short: a prefix read as one of these is analyzed, not missed.
_SQLITE_ABBREVIATIONS = ((".shell", 3), (".system", 3), (".output", 2), (".once", 3), (".log", 4), (".load", 3),
                         (".read", 4), (".import", 3), (".backup", 4), (".save", 3), (".restore", 4))


def _sqlite_command(word: str) -> str:
    """The dot-command a word names: itself, or the command it abbreviates."""
    lowered = word.lower()
    for name, shortest in _SQLITE_ABBREVIATIONS:
        if lowered == name or (len(lowered) >= shortest and name.startswith(lowered)):
            return name
    return word
