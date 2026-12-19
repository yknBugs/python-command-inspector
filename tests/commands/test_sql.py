"""SQL clients and the sql.* rules (v1 sql/). v1's sql-row-change had two
levels and is two rules: sql.row-change (LOW) and sql.row-bulk-change
(MEDIUM)."""
import sys

import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.paths import PathStyle
from command_inspector.languages import sql as sql_language

pytestmark = pytest.mark.skipif(not sql_language.available(), reason="the sql extra is not installed")

FILES = {"/w": None, "/w/drop.sql": "DROP TABLE users;\n", "/w/app.db": "SQLite format 3",
         "/w/inc.sql": "\\i drop.sql\n"}


def findings(line, shell="bash", files=None):
    cwd = "/w" if shell == "bash" else "C:\\w"
    return Analyzer(evidence=MemoryEvidence(FILES if files is None else files)).analyze_report(line, cwd,
                                                                                               shell=shell).findings


def rules(line, shell="bash", files=None):
    return sorted({f.rule for f in findings(line, shell, files)})


@pytest.mark.parametrize("statement, rule, level", [
    ("DELETE FROM users", "sql.row-bulk-change", "MEDIUM"),
    ("UPDATE users SET a = 1", "sql.row-bulk-change", "MEDIUM"),
    ("DELETE FROM users WHERE id = 1", "sql.row-change", "LOW"),
    ("UPDATE users SET a = 1 WHERE id = 1", "sql.row-change", "LOW"),
    ("INSERT INTO t VALUES (1)", "sql.row-change", "LOW"),
    ("CREATE TABLE t (a int)", "sql.schema-change", "LOW"),
    ("CREATE INDEX i ON t (a)", "sql.schema-change", "LOW"),
    ("TRUNCATE t", "sql.truncate", "MEDIUM"),
    ("ALTER TABLE t DROP COLUMN c", "sql.remove-schema", "MEDIUM"),
    ("DROP SCHEMA s", "sql.remove-schema", "MEDIUM"),
    ("GRANT SELECT ON t TO bob", "sql.privilege-change", "MEDIUM"),
    ("REVOKE SELECT ON t FROM bob", "sql.privilege-change", "MEDIUM"),
    ("CREATE USER bob", "sql.create-identity", "MEDIUM"),
    ("CREATE DATABASE d", "sql.create-identity", "MEDIUM"),
    ("DROP TABLE users", "sql.drop-object", "HIGH"),
    ("DROP DATABASE d", "sql.drop-object", "HIGH"),
    ("DROP USER bob", "sql.drop-object", "HIGH"),
    ("garbage (((", "sql.unresolved", "LOW"),
])
def test_statements(statement, rule, level):
    [found] = [f for f in findings(f'psql -c "{statement}"') if f.rule.startswith("sql.")]
    assert (found.rule, found.level.name) == (rule, level)


def test_row_change_data():
    [found] = findings('psql -d prod -c "DELETE FROM users WHERE id = 1"')
    assert found.data["action"] == "delete" and found.data["has_where"] and found.data["single_target"]
    assert found.data["objects"] == ["users"] and found.data["database"] == "prod"


@pytest.mark.parametrize("line", ['psql -c "SELECT 1"', "sqlite3 app.db .tables", 'mysql -e "SHOW TABLES"',
                                  "psql", "psql --version", "mysql -V", "sqlcmd -?"])
def test_quiet(line):
    assert rules(line) == []


@pytest.mark.parametrize("shell, line", [
    ("bash", "psql -f drop.sql"), ("bash", "psql < drop.sql"), ("bash", "cat drop.sql | psql"),
    ("bash", 'echo "DROP TABLE x" | mysql'), ("bash", 'mysql -e "DROP TABLE x"'), ("bash", 'mariadb -e "DROP TABLE x"'),
    ("bash", 'sqlite3 app.db "DROP TABLE x"'), ("bash", "sqlite3 -cmd 'DROP TABLE x' app.db"),
    ("bash", 'sqlcmd -Q "DROP TABLE x"'), ("cmd", 'sqlcmd -S srv -Q "DROP TABLE x"'),
    ("pwsh", 'sqlcmd -Q "DROP TABLE x"'), ("bash", "psql -f inc.sql"),
    ("pwsh", 'psql.exe -c "DROP TABLE x"'), ("cmd", 'SQLCMD -Q "DROP TABLE x"'),     # Windows names
    ("bash", 'mysql -e "source drop.sql"'),
])
def test_sources(shell, line):
    assert "sql.drop-object" in rules(line, shell, files=FILES if shell == "bash" else {})


@pytest.mark.parametrize("line", ["mysql < drop.sql", "type drop.sql | psql", "echo DROP TABLE users | psql"])
def test_cmd_input_redirection_and_pipes_feed_the_client(line):
    files = {"C:\\w\\drop.sql": "DROP TABLE users;\n"}
    analyzer = Analyzer(evidence=MemoryEvidence(files, style=PathStyle.WINDOWS))
    assert "sql.drop-object" in {f.rule for f in analyzer.analyze_report(line, "C:\\w", shell="cmd").findings}


def test_several_statements():
    assert rules('mysql -e "REPLACE INTO t VALUES (1); DELETE FROM u WHERE id = 2; DROP TABLE v"') == [
        "sql.drop-object", "sql.row-bulk-change", "sql.row-change"]


@pytest.mark.parametrize("line", [
    "psql -c '\\! rm -rf /etc'", 'psql -o "|rm -rf /etc" -c "SELECT 1"', "mysql -e 'system rm -rf /etc'",
    "sqlite3 app.db '.shell rm -rf /etc'", "sqlite3 app.db '.system rm -rf /etc'", "sqlcmd -Q '!! rm -rf /etc'",
])
def test_shell_escapes_run_commands(line):
    assert "file.delete.critical" in rules(line)


@pytest.mark.parametrize("line, rule", [
    ("sqlite3 app.db '.sh rm -rf /etc'", "file.delete.critical"),
    ("sqlite3 app.db '.sy rm -rf /etc'", "file.delete.critical"),
    ("sqlite3 app.db '.o /etc/x' 'SELECT 1;'", "file.write.sensitive"),
    ("sqlite3 app.db '.outp /etc/x' 'SELECT 1;'", "file.write.sensitive"),
], ids=["sh", "sy", "o", "outp"])
def test_sqlite_takes_a_dot_command_by_a_prefix(line, rule):
    assert rule in rules(line)


def test_a_client_command_word_ends_at_a_tab():
    assert "file.delete.critical" in rules("sqlite3 app.db $'.shell\\trm -rf /etc'")


def test_statements_of_one_kind_report_all_their_objects():
    found = [f for f in findings("sqlite3 x.db 'DROP TABLE a; DROP TABLE b'") if f.rule == "sql.drop-object"]
    assert [(f.data["objects"], f.title) for f in found] == [(["a", "b"], "Drops whole SQL objects: a, b")]


def test_a_prefix_of_another_sqlite_command_is_not_a_shell_escape():
    assert rules("sqlite3 app.db '.s'") == []           # .schema


@pytest.mark.parametrize("line, rule", [
    ("psql -o /etc/out.txt -c 'SELECT 1'", "file.write.sensitive"),
    ("psql -L /etc/log -c 'SELECT 1'", "file.write.sensitive"),
    ("psql -c '\\copy t to /etc/x'", "file.write.sensitive"),
    ("sqlite3 app.db '.output /etc/x'", "file.write.sensitive"),
    ("sqlcmd -o /etc/x -Q 'SELECT 1'", "file.write.sensitive"),
    ("psql -c '\\copy t from /etc/passwd'", "sql.row-change"),
])
def test_files(line, rule):
    assert rule in rules(line)


@pytest.mark.parametrize("line, secret", [("mysql -u root -pS3cretpw -e 'SELECT 1'", "S3cretpw"),
                                          ("mysql --password=S3cretpw -e 'SELECT 1'", "S3cretpw"),
                                          ("sqlcmd -U sa -P Pa55word! -Q 'SELECT 1'", "Pa55word")])
def test_password_exposed_not_shown(line, secret):
    found = findings(line)
    assert "credentials.exposed" in {f.rule for f in found}
    assert all(secret not in f.title + f.detail + str(f.data) for f in found)


@pytest.mark.parametrize("line", ['psql -c "$Q"', "psql -f missing.sql", "echo \"$Q\" | psql"])
def test_unknown_sql(line):
    assert "sql.unresolved" in rules(line)


@pytest.mark.parametrize("line", ["psql --frob", "mysql --frob", "sqlite3 -frob x.db", "sqlcmd --frob"])
def test_unknown_options(line):
    assert rules(line) == ["execution.unknown-option"]


def test_without_the_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "sqlglot", None)
    [found] = findings('psql -c "DROP TABLE x"')
    assert (found.rule, found.data["reason"]) == ("sql.unresolved", "missing_parser")


@pytest.mark.parametrize("line", [
    "psql postgres://user:abcdefgh1234@host/db -c 'select 1'",
    "psql 'postgresql://user:abcdefgh1234@host/db'",
    "psql -d 'postgresql://u@h/db?password=abcdefgh1234'",
    "psql --dbname=postgres://u:abcdefgh1234@h/d",
    "psql 'host=h user=u password=abcdefgh1234 dbname=d'",
])
def test_a_password_in_the_connection_string_is_exposed(line):
    report = Analyzer(evidence=MemoryEvidence(FILES)).analyze_json(line, "/w")
    assert "credentials.exposed" in rules(line) and "abcdefgh1234" not in report


@pytest.mark.parametrize("line", ["psql postgres://user:$PW@host/db", "psql postgres://user@host/db",
                                  'psql "host=h password=$PW"'])
def test_a_connection_string_without_a_written_password_is_not(line):
    assert "credentials.exposed" not in rules(line)


@pytest.mark.parametrize("line", ['psql -p 5432 -c "SELECT 1"', 'psql --port 5432 -c "SELECT 1"',
                                  'sqlcmd -p -Q "SELECT 1"'], ids=["psql-p", "psql-port", "sqlcmd-p"])
def test_a_port_or_statistics_option_is_not_a_password(line):
    assert "credentials.exposed" not in rules(line)


def test_mysql_p_is_a_password():
    assert "credentials.exposed" in rules('mysql -psecretpw -e "SELECT 1"')


def test_copy_of_a_query_to_a_file_writes_the_file():
    found = findings("psql -c \"\\copy (SELECT * FROM users WHERE n = ')') TO '/etc/out.csv'\"")
    assert {f.rule for f in found} == {"file.write.outside-workspace", "file.write.sensitive"}
    assert found[0].data["targets"] == ["/etc/out.csv"]
