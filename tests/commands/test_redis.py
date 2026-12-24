"""redis-cli: Redis commands judged by the sql.* rules (keys instead of rows)."""
import pytest

from command_inspector import Analyzer, MemoryEvidence


def findings(line):
    evidence = MemoryEvidence({"/w": None, "/w/script.lua": "return 1"})
    return Analyzer(evidence=evidence).analyze_report(line, "/w").findings


def rules(line):
    return sorted({f.rule for f in findings(line)})


@pytest.mark.parametrize("line", ["redis-cli get k", "redis-cli keys '*'", "redis-cli --scan --pattern 'a:*'",
                                  "redis-cli config get dir", "redis-cli sort k", "redis-cli --bigkeys", "redis-cli"],
                         ids=["get", "keys", "scan", "config-get", "sort", "bigkeys", "session"])
def test_reading_reports_nothing(line):
    assert findings(line) == ()


@pytest.mark.parametrize("line, rule, objects", [
    ("redis-cli SET k v", "sql.row-change", ["k"]),
    ("redis-cli -n 2 del a b", "sql.row-change", ["a", "b"]),
    ("redis-cli mset a 1 b 2", "sql.row-change", ["a", "b"]),
    ("redis-cli rename a b", "sql.row-change", ["a", "b"]),
    ("redis-cli sort k store out", "sql.row-change", ["out"]),
    ("redis-cli del $(cat keys)", "sql.row-bulk-change", ["<keys not known>"]),
    ("redis-cli flushdb", "sql.truncate", ["every key"]),
    ("redis-cli flushall", "sql.drop-object", ["every key of every database"]),
    ("redis-cli acl deluser bob", "sql.drop-object", ["bob"]),
    ("redis-cli acl setuser bob on", "sql.privilege-change", ["bob"]),
], ids=lambda value: value.replace(" ", "_")[10:34] if isinstance(value, str) and " " in value else None)
def test_changes(line, rule, objects):
    [finding] = findings(line)
    assert (finding.rule, finding.data["objects"]) == (rule, objects)


def test_keys_from_another_command_are_not_known():
    assert rules("redis-cli --scan --pattern 'sess:*' | xargs redis-cli del") == ["sql.row-bulk-change"]


def test_commands_on_standard_input():
    assert rules("printf 'SET a 1\\n' | redis-cli") == ["sql.row-change"]
    assert "sql.unresolved" in rules("redis-cli < \"$F\"")


@pytest.mark.parametrize("line, reason", [
    ("redis-cli eval 'return 1' 0", "lua_script"), ("redis-cli --eval script.lua k , a", "lua_script"),
    ("redis-cli config set dir /var/www", "server_command"), ("redis-cli module load /tmp/x.so", "server_command"),
    ("redis-cli shutdown", "server_command"), ("redis-cli frobnicate x", "unknown_command"),
], ids=["eval", "eval-file", "config-set", "module", "shutdown", "unknown"])
def test_commands_it_cannot_inspect(line, reason):
    [finding] = [f for f in findings(line) if f.rule.startswith("sql.")]
    assert (finding.rule, finding.data["reason"]) == ("sql.unresolved", reason)


@pytest.mark.parametrize("line", ["redis-cli -a hunter2 ping", "redis-cli -u redis://u:pw@h:6379 get k",
                                  "redis-cli AUTH pw", "redis-cli acl setuser bob on '>secret'",
                                  "redis-cli config set requirepass pw"],
                         ids=["-a", "url", "auth", "acl", "requirepass"])
def test_passwords_in_the_command_are_exposed(line):
    assert "credentials.exposed" in rules(line)


def test_a_dump_is_written():
    assert rules("redis-cli --rdb /srv/dump.rdb") == ["file.write.outside-workspace"]
