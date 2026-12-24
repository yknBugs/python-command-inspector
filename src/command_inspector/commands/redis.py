"""redis-cli: the Redis client, judged as the SQL clients are (sql.* rules).

The commands come from the arguments (``redis-cli SET k v``), from standard
input (one per line), or from ``--eval FILE`` (a Lua script). Each command
that changes data is a DATABASE effect on a ``SqlTarget`` of kind "key":

- a write of named keys (SET, HSET, DEL, EXPIRE, RENAME...) is
  sql.row-change; with a key not known (``DEL $(...)``), sql.row-bulk-change;
- FLUSHDB (every key of a database) is sql.truncate; FLUSHALL (every key of
  every database) sql.drop-object;
- ACL changes are sql.privilege-change (ACL DELUSER sql.drop-object);
- Lua (EVAL, FCALL, SCRIPT/FUNCTION LOAD) and server administration
  (CONFIG SET, MODULE LOAD, SHUTDOWN, REPLICAOF...) are sql.unresolved, as
  a SQL server's own statements (ALTER SYSTEM, INSTALL PLUGIN) are; so is a
  command that is not known.

Reads (GET, KEYS, SCAN, INFO...) report nothing. ``-a``/``--pass``, a
password in ``-u redis://user:PASSWORD@host`` and ``AUTH PASSWORD`` are
credentials.exposed. ``--rdb FILE`` writes a dump of the data.
"""
from __future__ import annotations

import shlex

from ..core.effects import Action, Effect
from ..core.network import url
from ..core.state import Status
from ..core.targets import CredentialTarget, SqlTarget
from ..core.text import Arg, Text, TextKind
from ..core.values import Value
from .base import CommandResult, Invocation, information, unmodeled_options
from .cat import read_target

_VALUED = {"-h", "-p", "-s", "-a", "-u", "-r", "-i", "-n", "-d", "-D", "-t", "--user", "--pass", "--eval", "--rdb",
           "--functions-rdb", "--pattern", "--count", "--quoted-pattern", "--cacert", "--cacertdir", "--cert", "--key",
           "--sni", "--tls-ciphers", "--tls-ciphersuites", "--memkeys-samples",
           "--pipe-timeout", "--keystats-samples", "--top"}
_FLAGS = {"-x", "-c", "-e", "-4", "-6", "-2", "-3", "--raw", "--no-raw", "--csv", "--json", "--quoted-json", "--tls",
          "--insecure", "--latency", "--latency-history", "--latency-dist", "--lru-test", "--replica", "--slave",
          "--stat", "--scan", "--bigkeys", "--memkeys", "--hotkeys", "--keystats", "--intrinsic-latency",
          "--no-auth-warning", "--askpass", "--verbose", "--help", "--version", "-v", "--show-pushes", "--pipe",
          "--cluster-only-masters", "--cluster-only-replicas"}
_INFO = {"--help", "--version", "-v"}
_READS_ALL = {"--latency", "--latency-history", "--latency-dist", "--stat", "--scan", "--bigkeys", "--memkeys",
              "--hotkeys", "--keystats", "--intrinsic-latency", "--replica", "--slave", "--lru-test"}

# Commands that only read (or wait, or talk about the connection).
_READS = set("""
get mget getrange strlen exists type ttl pttl expiretime pexpiretime keys scan randomkey dbsize hget hmget hgetall
hkeys hvals hlen hexists hstrlen hscan hrandfield lrange lindex llen lpos smembers sismember smismember scard
srandmember sscan sinter sunion sdiff sintercard zrange zrangebyscore zrevrange zrevrangebyscore zrangebylex
zrevrangebylex zscore zmscore zrank zrevrank zcard zcount zlexcount zscan zrandmember zinter zunion zdiff
zintercard xrange xrevrange xlen xread xinfo xpending getbit bitcount bitpos bitfield_ro pfcount geopos geodist
georadius_ro georadiusbymember_ro geosearch geohash dump object memory info ping echo time lastsave role
command select hello quit reset wait waitaof subscribe psubscribe ssubscribe unsubscribe punsubscribe
sunsubscribe publish spublish pubsub monitor slowlog latency lolwut readonly readwrite multi exec discard watch
unwatch sort_ro substr touch json.get json.mget json.type json.strlen json.objkeys json.objlen json.arrlen
json.arrindex ft.search ft.info ft.aggregate ft._list ts.get ts.range ts.revrange ts.mget ts.mrange ts.info
""".split())
# Writes: how many leading keys (0: every argument is a key; -2: every other argument from the first).
_WRITES = {name: 1 for name in """
set setnx setex psetex getset getdel getex append incr incrby incrbyfloat decr decrby setrange hset hsetnx hmset
hdel hincrby hincrbyfloat lpush rpush lpushx rpushx lpop rpop linsert lset lrem ltrim blpop brpop sadd srem spop
zadd zincrby zrem zremrangebyrank zremrangebyscore zremrangebylex zpopmin zpopmax bzpopmin bzpopmax xadd xdel xtrim
xgroup xack xclaim xautoclaim xsetid setbit bitfield pfadd geoadd expire pexpire expireat pexpireat persist
restore hexpire hpexpire hpersist json.set json.del json.forget json.numincrby json.arrappend json.arrinsert
json.arrpop json.arrtrim json.clear json.merge json.toggle json.strappend ts.add ts.create ts.alter ts.incrby
ts.decrby ts.del lmpop zmpop blmpop bzmpop
""".split()}
_WRITES.update({"del": 0, "unlink": 0, "mset": -2, "msetnx": -2, "rename": 2, "renamenx": 2, "copy": 2,
                "smove": 2, "lmove": 2, "blmove": 2, "rpoplpush": 2, "brpoplpush": 2, "move": 1, "sinterstore": 0,
                "sunionstore": 0, "sdiffstore": 0, "zunionstore": 1, "zinterstore": 1, "zdiffstore": 1,
                "zrangestore": 2, "pfmerge": 0, "georadius": 1, "georadiusbymember": 1, "geosearchstore": 2,
                "sort": 1, "bitop": -1, "migrate": 0, "ts.madd": 0, "json.mset": -3})
_SCRIPTS = {"eval", "evalsha", "eval_ro", "evalsha_ro", "fcall", "fcall_ro", "script", "function"}
_SERVER = {"config", "module", "shutdown", "replicaof", "slaveof", "debug", "cluster", "failover", "swapdb", "save",
           "bgsave", "bgrewriteaof", "client", "sync", "psync", "acl", "flushdb", "flushall"}


class RedisCli:
    """``redis-cli [OPTIONS] [COMMAND ARGS...]``."""
    names = frozenset({"redis-cli", "valkey-cli", "keydb-cli"})

    def run(self, call: Invocation) -> CommandResult:
        args = list(call.args)
        options: dict[str, list[Arg | None]] = {}
        unknown: list[str] = []
        index = 0
        while index < len(args):
            word = args[index].known
            if word is None or not word.startswith("-") or word == "-":
                break
            index += 1
            if word in _VALUED:
                options.setdefault(word, []).append(args[index] if index < len(args) else None)
                index += 1
            elif word == "--cluster":
                break                        # --cluster SUBCOMMAND ...
            elif word in _FLAGS:
                options.setdefault(word, []).append(None)
            else:
                unknown.append(word)
        if unknown:
            return unmodeled_options(call, unknown)
        if options.keys() & _INFO:
            return information(call)
        words = args[index:]
        effects: list[Effect] = []
        database = options.get("-n", [None])[-1]
        target_db = database.text if database is not None else None

        def secret() -> None:
            effects.append(Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "argument", True)))

        if any(v is not None for v in options.get("-a", []) + options.get("--pass", [])):
            secret()
        for value in options.get("-u", []):
            if value is not None and (value.known is None or url(value.text).password is not None):
                secret()
        for name in ("--cacert", "--cert", "--key"):
            effects += [Effect(Action.READ, call.paths.target(v.text)) for v in options.get(name, []) if v is not None]
        for name in ("--rdb", "--functions-rdb"):
            for value in options.get(name, []):
                if value is not None:
                    effects.append(Effect(Action.WRITE, call.paths.target(value.text),
                                          Value.opaque(TextKind.ANY, "a dump of the Redis data")))
        result = CommandResult(effects=effects, stdout=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                               stderr=Value.opaque(TextKind.ANY, f"errors of {call.name}"), status=Status.UNKNOWN)

        def change(operation: str, objects: tuple[str, ...] = (), flags: frozenset[str] = frozenset(),
                   reason: str | None = None) -> None:
            effects.append(Effect(Action.DATABASE, SqlTarget(call.name, operation, objects, "key", flags, reason,
                                                             target_db)))

        if index < len(args) and args[index].known == "--cluster":
            sub = args[index + 1].known if index + 1 < len(args) else None
            if sub in ("info", "check", "help"):
                return result
            if sub == "call" and index + 3 < len(args):
                self.command(args[index + 3:], change, secret)   # --cluster call HOST:PORT COMMAND ARGS
                return result
            change("sql-unresolved", reason="server_command")
            return result
        for value in options.get("--eval", []):
            if value is not None:
                read_target(call, value.text, result)
                change("sql-unresolved", reason="lua_script")
        if options.get("--eval"):
            return result
        if options.keys() & _READS_ALL or options.keys() & {"--rdb", "--functions-rdb"}:
            return result
        if "--pipe" in options:
            _ = call.stdin
            change("sql-unresolved", reason="raw_protocol")
            return result
        if words:
            if "-x" in options:
                _ = call.stdin
                words = [*words, Arg(Text.opaque(TextKind.ANY, "standard input"))]
            self.command(words, change, secret)
            return result
        # No command: an interactive session (what is typed is not known, as psql's), or the commands on
        # standard input.
        if not call.piped:
            return result
        known = call.stdin.single.known if call.stdin.single is not None else None
        if known is None:
            change("sql-unresolved", reason="unresolved_source")
            return result
        for line in known.splitlines():
            try:
                parts = shlex.split(line)
            except ValueError:
                change("sql-unresolved", reason="unparsed_command")
                continue
            if parts:
                self.command([Arg(Text.literal(p)) for p in parts], change, secret)
        return result

    @staticmethod
    def command(words: list[Arg], change, secret) -> None:  # type: ignore[no-untyped-def]
        """One Redis command: NAME ARGS..."""
        name = words[0].known.lower() if words[0].known is not None else None
        rest = words[1:]
        if name is None:
            change("sql-unresolved", reason="unresolved_source")
            return
        sub = rest[0].known.lower() if rest and rest[0].known is not None else None
        if name in _READS or name in ("config", "client", "cluster", "acl", "script", "function", "module",
                                      "memory", "latency", "slowlog") and sub in (
                "get", "list", "info", "nodes", "slots", "shards", "myid", "keyslot", "countkeysinslot",
                "getkeysinslot", "whoami", "cat", "users", "getuser", "log", "exists", "dump", "stats", "usage",
                "doctor", "help", "id", "getname", "count", "count-failure-reports", "links", "genpass", "dryrun",
                "history", "latest", "graph", "len", "replicas", "slaves", "trackinginfo", "no-evict", "no-touch",
                "setname", "setinfo", "reply", "tracking", "caching", "getredir"):
            return
        if name == "auth" or name == "hello" and any((w.known or "").lower() == "auth" for w in rest):
            if rest:
                secret()
            return
        if name == "flushdb":
            change("sql-truncate", ("every key",))
            return
        if name == "flushall":
            change("sql-drop-object", ("every key of every database",))
            return
        if name == "acl":
            if sub == "deluser":
                change("sql-drop-object", tuple(w.describe() for w in rest[1:]))
            else:
                change("sql-privilege-change", tuple(w.describe() for w in rest[1:2]))
            if sub == "setuser" and any((w.known or "").startswith((">", "#")) or w.known is None for w in rest[2:]):
                secret()                     # >password, #hash
            return
        if name == "config" and sub == "set" and any((w.known or "").lower() in ("requirepass", "masterauth")
                                                     for w in rest[1:]):
            secret()
        if name in _SCRIPTS:
            change("sql-unresolved", reason="lua_script")
            return
        if name in _SERVER:
            change("sql-unresolved", reason="server_command")
            return
        if name not in _WRITES:
            change("sql-unresolved", reason="unknown_command")
            return
        count = _WRITES[name]
        if count == 0:
            keys = rest
        elif count == -1:
            keys = rest[1:2]                 # BITOP OP DESTKEY KEY...
        elif count < 0:
            keys = rest[0::-count]           # MSET K V K V; JSON.MSET K PATH V
        else:
            keys = rest[:count]
        if name in ("zunionstore", "zinterstore", "zdiffstore", "sort", "georadius", "georadiusbymember",
                    "migrate"):
            keys = _stored(name, rest)
            if not keys and name != "migrate":
                return                       # SORT / GEORADIUS without STORE only read
        known = [w.known for w in keys]
        flags = {f"action:{name}"}
        if keys and all(k is not None for k in known):
            flags.add("keyed")
        objects = tuple(w.describe() or "<a key not known>" for w in keys) or ("<keys not known>",)
        change("sql-row-change", objects, frozenset(flags))


def _stored(name: str, rest: list[Arg]) -> list[Arg]:
    """The keys a command writes: the destination of ZUNIONSTORE and SORT/
    GEORADIUS ... STORE; the keys MIGRATE moves away (deletes here)."""
    words = [(w.known or "").lower() for w in rest]
    if name == "migrate":
        if "keys" in words:
            return rest[words.index("keys") + 1:]
        return rest[2:3]
    if name in ("sort", "georadius", "georadiusbymember"):
        for marker in ("store", "storedist"):
            if marker in words and words.index(marker) + 1 < len(rest):
                return [rest[words.index(marker) + 1]]
        return []
    return rest[:1]


class WindowsRedisCli(RedisCli):
    platform = "windows"


MODELS = (RedisCli(), WindowsRedisCli())
