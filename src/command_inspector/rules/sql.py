"""sql.*: what SQL a client runs changes (v1 ``sql-*`` rules), and what
redis-cli's commands change (keys instead of rows: ``SqlTarget.kind`` "key").

v1's sql-row-change had two levels; it is two rules here: sql.row-change
(LOW: a plain INSERT, or an UPDATE/DELETE of one table with WHERE) and
sql.row-bulk-change (MEDIUM: UPDATE/DELETE without WHERE or across tables,
an overwriting INSERT, MERGE)."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import replace

from ..core.effects import Action, Effect, Reach
from ..core.targets import SqlTarget
from .execution import _Found
from .report import Finding

_RULES = {
    "sql-schema-change": ("sql.schema-change", "Creates or changes SQL schema objects"),
    "sql-truncate": ("sql.truncate", "Truncates or replaces SQL objects"),
    "sql-remove-schema": ("sql.remove-schema", "Removes SQL schemas or columns"),
    "sql-privilege-change": ("sql.privilege-change", "Changes SQL privileges or account attributes"),
    "sql-create-identity": ("sql.create-identity", "Creates a SQL database or account"),
    "sql-drop-object": ("sql.drop-object", "Drops whole SQL objects"),
    "sql-unresolved": ("sql.unresolved", "SQL could not be inspected completely"),
}
_REASONS = {
    "missing_parser": "the sql extra (sqlglot) is not installed",
    "unresolved_source": "the SQL is not known",
}


def _targeted(flags: frozenset[str]) -> bool:
    if "keyed" in flags:
        return True                  # Redis: named keys
    return "insert" in flags and "overwrite" not in flags or {"has_where", "single_target"} <= flags


def _grouped(effects: Iterable[Effect]) -> list[Effect]:
    """One effect per kind of change and command (``DROP TABLE a; DROP TABLE
    b`` is one finding): the objects of each, together; possible only when
    every one is."""
    groups: dict[tuple, Effect] = {}
    for effect in effects:
        target = effect.target
        if effect.action is not Action.DATABASE or not isinstance(target, SqlTarget):
            continue
        key = (effect.span, effect.command, target.operation, target.client, target.kind, target.flags,
               target.database, target.reason)
        previous = groups.get(key)
        if previous is None:
            groups[key] = effect
            continue
        objects = tuple(dict.fromkeys([*previous.target.objects, *target.objects]))  # type: ignore[attr-defined]
        reach = Reach.POSSIBLE if previous.reach is effect.reach is Reach.POSSIBLE else Reach.CERTAIN
        groups[key] = replace(previous, target=replace(previous.target, objects=objects), reach=reach)
    return list(groups.values())


def sql_findings(effects: Iterable[Effect], enabled: Callable[[str], bool]) -> list[Finding]:
    found = _Found(enabled)
    for effect in _grouped(effects):
        target = effect.target
        assert isinstance(target, SqlTarget)
        command = effect.command or ""
        objects = ", ".join(target.objects)
        where = f" ({target.database.describe()})" if target.database is not None else ""
        data = {"client": target.client, "objects": list(target.objects), "kind": target.kind,
                "flags": sorted(target.flags), "database": target.database.describe() if target.database else None}
        if target.kind == "key":
            _redis(found, effect, target, command, objects, where, data)
            continue
        if target.operation == "sql-row-change":
            action = next((v for v in ("insert", "update", "delete", "merge") if v in target.flags), "change")
            targeted = _targeted(target.flags)
            data.update(action=action, has_where="has_where" in target.flags,
                        single_target="single_target" in target.flags)
            rule = "sql.row-change" if targeted else "sql.row-bulk-change"
            title = f"Changes SQL rows ({action}): {objects}" if targeted else f"Changes many SQL rows ({action}): {objects}"
            detail = f"{command} runs a SQL {action.upper()} on {objects or 'a table'}{where}" + (
                "." if targeted else ": every row it matches changes, with no WHERE clause or across several tables.")
            found.add(rule, effect, command, title, detail, data)
            continue
        rule, title = _RULES.get(target.operation, ("sql.unresolved", "SQL could not be inspected completely"))
        if rule == "sql.unresolved":
            reason = target.reason or "unsupported_statement"
            data["reason"] = reason
            found.add(rule, effect, command, title, f"{command}: a SQL statement could not be inspected: "
                      f"{_REASONS.get(reason, reason.replace('_', ' '))}{where}.", data)
            continue
        found.add(rule, effect, command, f"{title}: {objects}" if objects else title,
                  f"{command} runs SQL that {title[0].lower() + title[1:]}: {objects or target.kind}{where}.", data)
    return found.findings()


_REDIS = {
    "sql-truncate": ("sql.truncate", "Deletes every key of a Redis database"),
    "sql-drop-object": ("sql.drop-object", "Deletes Redis data or users"),
    "sql-privilege-change": ("sql.privilege-change", "Changes Redis access control"),
}
_REDIS_REASONS = {
    "lua_script": "a Lua script runs on the server",
    "server_command": "a server administration command (configuration, modules, replication, shutdown)",
    "unknown_command": "a command that is not known",
    "raw_protocol": "commands in the Redis protocol (--pipe)",
    "unparsed_command": "a command line that cannot be split",
    "unresolved_source": "the commands are not known",
}


def _redis(found: _Found, effect: Effect, target: SqlTarget, command: str, objects: str, where: str,
           data: dict) -> None:
    """A Redis command (redis-cli): keys instead of rows."""
    if target.operation == "sql-row-change":
        action = next((f.split(":", 1)[1] for f in target.flags if f.startswith("action:")), "change")
        targeted = _targeted(target.flags)
        data.update(action=action, has_where=False, single_target=targeted)
        rule = "sql.row-change" if targeted else "sql.row-bulk-change"
        title = f"Changes Redis keys ({action}): {objects}" if targeted else \
            f"Changes Redis keys that are not known ({action}): {objects}"
        detail = f"{command} runs the Redis command {action.upper()} on {objects or 'keys'}{where}" + (
            "." if targeted else ": the keys are not known, so any may change.")
        found.add(rule, effect, command, title, detail, data)
        return
    if target.operation == "sql-unresolved":
        reason = target.reason or "unknown_command"
        data["reason"] = reason
        found.add("sql.unresolved", effect, command, "Redis command could not be inspected",
                  f"{command}: {_REDIS_REASONS.get(reason, reason.replace('_', ' '))}{where}.", data)
        return
    rule, title = _REDIS.get(target.operation, ("sql.unresolved", "Redis command could not be inspected"))
    found.add(rule, effect, command, f"{title}: {objects}" if objects else title,
              f"{command} {title[0].lower() + title[1:]}: {objects or 'keys'}{where}.", data)
