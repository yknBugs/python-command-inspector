"""android.*: what ``pm``, ``settings`` and ``appops`` change on an Android
device. ``AndroidTarget.kind`` names the rule; a setting put or deleted is
judged here with the policy's android lists: a special permission
(permission-change, whatever the value), a protection
(security-policy-change), or any other setting. A permission has more
states than granted and revoked (an app op may be allowed, ignored,
errored, default or foreground), so one rule reports every change of one,
with the new state in data.value. A setting whose name is not known may be any of them, and is
judged as a protection, like a Git setting whose name is not known."""
from __future__ import annotations

from collections.abc import Callable, Iterable

from ..core.effects import Action, Effect
from ..core.targets import AndroidTarget, TargetClassifier
from ..policy import AndroidPolicy
from .execution import _Found
from .report import Finding

# AndroidTarget.kind -> rule, title, detail.
_KINDS = {
    "permission": ("android.permission-change", "Changes an Android permission: {what}",
                   "sets {what}: granted, the app may use what it guards (data, sensors, other apps, the screen) "
                   "on the user's behalf; revoked, features that need it stop working"),
    "change": ("android.settings-change", "Changes an Android setting: {what}", "changes {what}"),
    "security": ("android.security-policy-change", "Changes an Android security setting: {what}",
                 "changes {what}: protections (developer options, debugging, app verification, the lock screen, "
                 "traffic routing) may be weakened"),
    "install": ("android.app-install", "Installs an Android app: {what}",
                "installs {what}; the app's code runs on the device"),
    "uninstall": ("android.app-uninstall", "Uninstalls an Android app: {what}",
                  "removes {what}, and the app's data with it"),
    "disable": ("android.app-disable", "Disables an Android app: {what}",
                "disables {what}: it no longer runs, but its data is kept"),
    "start": ("android.app-start", "Starts an Android app: {what}",
              "starts {what}: the app's code runs, with its permissions"),
    "stop": ("android.app-stop", "Stops an Android app: {what}",
             "stops {what}: its work in progress may be lost"),
    "clear": ("android.app-clear", "Clears an Android app's data: {what}",
              "deletes {what}: its files, databases, settings and accounts on the device"),
}


def _setting_kind(target: AndroidTarget, policy: AndroidPolicy) -> str:
    key = target.name.known if target.name is not None else None
    if key is None:
        return "security"
    if policy.permission(key):
        return "permission"
    if policy.security(key):
        return "security"
    return "change"


def android_findings(effects: Iterable[Effect], classifier: TargetClassifier,
                     enabled: Callable[[str], bool]) -> list[Finding]:
    found = _Found(enabled)
    policy = classifier.policy.android
    for effect in effects:
        target = effect.target
        if not isinstance(target, AndroidTarget) or effect.action not in (Action.READ, Action.CONFIGURE):
            continue
        command = effect.command or "pm"
        what = target.describe()
        data = {"subject": target.subject, "values": [what],
                "name": target.name.describe() if target.name is not None else None,
                "app": target.app.describe() if target.app is not None else None,
                "namespace": target.namespace,
                "user": target.user.describe() if target.user is not None else None}
        if effect.action is Action.READ:
            found.add("android.settings-read", effect, command, f"Reads Android state: {what}",
                      f"{command} reports {what}.", data)
            continue
        kind = _setting_kind(target, policy) if target.kind == "setting" else target.kind
        if target.kind in ("setting", "permission"):
            data["value"] = None if target.value is None else \
                repr(target.value.known) if target.value.known == "" else target.value.describe()
            what += f" to {data['value']}" if target.value is not None else " (deleted)"
        if kind == "uninstall":
            data["keep_data"] = target.value is not None
        rule, title, detail = _KINDS[kind]
        if kind == "uninstall" and target.value is not None:
            detail = "removes {what}; its data is kept (-k)"
        found.add(rule, effect, command, title.format(what=what), f"{command} {detail.format(what=what)}.", data)
    return found.findings()
