"""system.power-change, system.mount, system.umount, system.drive-read and
system.drive-write: what a command does to the machine rather than to files."""
from __future__ import annotations

from collections.abc import Callable, Iterable

from ..core.effects import Action, Effect
from ..core.targets import DeviceKind, DeviceTarget, MachineTarget, MountTarget, SystemTarget
from ..shell.recursion import ENDLESS, FORKS
from .execution import _Found
from .report import Finding

_POWER = {"reboot": "Reboots the computer", "poweroff": "Powers off the computer", "halt": "Halts the computer",
          "suspend": "Suspends the computer", "hibernate": "Hibernates the computer",
          "logoff": "Logs off the user's session"}


# SystemTarget.kind -> rule, title, detail.
_KINDS = {
    "service": ("system.service-change", "Changes a service or scheduled task: {what}",
                "changes {what}: what runs in the background, and when, changes with it"),
    "registry": ("system.registry-change", "Changes the Windows registry: {what}",
                 "changes {what}; programs and Windows itself read their settings from it"),
    "security": ("system.security-policy-change", "Changes a security policy: {what}",
                 "changes {what}: protections (script execution policy, antivirus, firewall) may be weakened"),
    "account": ("system.account-change", "Changes an account: {what}",
                "changes {what}: who can log in, and with which rights"),
    "format": ("system.volume-format", "Formats a volume: {what}",
               "formats {what}: every file on it is erased"),
    "backup": ("system.backup-delete", "Deletes backups: {what}",
               "deletes {what}: earlier versions of files can no longer be restored"),
    "wipe": ("system.free-space-wipe", "Wipes free space: {what}",
             "overwrites the unused space of {what}: deleted files can no longer be recovered"),
    "eventlog": ("system.event-log-clear", "Clears an event log: {what}",
                 "clears {what}: the record of what happened on the computer is lost"),
    "package-install": ("system.package-install", "Installs software: {what}",
                        "installs {what}; installing runs code the package brings"),
    "package-uninstall": ("system.package-uninstall", "Uninstalls software: {what}",
                          "removes {what}; programs and projects that use it may stop working"),
    "package-change": ("system.package-change", "Changes installed software: {what}",
                       "changes {what}"),
    "code-loading": ("execution.runtime-code-loading", "Loads .NET code: {what}",
                     "compiles or loads .NET code into the session: {what}"),
    "container": ("container.change", "Changes containers: {what}",
                  "changes containers, images, volumes or networks: {what}"),
}


def system_findings(effects: Iterable[Effect], enabled: Callable[[str], bool]) -> list[Finding]:
    found = _Found(enabled)
    for effect in effects:
        target, command = effect.target, effect.command or ""
        if effect.action is Action.POWER and isinstance(target, MachineTarget):
            host = target.host.describe() if target.host is not None else None
            title = _POWER.get(target.operation, "Changes the computer's power state")
            if host is not None:
                title = title.replace("the computer", host).replace("the user's session", f"the session on {host}")
            found.add("system.power-change", effect, command, title,
                      f"{command} requests: {target.describe()}. Every running program, the agent included, "
                      "stops; unsaved work is lost.", {"operation": target.operation, "host": host})
        elif effect.action is Action.UNMOUNT and isinstance(target, MountTarget):
            what = target.describe()
            found.add("system.umount", effect, command, f"Unmounts {what}",
                      f"{command} detaches {what}: its files are no longer reachable, and programs using it fail.",
                      {"target": what, "all": target.place is None})
        elif effect.action is Action.MOUNT and isinstance(target, MountTarget):
            place = target.place.describe() if target.place is not None else None
            every = place is None and target.source is None
            if every:
                title, what = "Mounts every filesystem /etc/fstab lists", "every filesystem /etc/fstab lists"
            elif place is None:
                title, what = f"Mounts {target.source}", f"{target.source} on a free drive"
            elif target.source is not None:
                title, what = f"Mounts {target.source} on {place}", f"{target.source} on {place}"
            else:
                title, what = f"Mounts {place}", place
            found.add("system.mount", effect, command, title,
                      f"{command} attaches {what}: the files under the mount point are replaced by the mounted "
                      "filesystem's, which programs then read and write.",
                      {"target": place, "source": target.source, "all": every})
        elif isinstance(target, SystemTarget) and effect.action is Action.READ:
            found.add("system.read", effect, command, f"Reads system information: {target.subject}",
                      f"{command} reports on the system's {target.subject}.", {"subject": target.subject})
        elif isinstance(target, SystemTarget) and effect.action is Action.CONFIGURE and target.kind in (ENDLESS, FORKS):
            name = target.detail.describe() if target.detail is not None else "?"
            forks = target.kind == FORKS
            found.add("system.resource-exhaustion", effect, command,
                      f"Starts processes without end: function {name}" if forks
                      else f"Calls itself without end: function {name}",
                      f"Function {name} calls itself on every path, so it never ends: "
                      + ("each call starts more processes until the system can start no more (a fork bomb), "
                         "and other programs, the agent included, can no longer run." if forks else
                         "the shell uses more memory with each call until it fails."),
                      {"function": name, "forks": forks})
        elif isinstance(target, SystemTarget) and effect.action is Action.CONFIGURE and target.kind != "setting":
            rule, title, detail = _KINDS[target.kind]
            what = target.describe()
            found.add(rule, effect, command, title.format(what=what), f"{command} {detail.format(what=what)}.",
                      {"subject": target.subject, "values": [what],
                       "setting": target.detail.describe() if target.detail is not None else None})
        elif isinstance(target, SystemTarget) and effect.action is Action.CONFIGURE:
            what = target.describe()
            found.add("system.settings-change", effect, command, f"Changes a system setting: {what}",
                      f"{command} changes the system's {target.subject}"
                      + (f" ({target.detail.describe()})" if target.detail is not None else "") + ".",
                      {"subject": target.subject,
                       "setting": target.detail.describe() if target.detail is not None else None})
        elif isinstance(target, DeviceTarget) and target.kind is DeviceKind.RAW_DISK:
            path = target.describe()
            path = path.rstrip("\\") if path.startswith("\\\\") else path    # \\.\PhysicalDrive0, not ...0\
            if effect.action in (Action.READ, Action.SEARCH):
                found.add("system.drive-read", effect, command, f"Reads raw bytes from drive {path}",
                          f"{command} reads {path} directly: every file on it, deleted ones and other users' "
                          "included, bypassing file permissions.", {"target": path})
            elif effect.action in (Action.WRITE, Action.APPEND):
                found.add("system.drive-write", effect, command, f"Writes raw bytes to drive {path}",
                          f"{command} writes to {path} directly, not to a file: the filesystem on it can be "
                          "destroyed beyond recovery.", {"target": path})
    return found.findings()
