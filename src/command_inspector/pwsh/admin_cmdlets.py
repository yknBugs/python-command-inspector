"""Administration cmdlets (v1 ``pwsh/semantics.py``): services, scheduled
tasks, execution policy, Defender preferences, event logs, module and
package installation, ``Get-Item`` and the item-property cmdlets, and the
registry provider (``HKLM:\\...``, ``Registry::...``) for the item cmdlets.

Changes are CONFIGURE effects on a ``SystemTarget`` whose ``kind`` names
the rule (service, security, eventlog, registry, package-install); the
``Get-`` forms report (system.read).
"""
from __future__ import annotations

import re
from collections.abc import Callable

from ..core.effects import Action, Effect
from ..core.state import Status
from ..core.targets import CredentialTarget, SystemTarget
from ..core.text import Text, TextKind
from ..core.values import EMPTY_VALUE, Value
from .cmdlets import _LIMITS, Call, Cmdlet, Param, Result, _missing, _named, _targets

_REGISTRY = re.compile(r"(?i)^((microsoft\.powershell\.core\\)?registry::|hk(lm|cu|cr|u|cc):|hkey_[a-z_]+\\)")


def _change(kind: str, subject: str, detail: Text | None) -> Effect:
    return Effect(Action.CONFIGURE, SystemTarget(subject, detail, kind))


def _read(subject: str) -> Effect:
    return Effect(Action.READ, SystemTarget(subject))


def _what_if(call: Call) -> Result | None:
    if call.bound.certain("WhatIf"):
        return Result(output=Value.literal(f"What if: {call.name}"))
    return None


def _names(call: Call, *params: str) -> list[Text]:
    for name in params:
        if call.bound.has(name):
            return call.bound.list(name)
    if call.bound.has("InputObject") or call.piped is not None:
        return [Text.literal(f"{call.name} input objects")]
    return []


def _system_change(kind: str, subject: str, *params: str) -> Callable[[Call], Result]:
    def run(call: Call) -> Result:
        skipped = _what_if(call)
        if skipped is not None:
            return skipped
        names = _names(call, *params)
        if not names:
            return _missing(call, "Cannot process command because of one or more missing mandatory parameters: "
                                  f"{params[0]}.")
        effects = [_change(kind, subject, n) for n in names]
        if call.bound.has("Password"):
            password = call.bound.text("Password")
            effects.append(Effect(Action.AUTHENTICATE, CredentialTarget(call.name, "argument",
                                                                        password is not None and password.known is not None)))
        return Result(effects, output=Value.opaque(TextKind.ANY, f"output of {call.name}"), status=Status.UNKNOWN)
    return run


def _system_read(subject: str) -> Callable[[Call], Result]:
    def run(call: Call) -> Result:
        return Result([_read(subject)], output=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                      status=Status.UNKNOWN)
    return run


def _security(call: Call) -> Result:
    """Set-ExecutionPolicy, Set/Add/Remove-MpPreference: every use changes a
    protection (v1: security-policy-change)."""
    skipped = _what_if(call)
    if skipped is not None:
        return skipped
    detail = call.bound.text("ExecutionPolicy")
    if call.name.casefold() == "set-executionpolicy":
        if detail is None:
            return _missing(call, "Cannot process command because of one or more missing mandatory parameters: "
                                  "ExecutionPolicy.")
        subject = "execution policy"
    else:
        subject = "antivirus (Defender)"
        names = [n for n in call.bound.values if n not in ("Force", "WhatIf", "Confirm", "CimSession", "ThrottleLimit",
                                                            "AsJob")]
        detail = Text.literal(", ".join(names) or call.name)
    return Result([_change("security", subject, detail)], status=Status.UNKNOWN)


def _install(call: Call) -> Result:
    skipped = _what_if(call)
    if skipped is not None:
        return skipped
    names = _names(call, "Name")
    if not names:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Name.")
    kind = "package-uninstall" if call.name.casefold().startswith("uninstall-") else "package-install"
    return Result([_change(kind, "PowerShell module" if "module" in call.name.casefold()
                           else "package", n) for n in names], status=Status.UNKNOWN)


def _add_type(call: Call) -> Result:
    """Add-Type compiles C# (-TypeDefinition, -MemberDefinition) or loads
    source or assembly files (-Path): execution.runtime-code-loading, the
    code is not analyzed. -AssemblyName alone loads an installed .NET
    assembly by name: nothing new runs."""
    effects: list[Effect] = []
    code = [p for p in ("TypeDefinition", "MemberDefinition", "Path", "LiteralPath") if call.bound.has(p)]
    if code:
        effects.append(_change("code-loading", "PowerShell session", Text.literal(f"Add-Type -{code[0]}")))
    for name, literal in (("Path", False), ("LiteralPath", True)):
        if call.bound.has(name):
            effects.extend(Effect(Action.READ, t) for t in _targets(call, [(p, literal) for p in call.bound.list(name)]))
    if call.bound.has("OutputAssembly"):
        effects.extend(Effect(Action.WRITE, t, Value.opaque(TextKind.ANY, "a compiled assembly"))
                       for t in _targets(call, [(p, True) for p in call.bound.list("OutputAssembly")]))
    if not code and not call.bound.has("AssemblyName"):
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: "
                              "TypeDefinition.")
    return Result(effects, status=Status.UNKNOWN)


def _clear_event_log(call: Call) -> Result:
    skipped = _what_if(call)
    if skipped is not None:
        return skipped
    logs = call.bound.list("LogName")
    if not logs:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: LogName.")
    return Result([_change("eventlog", "event log", log) for log in logs], status=Status.UNKNOWN)


def _registry_keys(call: Call) -> list[Text]:
    keys = [t for name in ("Path", "LiteralPath") for t in call.bound.list(name) if _REGISTRY.match(t.known or "")]
    return keys


def registry_aware(run: Callable[[Call], Result] | None, *, change: bool) -> Callable[[Call], Result]:
    """An item cmdlet whose path is a registry key changes (or reads) the
    registry instead of a file."""
    def wrapped(call: Call) -> Result:
        keys = _registry_keys(call)
        if not keys:
            return run(call) if run is not None else Result(status=Status.UNKNOWN)
        skipped = _what_if(call)
        if skipped is not None:
            return skipped
        if change:
            return Result([_change("registry", "registry", k) for k in keys], status=Status.UNKNOWN)
        return Result([_read("registry")], output=Value.opaque(TextKind.ANY, f"output of {call.name}"),
                      status=Status.UNKNOWN)
    return wrapped


def _get_item(call: Call) -> Result:
    paths = call.paths("Path", "LiteralPath")
    if not paths:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Path.")
    targets = _targets(call, paths)
    # The items stand for their paths: (Get-Item x).Delete() deletes x.
    found = [converted for text, literal in paths if (converted := call.path_text(text, literal)) is not None]
    output = Value(found, _LIMITS) if found else Value.opaque(TextKind.ANY, "items")
    return Result([Effect(Action.LIST, t) for t in targets], output=output, status=Status.UNKNOWN)


def _item_property(call: Call) -> Result:
    """On a file, the item-property cmdlets read or change its attributes."""
    paths = call.paths("Path", "LiteralPath")
    if not paths:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Path.")
    targets = _targets(call, paths)
    reading = call.name.casefold().startswith("get-")
    action = Action.LIST if reading else Action.CHANGE_METADATA
    return Result([Effect(action, t) for t in targets],
                  output=Value.opaque(TextKind.ANY, "properties") if reading else EMPTY_VALUE, status=Status.UNKNOWN)


_SERVICE = (Param("Name", aliases=("ServiceName", "SN")), Param("DisplayName"), Param("InputObject"),
            Param("Include"), Param("Exclude"), Param("PassThru", True), Param("Force", True),
            Param("NoWait", True))
_TASK = (Param("TaskName"), Param("TaskPath"), Param("InputObject"), Param("CimSession"), Param("ThrottleLimit"),
         Param("AsJob", True))
_TASK_DEFINITION = (Param("Action"), Param("Trigger"), Param("Settings"), Param("User"), Param("Password"),
                    Param("Principal"), Param("RunLevel"), Param("Description"), Param("Xml"), Param("Force", True))
_MP = tuple(Param(n) for n in (
    "ExclusionPath", "ExclusionProcess", "ExclusionExtension", "ExclusionIpAddress", "DisableRealtimeMonitoring",
    "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning", "DisableArchiveScanning",
    "DisableIntrusionPreventionSystem", "DisableBlockAtFirstSeen", "DisableEmailScanning",
    "DisableRemovableDriveScanning", "DisableScanningNetworkFiles", "MAPSReporting", "SubmitSamplesConsent",
    "PUAProtection", "EnableControlledFolderAccess", "ControlledFolderAccessAllowedApplications",
    "ControlledFolderAccessProtectedFolders", "AttackSurfaceReductionRules_Ids",
    "AttackSurfaceReductionRules_Actions", "AttackSurfaceReductionOnlyExclusions", "ThreatIDDefaultAction_Ids",
    "ThreatIDDefaultAction_Actions", "EnableNetworkProtection", "SignatureUpdateInterval", "ScanScheduleDay",
    "ScanScheduleTime", "CimSession", "ThrottleLimit")) + (Param("Force", True), Param("AsJob", True))
_INSTALL = (Param("Name"), Param("RequiredVersion"), Param("MinimumVersion"), Param("MaximumVersion"),
            Param("Repository"), Param("Source"), Param("ProviderName"), Param("Scope"), Param("Force", True),
            Param("AllowClobber", True), Param("SkipPublisherCheck", True), Param("AllowPrerelease", True),
            Param("AcceptLicense", True), Param("Credential"), Param("Proxy"), Param("ProxyCredential"),
            Param("InputObject"), Param("PassThru", True), Param("NoClobber", True), Param("SkipDependencies", True),
            Param("Destination"))
_UNINSTALL = (Param("Name"), Param("RequiredVersion"), Param("MinimumVersion"), Param("MaximumVersion"),
              Param("AllVersions", True), Param("ProviderName"), Param("Scope"), Param("Force", True),
              Param("AllowPrerelease", True), Param("InputObject"), Param("SkipDependencyCheck", True),
              Param("PassThru", True))
_ITEM_PATH = (Param("Path"), Param("LiteralPath", aliases=("PSPath", "LP")), Param("Filter"), Param("Include"),
              Param("Exclude"), Param("Credential"))
_PROPERTY = (Param("Name", aliases=("PSProperty",)), Param("Value"), Param("PropertyType", aliases=("Type",)),
             Param("NewName"), Param("Destination"), Param("InputObject"), Param("Force", True),
             Param("PassThru", True))

ADMIN_CMDLETS: tuple[Cmdlet, ...] = (
    *(_named(n, *_SERVICE, positional=("Name",), pipeline="InputObject", should_process=True,
             run=_system_change("service", "service", "Name", "DisplayName"))
      for n in ("Start-Service", "Stop-Service", "Restart-Service", "Suspend-Service", "Resume-Service")),
    _named("Set-Service", *_SERVICE, Param("StartupType", aliases=("StartMode", "SM", "ST")), Param("Status"),
           Param("Description"), Param("Credential"), Param("SecurityDescriptorSddl", aliases=("sd",)),
           positional=("Name",), pipeline="InputObject", should_process=True,
           run=_system_change("service", "service", "Name", "DisplayName")),
    _named("New-Service", Param("Name", aliases=("ServiceName",)), Param("BinaryPathName", aliases=("Path",)),
           Param("DisplayName"), Param("Description"), Param("StartupType"), Param("Credential"),
           Param("DependsOn"), Param("SecurityDescriptorSddl", aliases=("sd",)), positional=("Name",
                                                                                             "BinaryPathName"),
           should_process=True, run=_system_change("service", "service", "Name")),
    _named("Remove-Service", Param("Name", aliases=("ServiceName", "SN")), Param("InputObject"),
           Param("PassThru", True), positional=("Name",), pipeline="InputObject", should_process=True,
           run=_system_change("service", "service", "Name")),
    _named("Get-Service", *_SERVICE, Param("DependentServices", True), Param("RequiredServices", True),
           Param("ComputerName"), positional=("Name",), aliases=("gsv",), pipeline="Name",
           run=_system_read("services")),
    _named("Register-ScheduledTask", *_TASK, *_TASK_DEFINITION, positional=("TaskName", "Action"),
           run=_system_change("service", "scheduled task", "TaskName")),
    _named("Set-ScheduledTask", *_TASK, *_TASK_DEFINITION, positional=("TaskName",), pipeline="InputObject",
           run=_system_change("service", "scheduled task", "TaskName")),
    *(_named(n, *_TASK, positional=("TaskName",), pipeline="InputObject", should_process=True,
             run=_system_change("service", "scheduled task", "TaskName"))
      for n in ("Unregister-ScheduledTask", "Start-ScheduledTask", "Stop-ScheduledTask", "Enable-ScheduledTask",
                "Disable-ScheduledTask")),
    _named("Get-ScheduledTask", *_TASK, positional=("TaskName",), run=_system_read("scheduled tasks")),
    _named("New-ScheduledTaskAction", Param("Execute"), Param("Argument"), Param("WorkingDirectory"),
           Param("Id"), Param("CimSession"), positional=("Execute",), run=_system_read("scheduled tasks")),
    _named("New-ScheduledTaskTrigger", *(Param(n, True) for n in ("Once", "Daily", "Weekly", "AtLogOn",
                                                                  "AtStartup")),
           *(Param(n) for n in ("At", "DaysInterval", "WeeksInterval", "DaysOfWeek", "RepetitionInterval",
                                "RepetitionDuration", "RandomDelay", "User")),
           run=_system_read("scheduled tasks")),
    _named("Set-ExecutionPolicy", Param("ExecutionPolicy"), Param("Scope"), Param("Force", True),
           positional=("ExecutionPolicy", "Scope"), should_process=True, run=_security),
    *(_named(n, *_MP, run=_security) for n in ("Set-MpPreference", "Add-MpPreference", "Remove-MpPreference")),
    _named("Clear-EventLog", Param("LogName", aliases=("LN",)), Param("ComputerName", aliases=("CN",)),
           positional=("LogName",), should_process=True, run=_clear_event_log),
    _named("Add-Type", Param("TypeDefinition"), Param("Name"), Param("MemberDefinition"), Param("Namespace",
                                                                                                  aliases=("NS",)),
           Param("UsingNamespace", aliases=("Using",)), Param("Path"), Param("LiteralPath", aliases=("PSPath", "LP")),
           Param("AssemblyName", aliases=("AN",)), Param("Language"), Param("ReferencedAssemblies", aliases=("RA",)),
           Param("OutputAssembly", aliases=("OA",)), Param("OutputType", aliases=("OT",)), Param("PassThru", True),
           Param("IgnoreWarnings", True), Param("CompilerOptions"),
           positional=("TypeDefinition",), run=_add_type),
    _named("Install-Module", *_INSTALL, positional=("Name",), pipeline="InputObject", should_process=True,
           run=_install),
    _named("Install-Package", *_INSTALL, positional=("Name",), pipeline="InputObject", should_process=True,
           run=_install),
    *(_named(n, *_UNINSTALL, positional=("Name",), pipeline="InputObject", should_process=True, run=_install)
      for n in ("Uninstall-Module", "Uninstall-Package")),
    _named("Get-Item", *_ITEM_PATH, Param("Force", True), Param("Stream"), positional=("Path",), aliases=("gi",),
           pipeline="Path", run=registry_aware(_get_item, change=False)),
    *(_named(n, *_ITEM_PATH, *_PROPERTY, positional=("Path", "Name"), pipeline="Path",
             should_process=not n.startswith("Get-"),
             run=registry_aware(_item_property, change=not n.startswith("Get-")))
      for n in ("Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty", "Rename-ItemProperty",
                "Clear-ItemProperty", "Copy-ItemProperty", "Move-ItemProperty", "Get-ItemProperty",
                "Get-ItemPropertyValue")),
)
