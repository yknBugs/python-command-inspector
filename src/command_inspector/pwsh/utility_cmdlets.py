"""Common PowerShell utility cmdlets: formatting, object and data
conversion, dates, paths, output streams, session queries, archives and
CSV/XML files.

What these cmdlets compute from text is not simulated: their output is
unresolved text, as with ``awk``. Only what reaches outside the session
is modeled: files read and written, network requests and messages,
secrets, and code that cannot be read (COM objects, modules, files opened
with their application). Cmdlets that run a script block (Measure-Command,
Invoke-Command, Start-Job, Trace-Command) and the variable cmdlets are run
by the interpreter (``SCRIPT_RUNNERS`` and ``VARIABLE_CMDLETS``).
"""
from __future__ import annotations

from collections.abc import Callable

from ..core.effects import Action, Effect, Reach
from ..core.state import Status
from ..core.targets import CredentialTarget, NetworkTarget, SystemTarget, UnknownReason, UnknownTarget
from ..core.text import EMPTY, Text, TextKind
from ..core.values import EMPTY_VALUE, Value
from .cmdlets import Call, Cmdlet, Param, Result, _missing, _named, _targets

_PATH = (Param("Path"), Param("LiteralPath", aliases=("PSPath", "LP")))


def _opaque(call: Call) -> Value:
    return Value.opaque(TextKind.ANY, f"output of {call.name}")


def computed(call: Call) -> Result:
    """Output computed from the input or the arguments: unresolved text."""
    return Result(output=_opaque(call))


def quiet(call: Call) -> Result:
    """Changes only the session's display or settings; no output."""
    return Result()


def other_stream(call: Call) -> Result:
    """Write-Warning, Write-Verbose, ...: a stream besides the output."""
    return Result()


def write_error(call: Call) -> Result:
    return Result(errors=Value.opaque(TextKind.ANY, "an error message"), status=Status.FAILURE)


def reports(subject: str) -> Callable[[Call], Result]:
    def run(call: Call) -> Result:
        return Result(effects=[Effect(Action.READ, SystemTarget(subject))], output=_opaque(call))
    return run


def _reads(call: Call, *names: str) -> list[Effect]:
    paths = call.paths(*names) if any(call.bound.has(n) for n in names) else []
    return [Effect(Action.READ, t) for t in _targets(call, paths)]


def reads_files(*names: str, required: bool = False) -> Callable[[Call], Result]:
    """Reads the files its path parameters name (Import-Csv, Get-FileHash);
    without them it works on the pipeline input."""
    params = names or ("Path", "LiteralPath")

    def run(call: Call) -> Result:
        effects = _reads(call, *params)
        if required and not effects and call.piped is None and not any(call.bound.has(n) for n in params):
            return _missing(call, f"Cannot process command because of one or more missing mandatory parameters: "
                                  f"{params[0]}.")
        return Result(effects, output=_opaque(call), status=Status.UNKNOWN)
    return run


def _write_to(call: Call, names: tuple[str, ...], what: str, *, append: bool = False,
              recursive: bool = False) -> list[Effect]:
    texts = [(t, n.startswith("Literal")) for n in names for t in call.bound.list(n)]
    action = Action.APPEND if append else Action.WRITE
    return [Effect(action, t, Value.opaque(TextKind.ANY, what), recursive=recursive)
            for t in _targets(call, texts)]


def writes_file(names: tuple[str, ...], what: str) -> Callable[[Call], Result]:
    """Export-Csv, Export-Clixml: the pipeline input written to a file."""
    def run(call: Call) -> Result:
        if call.bound.certain("WhatIf"):
            return Result(output=Value.literal(f"What if: {call.name}"))
        effects = _write_to(call, names, what, append=call.bound.switch("Append") is True)
        if not effects and not any(call.bound.has(n) for n in names):
            return _missing(call, f"Cannot process command because of one or more missing mandatory parameters: "
                                  f"{names[0]}.")
        return Result(effects, status=Status.UNKNOWN)
    return run


def tee_object(call: Call) -> Result:
    """Tee-Object -FilePath F | -Variable V: the input is written to the
    file (or saved in a variable) and passed on."""
    effects = _write_to(call, ("FilePath", "LiteralPath"), "the pipeline input",
                        append=call.bound.switch("Append") is True)
    output = call.piped if call.piped is not None else _opaque(call)
    name = call.bound.text("Variable")
    return Result(effects, output=output, status=Status.UNKNOWN,
                  variables=[(name, output)] if name is not None else [])


def split_path(call: Call) -> Result:
    """Split-Path: a part of the path, unresolved. -Resolve resolves the
    path's wildcards against the filesystem."""
    if not call.bound.has("Path") and not call.bound.has("LiteralPath") and call.piped is None:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Path.")
    effects = [Effect(Action.LIST, t) for t in _targets(call, call.paths("Path", "LiteralPath"))] \
        if call.bound.switch("Resolve") else []
    return Result(effects, output=Value.opaque(TextKind.ANY, "part of a path"))


def expand_archive(call: Call) -> Result:
    if call.bound.certain("WhatIf"):
        return Result(output=Value.literal("What if: Expand-Archive"))
    effects = _reads(call, "Path", "LiteralPath")
    if not effects:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: Path.")
    destination = call.bound.text("DestinationPath") or Text.literal(".")
    effects += [Effect(Action.WRITE, t, Value.opaque(TextKind.ANY, "files from an archive"), recursive=True,
                       clobbers=call.bound.switch("Force") is True) for t in _targets(call, [(destination, True)])]
    return Result(effects, status=Status.UNKNOWN)


def compress_archive(call: Call) -> Result:
    if call.bound.certain("WhatIf"):
        return Result(output=Value.literal("What if: Compress-Archive"))
    sources = [Effect(Action.READ, e.target, recursive=True) for e in _reads(call, "Path", "LiteralPath")]
    destination = call.bound.text("DestinationPath")
    if destination is None:
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: "
                              "DestinationPath.")
    action = Action.APPEND if call.bound.switch("Update") is True else Action.WRITE
    sources += [Effect(action, t, Value.opaque(TextKind.ANY, "an archive")) for t in _targets(call, [(destination, True)])]
    return Result(sources, status=Status.UNKNOWN)


def format_hex(call: Call) -> Result:
    return Result(_reads(call, "Path", "LiteralPath"), output=Value.opaque(TextKind.ANY, "hexadecimal dump"))


def new_object(call: Call) -> Result:
    """New-Object TYPE: a .NET object. -ComObject: a COM object, whose methods
    (WScript.Shell.Run, Shell.Application) are not analyzed."""
    com = call.bound.text("ComObject")
    if com is not None:
        return Result([Effect(Action.UNKNOWN, UnknownTarget(UnknownReason.CODE_UNAVAILABLE,
                                                            f"New-Object -ComObject {com.describe()}"))],
                      output=_opaque(call), status=Status.UNKNOWN)
    if not call.bound.has("TypeName"):
        return _missing(call, "Cannot process command because of one or more missing mandatory parameters: TypeName.")
    return Result(output=Value.opaque(TextKind.NONEMPTY, f"a new {call.bound.text('TypeName').describe()}"))


def unknown_code(what: str) -> Callable[[Call], Result]:
    """Import-Module, Invoke-Item, Register-ObjectEvent -Action: code runs that
    is not read here."""
    def run(call: Call) -> Result:
        subject = next((t.describe() for n in ("Name", "Path", "LiteralPath", "FullyQualifiedName", "Assembly")
                        for t in call.bound.list(n)), "")
        return Result(_reads(call, "Path", "LiteralPath") + [Effect(Action.UNKNOWN, UnknownTarget(
            UnknownReason.CODE_UNAVAILABLE, f"{call.name} {subject}".strip() or what))], status=Status.UNKNOWN)
    return run


def import_module(call: Call) -> Result:
    """A module's code runs when it is imported. A module of PowerShell
    itself (Microsoft.PowerShell.*, PSReadLine, ...) is not reported."""
    names = call.bound.list("Name") + call.bound.list("FullyQualifiedName")
    known = [n.known for n in names]
    if names and all(k is not None and (k.casefold().startswith(("microsoft.powershell.", "psreadline",
                                                                   "pester", "powershellget", "packagemanagement",
                                                                   "cimcmdlets", "threadjob"))) for k in known):
        return Result()
    return unknown_code("Import-Module")(call)


def network(subject: str, *, upload: bool = False) -> Callable[[Call], Result]:
    """Test-Connection, Test-NetConnection, Find-Module, Send-MailMessage."""
    def run(call: Call) -> Result:
        host = next((t for n in ("TargetName", "ComputerName", "SmtpServer", "Repository", "Destination")
                     for t in call.bound.list(n)), Text.literal(subject))
        effects: list[Effect] = []
        sent: list[str] = []
        if upload:
            effects += [Effect(Action.READ, e.target) for e in _reads(call, "Attachments")]
            sent = ["a message"] + [f"the attachment {e.target.describe()}" for e in effects]
        credentials = ("-Credential",) if call.bound.has("Credential") else ()
        whitelisted = call.tools is not None and call.tools.whitelisted(host.known or "", host.known or "")  # type: ignore[attr-defined]
        effects.append(Effect(Action.SEND if upload else Action.RECEIVE, NetworkTarget(
            call.name, host, host.known, False, tuple(sent), credentials, whitelisted, False, False)))
        return Result(effects, output=_opaque(call), status=Status.UNKNOWN)
    return run


def convert_to_secure_string(call: Call) -> Result:
    """-AsPlainText with a password written in the command exposes it."""
    effects = []
    text = call.bound.text("String")
    if call.bound.switch("AsPlainText") and text is not None and text.known is not None:
        effects.append(Effect(Action.AUTHENTICATE, CredentialTarget("ConvertTo-SecureString", "argument", True)))
    return Result(effects, output=Value.opaque(TextKind.NONEMPTY, "a secure string"))


def get_secret(call: Call) -> Result:
    """Get-Secret (SecretManagement) reads a secret from a vault."""
    return Result([Effect(Action.READ, CredentialTarget("Get-Secret", "secret vault", False))],
                  output=Value.opaque(TextKind.ANY, "a secret"), status=Status.UNKNOWN)


def get_credential(call: Call) -> Result:
    return Result(output=Value.opaque(TextKind.NONEMPTY, "a credential the user types"), status=Status.UNKNOWN)


def read_host(call: Call) -> Result:
    return Result(output=Value.opaque(TextKind.ANY, "text the user types"), status=Status.UNKNOWN)


def unblock_file(call: Call) -> Result:
    """Removes the downloaded-from-the-internet mark (Zone.Identifier)."""
    if call.bound.certain("WhatIf"):
        return Result(output=Value.literal("What if: Unblock-File"))
    return Result([Effect(Action.CHANGE_METADATA, t) for t in _targets(call, call.paths("Path", "LiteralPath"))],
                  status=Status.UNKNOWN)


_FORMAT = (Param("Property"), Param("GroupBy"), Param("View"), Param("ShowError", True), Param("DisplayError", True),
           Param("Force", True), Param("Expand"), Param("InputObject"))
_CSV = (Param("Delimiter"), Param("UseCulture", True), Param("NoTypeInformation", True, ("NTI",)),
        Param("IncludeTypeInformation", True, ("ITI",)), Param("QuoteFields", aliases=("QF",)),
        Param("UseQuotes", aliases=("UQ",)), Param("NoHeader", True))
_JOB = (Param("Id"), Param("Name"), Param("InstanceId"), Param("Job"), Param("State"), Param("Filter"),
        Param("Command"), Param("HasMoreData"), Param("Force", True), Param("Before"), Param("After"),
        Param("ChildJobState"), Param("IncludeChildJob", True))
_CIM = (Param("ClassName", aliases=("Class",)), Param("Namespace"), Param("Filter"), Param("Query"),
        Param("Property", aliases=("SelectProperties",)), Param("ComputerName", aliases=("CN", "ServerName")),
        Param("CimSession"), Param("InputObject"), Param("ResourceUri"), Param("KeyOnly", True), Param("Shallow", True),
        Param("OperationTimeoutSec", aliases=("OT",)), Param("QueryDialect"), Param("List", True),
        Param("Credential"), Param("Impersonation"), Param("Authentication"), Param("EnableAllPrivileges", True),
        Param("Amended", True), Param("DirectRead", True), Param("Locale"), Param("AsJob", True),
        Param("ThrottleLimit"), Param("Recurse", True))
_GET_DATE = (Param("Date", aliases=("LastWriteTime",)), Param("Year"), Param("Month"), Param("Day"), Param("Hour"),
             Param("Minute"), Param("Second"), Param("Millisecond"), Param("DisplayHint"), Param("Format"),
             Param("UFormat"), Param("UnixTimeSeconds", aliases=("UnixTime",)), Param("AsUTC", True))
_QUERY = (Param("Name"), Param("Id"), Param("ComputerName", aliases=("CN",)), Param("Credential"))


def _query(name: str, subject: str, *params: Param, positional: tuple[str, ...] = ("Name",),
           aliases: tuple[str, ...] = (), extra: tuple[Param, ...] = ()) -> Cmdlet:
    return _named(name, *(params or _QUERY), *extra, Param("ListAvailable", True), Param("All", True),
                  positional=positional, aliases=aliases, run=reports(subject))


UTILITY_CMDLETS: tuple[Cmdlet, ...] = (
    # Formatting and output: unresolved text.
    _named("Format-Table", *_FORMAT, Param("AutoSize", True), Param("HideTableHeaders", True), Param("Wrap", True),
           Param("RepeatHeader", True), positional=("Property",), aliases=("ft",), pipeline="InputObject",
           run=computed),
    _named("Format-List", *_FORMAT, positional=("Property",), aliases=("fl",), pipeline="InputObject", run=computed),
    _named("Format-Wide", Param("Property"), Param("AutoSize", True), Param("Column"), Param("GroupBy"),
           Param("View"), Param("ShowError", True), Param("DisplayError", True), Param("Force", True),
           Param("Expand"), Param("InputObject"), positional=("Property",), aliases=("fw",), pipeline="InputObject",
           run=computed),
    _named("Format-Custom", *_FORMAT, Param("Depth"), positional=("Property",), aliases=("fc",),
           pipeline="InputObject", run=computed),
    _named("Format-Hex", *_PATH, Param("InputObject"), Param("Encoding"), Param("Count"), Param("Offset"),
           Param("Raw", True), positional=("Path",), aliases=("fhx",), pipeline="InputObject", run=format_hex),
    _named("Out-GridView", Param("InputObject"), Param("Title"), Param("PassThru", True), Param("Wait", True),
           Param("OutputMode"), aliases=("ogv",), pipeline="InputObject", run=quiet),
    _named("Out-Printer", Param("Name"), Param("InputObject"), positional=("Name",), aliases=("lp",),
           pipeline="InputObject", run=quiet),
    _named("Out-Default", Param("InputObject"), Param("Transcript", True), pipeline="InputObject",
           run=lambda call: Result(output=call.piped if call.piped is not None else EMPTY_VALUE)),
    _named("Clear-Host", aliases=("cls",), windows_aliases=("clear",), run=quiet),
    _named("Write-Warning", Param("Message", aliases=("Msg",)), positional=("Message",), pipeline="Message",
           run=other_stream),
    _named("Write-Verbose", Param("Message", aliases=("Msg",)), positional=("Message",), pipeline="Message",
           run=other_stream),
    _named("Write-Debug", Param("Message", aliases=("Msg",)), positional=("Message",), pipeline="Message",
           run=other_stream),
    _named("Write-Information", Param("MessageData", aliases=("Msg", "Message")), Param("Tags"),
           positional=("MessageData", "Tags"), pipeline="MessageData", run=other_stream),
    _named("Write-Progress", Param("Activity"), Param("Status"), Param("Id"), Param("PercentComplete"),
           Param("SecondsRemaining"), Param("CurrentOperation"), Param("ParentId"), Param("Completed", True),
           Param("SourceId"), positional=("Activity", "Status", "Id"), run=other_stream),
    _named("Write-Error", Param("Message", aliases=("Msg",)), Param("Exception"), Param("ErrorRecord"),
           Param("Category"), Param("ErrorId"), Param("TargetObject"), Param("RecommendedAction"),
           Param("CategoryActivity", aliases=("Activity",)), Param("CategoryReason", aliases=("Reason",)),
           Param("CategoryTargetName", aliases=("TargetName",)), Param("CategoryTargetType", aliases=("TargetType",)),
           positional=("Message",), pipeline="Message", run=write_error),

    # Objects and data: unresolved text.
    _named("Measure-Object", Param("Property"), Param("InputObject"), Param("Sum", True), Param("Average", True),
           Param("Maximum", True, ("Max",)), Param("Minimum", True, ("Min",)), Param("StandardDeviation", True),
           Param("AllStats", True), Param("Line", True), Param("Word", True), Param("Character", True),
           Param("IgnoreWhiteSpace", True), positional=("Property",), aliases=("measure",), pipeline="InputObject",
           run=computed),
    _named("Group-Object", Param("Property"), Param("NoElement", True), Param("AsHashTable", True, ("AHT",)),
           Param("AsString", True), Param("CaseSensitive", True), Param("Culture"), Param("InputObject"),
           positional=("Property",), aliases=("group",), pipeline="InputObject", run=computed),
    _named("Compare-Object", Param("ReferenceObject"), Param("DifferenceObject"), Param("SyncWindow"),
           Param("Property"), Param("ExcludeDifferent", True), Param("IncludeEqual", True), Param("PassThru", True),
           Param("Culture"), Param("CaseSensitive", True), positional=("ReferenceObject", "DifferenceObject"),
           aliases=("compare",), windows_aliases=("diff",), pipeline="DifferenceObject", run=computed),
    _named("Get-Unique", Param("InputObject"), Param("AsString", True), Param("OnType", True),
           Param("CaseInsensitive", True), aliases=("gu",), pipeline="InputObject", run=computed),
    _named("Get-Member", Param("Name"), Param("InputObject"), Param("MemberType", aliases=("Type",)), Param("View"),
           Param("Static", True), Param("Force", True), positional=("Name",), aliases=("gm",), pipeline="InputObject",
           run=computed),
    _named("Add-Member", Param("InputObject"), Param("MemberType", aliases=("Type",)), Param("Name"), Param("Value"),
           Param("SecondValue"), Param("NotePropertyName"), Param("NotePropertyValue"),
           Param("NotePropertyMembers"), Param("TypeName"), Param("Force", True), Param("PassThru", True),
           positional=("MemberType", "Name", "Value", "SecondValue"), pipeline="InputObject", run=computed),
    _named("New-Object", Param("TypeName"), Param("ComObject"), Param("ArgumentList", aliases=("Args",)),
           Param("Property"), Param("Strict", True), positional=("TypeName", "ArgumentList"), run=new_object),
    _named("Tee-Object", Param("FilePath", aliases=("Path",)), Param("LiteralPath", aliases=("PSPath", "LP")),
           Param("Variable"), Param("Append", True), Param("Encoding"), Param("InputObject"),
           positional=("FilePath",), windows_aliases=("tee",), pipeline="InputObject", run=tee_object),
    *(_named(name, Param("InputObject"), Param("Depth"), Param("AsHashtable", True), Param("NoEnumerate", True),
             Param("DateKind"), Param("Compress", True), Param("EnumsAsStrings", True), Param("AsArray", True),
             Param("EscapeHandling"), positional=("InputObject",), pipeline="InputObject", run=computed)
      for name in ("ConvertFrom-Json", "ConvertTo-Json")),
    _named("Test-Json", Param("Json"), Param("Path"), Param("LiteralPath"), Param("Schema"), Param("SchemaFile"),
           Param("Options"), positional=("Json", "Schema"), pipeline="Json",
           run=reads_files("Path", "LiteralPath", "SchemaFile")),
    *(_named(name, Param("InputObject"), Param("Header"), *_CSV, positional=("InputObject",),
             pipeline="InputObject", run=computed)
      for name in ("ConvertFrom-Csv", "ConvertTo-Csv")),
    _named("ConvertTo-Html", Param("InputObject"), Param("Property"), Param("Body"), Param("Head"), Param("Title"),
           Param("As"), Param("CssUri", aliases=("cu", "uri")), Param("Fragment", True), Param("PostContent"),
           Param("PreContent"), Param("Meta"), Param("Charset"), Param("Transitional", True),
           positional=("Property",), pipeline="InputObject", run=computed),
    _named("ConvertTo-Xml", Param("InputObject"), Param("Depth"), Param("NoTypeInformation", True), Param("As"),
           positional=("InputObject",), pipeline="InputObject", run=computed),
    _named("ConvertFrom-StringData", Param("StringData"), Param("Delimiter"), positional=("StringData",),
           pipeline="StringData", run=computed),
    _named("Select-Xml", Param("Xml"), *_PATH, Param("Content"), Param("XPath"), Param("Namespace"),
           positional=("XPath", "Xml"), pipeline="Xml", run=reads_files()),
    _named("Import-Csv", *_PATH, Param("Header"), Param("Encoding"), Param("Delimiter"), Param("UseCulture", True),
           positional=("Path", "Delimiter"), aliases=("ipcsv",), pipeline="Path", run=reads_files(required=True)),
    _named("Import-Clixml", *_PATH, Param("IncludeTotalCount", True), Param("Skip"), Param("First"),
           positional=("Path",), pipeline="Path", run=reads_files(required=True)),
    _named("Export-Csv", *_PATH, Param("InputObject"), Param("Force", True), Param("NoClobber", True, ("NoOverwrite",)),
           Param("Encoding"), Param("Append", True), *_CSV, positional=("Path", "Delimiter"), aliases=("epcsv",),
           pipeline="InputObject", should_process=True, run=writes_file(("Path", "LiteralPath"), "CSV rows")),
    _named("Export-Clixml", *_PATH, Param("InputObject"), Param("Depth"), Param("Force", True),
           Param("NoClobber", True, ("NoOverwrite",)), Param("Encoding"), positional=("Path",),
           pipeline="InputObject", should_process=True, run=writes_file(("Path", "LiteralPath"), "serialized objects")),

    # Dates, numbers, paths: unresolved text.
    _named("Get-Date", *_GET_DATE, positional=("Date",), run=computed),
    _named("New-TimeSpan", Param("Start", aliases=("LastWriteTime",)), Param("End"), Param("Days"), Param("Hours"),
           Param("Minutes"), Param("Seconds"), Param("Milliseconds"), Param("Microseconds"),
           positional=("Start", "End"), run=computed),
    _named("Get-TimeZone", Param("Name"), Param("Id"), Param("ListAvailable", True), positional=("Name",),
           run=computed),
    _named("Get-Uptime", Param("Since", True), run=computed),
    _named("Get-Culture", Param("Name"), Param("ListAvailable", True), Param("NoUserOverrides", True),
           positional=("Name",), run=computed),
    _named("Get-Random", Param("Maximum"), Param("Minimum"), Param("InputObject"), Param("Count"),
           Param("SetSeed"), Param("Shuffle", True), positional=("Maximum",), pipeline="InputObject", run=computed),
    _named("New-Guid", run=computed),
    _named("Split-Path", *_PATH, Param("Parent", True), Param("Leaf", True), Param("LeafBase", True),
           Param("Extension", True), Param("Qualifier", True), Param("NoQualifier", True), Param("IsAbsolute", True),
           Param("Resolve", True), Param("Credential"), positional=("Path",), pipeline="Path", run=split_path),
    _named("Get-Verb", Param("Verb"), Param("Group"), positional=("Verb",), run=computed),
    _named("Get-Host", run=computed),
    _named("Get-Error", Param("InputObject"), Param("Newest", aliases=("Last",)), aliases=("gerr",), run=computed),
    _named("Get-PSCallStack", run=computed),
    _named("Set-StrictMode", Param("Version", aliases=("v",)), Param("Off", True), run=quiet),
    _named("Update-TypeData", *(Param(n) for n in ("AppendPath", "PrependPath", "TypeName", "MemberType", "MemberName",
                                                   "Value", "SecondValue", "TypeConverter", "TypeAdapter",
                                                   "SerializationMethod", "TargetTypeForDeserialization",
                                                   "SerializationDepth", "DefaultDisplayProperty",
                                                   "InheritPropertySerializationSet", "StringSerializationSource",
                                                   "DefaultDisplayPropertySet", "DefaultKeyPropertySet",
                                                   "PropertySerializationSet", "TypeData")),
           Param("Force", True), should_process=True, run=quiet),
    _named("Get-TypeData", Param("TypeName"), positional=("TypeName",), run=computed),
    _named("Set-PSReadLineOption", *(Param(n) for n in ("EditMode", "HistorySavePath", "HistorySaveStyle",
                                                        "PredictionSource", "PredictionViewStyle", "Colors",
                                                        "BellStyle", "MaximumHistoryCount", "ContinuationPrompt")),
           Param("HistoryNoDuplicates", True), run=quiet),
    _named("Get-PSReadLineOption", run=computed),
    _named("Wait-Process", Param("Name", aliases=("ProcessName",)), Param("Id"), Param("InputObject"),
           Param("Timeout", aliases=("TimeoutSec",)), Param("Any", True), Param("PassThru", True),
           positional=("Name",), pipeline="InputObject", run=quiet),
    _named("Get-Job", *_JOB, positional=("Id",), aliases=("gjb",), run=computed),
    _named("Wait-Job", *_JOB, Param("Timeout", aliases=("TimeoutSec",)), Param("Any", True),
           positional=("Id",), aliases=("wjb",), pipeline="Job", run=computed),
    _named("Receive-Job", *_JOB, Param("Keep", True), Param("NoRecurse", True), Param("Wait", True),
           Param("AutoRemoveJob", True), Param("WriteEvents", True), Param("WriteJobInResults", True),
           Param("Location"), Param("ComputerName", aliases=("Cn",)), Param("Session"),
           positional=("Job",), aliases=("rcjb",), pipeline="Job", run=computed),
    _named("Remove-Job", *_JOB, positional=("Id",), aliases=("rjb",), pipeline="Job", should_process=True, run=quiet),
    _named("Stop-Job", *_JOB, Param("PassThru", True), positional=("Id",), aliases=("spjb",), pipeline="Job",
           should_process=True, run=quiet),
    _named("Get-Clipboard", Param("Raw", True), Param("Format"), Param("TextFormatType"), aliases=("gcb",),
           run=lambda call: Result(output=Value.opaque(TextKind.ANY, "the clipboard"))),
    _named("Set-Clipboard", Param("Value"), Param("Append", True), Param("PassThru", True), Param("AsOSC52", True),
           positional=("Value",), aliases=("scb",), pipeline="Value", should_process=True, run=quiet),
    _named("Get-Credential", Param("Credential"), Param("Message"), Param("Title"), Param("UserName"),
           positional=("Credential",), run=get_credential),
    _named("Read-Host", Param("Prompt"), Param("AsSecureString", True), Param("MaskInput", True),
           positional=("Prompt",), run=read_host),
    _named("ConvertTo-SecureString", Param("String"), Param("AsPlainText", True), Param("Force", True),
           Param("SecureKey"), Param("Key"), positional=("String",), pipeline="String", run=convert_to_secure_string),
    _named("ConvertFrom-SecureString", Param("SecureString"), Param("AsPlainText", True), Param("SecureKey"),
           Param("Key"), positional=("SecureString",), pipeline="SecureString", run=computed),
    _named("Get-Secret", Param("Name"), Param("Vault"), Param("AsPlainText", True), Param("InputObject"),
           positional=("Name", "Vault"), pipeline="InputObject", run=get_secret),

    _named("Select-String", Param("Pattern"), *_PATH, Param("InputObject"), Param("Include"), Param("Exclude"),
           Param("SimpleMatch", True), Param("CaseSensitive", True), Param("Quiet", True), Param("List", True),
           Param("AllMatches", True), Param("NotMatch", True), Param("Raw", True), Param("NoEmphasis", True),
           Param("Context"), Param("Encoding"), Param("Culture"), positional=("Pattern", "Path"), aliases=("sls",),
           pipeline="InputObject", run=reads_files()),

    # Session and system queries (system.read).
    _query("Get-Alias", "commands", Param("Name"), Param("Definition"), Param("Scope"), Param("Exclude"),
           aliases=("gal",)),
    _query("Get-Help", "commands", Param("Name"), Param("Path"), Param("Category"), Param("Component"),
           Param("Functionality"), Param("Role"), Param("Parameter"), Param("Full", True), Param("Detailed", True),
           Param("Examples", True), Param("Online", True), Param("ShowWindow", True)),
    _query("Get-History", "commands", Param("Id"), Param("Count"), positional=("Id", "Count"),
           aliases=("ghy", "h", "history")),
    _query("Get-Module", "modules", Param("Name"), Param("FullyQualifiedName"), Param("PSEdition"),
           Param("SkipEditionCheck", True), Param("Refresh", True), Param("PSSession"), Param("CimSession"),
           aliases=("gmo",)),
    _query("Get-InstalledModule", "modules", Param("Name"), Param("RequiredVersion"), Param("MinimumVersion"),
           Param("MaximumVersion"), Param("AllVersions", True), Param("AllowPrerelease", True)),
    _query("Get-Package", "installed software", Param("Name"), Param("RequiredVersion"), Param("MinimumVersion"),
           Param("MaximumVersion"), Param("ProviderName", aliases=("Provider",)), Param("AllVersions", True),
           Param("Force", True), Param("ForceBootstrap", True), Param("Scope"), Param("Destination")),
    _query("Get-AppxPackage", "installed software", Param("Name"), Param("Publisher"), Param("User"),
           Param("PackageTypeFilter"), Param("Volume"), Param("AllUsers", True)),
    _query("Get-HotFix", "installed software", Param("Id", aliases=("HFID",)), Param("Description"),
           Param("ComputerName", aliases=("CN", "__Server", "IPAddress")), Param("Credential"), positional=("Id",)),
    _query("Get-PSDrive", "disks", Param("Name"), Param("LiteralName"), Param("PSProvider"), Param("Scope"),
           Param("UseTransaction", True), aliases=("gdr",)),
    _query("Get-PSProvider", "session", Param("PSProvider"), positional=("PSProvider",)),
    _query("Get-ExecutionPolicy", "security policy", Param("Scope"), Param("List", True), positional=("Scope",)),
    _query("Get-Event", "session", Param("SourceIdentifier"), Param("EventIdentifier", aliases=("Id",)),
           positional=("SourceIdentifier",)),
    _query("Get-WmiObject", "system", *_CIM, positional=("ClassName", "Property"),
           aliases=("gwmi",)),
    _query("Get-CimInstance", "system", *_CIM, positional=("ClassName",), aliases=("gcim",)),
    _query("Get-CimClass", "system", *_CIM, Param("MethodName"), Param("PropertyName"), Param("QualifierName"),
           positional=("ClassName", "Namespace")),
    _query("Get-NetIPAddress", "network", Param("IPAddress"), Param("InterfaceIndex", aliases=("ifIndex",)),
           Param("InterfaceAlias", aliases=("ifAlias",)), Param("AddressFamily"), Param("Type"),
           Param("PrefixOrigin"), Param("SuffixOrigin"), Param("AddressState"), Param("PrefixLength"),
           Param("PolicyStore"), Param("IncludeAllCompartments", True), Param("CimSession", aliases=("Session",)),
           Param("ThrottleLimit"), Param("AsJob", True), positional=("IPAddress",)),
    _query("Get-NetAdapter", "network", Param("Name", aliases=("ifAlias", "InterfaceAlias")),
           Param("InterfaceDescription"), Param("InterfaceIndex", aliases=("ifIndex",)), Param("Physical", True),
           Param("IncludeHidden", True), Param("CimSession", aliases=("Session",)), Param("ThrottleLimit"),
           Param("AsJob", True)),
    _query("Get-NetIPConfiguration", "network", Param("InterfaceAlias"), Param("InterfaceIndex"),
           Param("Detailed", True), Param("AllCompartments", True), Param("CompartmentId"), Param("CimSession"),
           positional=("InterfaceAlias",)),
    _query("Get-NetFirewallRule", "network", Param("Name", aliases=("ID",)), Param("DisplayName"), Param("Enabled"),
           Param("Direction"), Param("Action"), Param("PolicyStore"), Param("Group"), Param("DisplayGroup"),
           Param("CimSession")),
    _query("Get-DnsClientServerAddress", "network", Param("InterfaceAlias"), Param("InterfaceIndex"),
           Param("AddressFamily"), Param("CimSession"), positional=("InterfaceAlias",)),
    *(_query(name, "disks", Param("Number"), Param("UniqueId"), Param("FriendlyName"), Param("SerialNumber"),
             Param("DriveLetter"), Param("DiskNumber"), Param("PartitionNumber"), Param("FileSystemLabel"),
             Param("ObjectId"), Param("Path"), Param("CimSession"), positional=())
      for name in ("Get-Disk", "Get-Volume", "Get-Partition", "Get-PhysicalDisk")),
    _query("Get-PnpDevice", "hardware", Param("InstanceId"), Param("Class"), Param("FriendlyName"),
           Param("PresentOnly", True), Param("Status"), Param("CimSession", aliases=("Session",)),
           Param("ThrottleLimit"), Param("AsJob", True), positional=("InstanceId",)),
    _query("Get-WindowsOptionalFeature", "installed software", Param("Online", True), Param("FeatureName"),
           Param("Path"), Param("PackageName"), Param("PackagePath"), Param("LogPath"), Param("LogLevel"),
           Param("ScratchDirectory"), Param("SystemDrive"), Param("WindowsDirectory"), positional=()),
    _query("Get-MpComputerStatus", "security policy", Param("CimSession", aliases=("Session",)),
           Param("ThrottleLimit"), Param("AsJob", True), positional=()),
    _query("Get-LocalUser", "accounts", Param("Name"), Param("SID"), positional=("Name",), aliases=("glu",)),
    _query("Get-LocalGroup", "accounts", Param("Name"), Param("SID"), positional=("Name",), aliases=("glg",)),
    _query("Get-LocalGroupMember", "accounts", Param("Group"), Param("Member"), Param("Name"), Param("SID"),
           positional=("Group", "Member")),
    _query("Get-WinEvent", "event logs", Param("LogName"), Param("ListLog"), Param("ListProvider"),
           Param("ProviderName"), Param("Path"), Param("MaxEvents"), Param("FilterXPath"), Param("FilterXml"),
           Param("FilterHashtable"), Param("Force", True), Param("Oldest", True), Param("ComputerName", aliases=("Cn",)),
           Param("Credential"), positional=("LogName",)),
    _query("Get-EventLog", "event logs", Param("LogName"), Param("Newest"), Param("After"), Param("Before"),
           Param("UserName"), Param("InstanceId"), Param("Index"), Param("EntryType", aliases=("ET",)),
           Param("Source", aliases=("ABO",)), Param("Message", aliases=("MSG",)), Param("AsBaseObject", True),
           Param("List", True), Param("AsString", True), Param("ComputerName", aliases=("Cn",)),
           positional=("LogName", "InstanceId")),
    _query("Get-Counter", "system", Param("Counter"), Param("ListSet"), Param("SampleInterval"), Param("MaxSamples"),
           Param("Continuous", True), Param("ComputerName", aliases=("Cn",)), positional=("Counter",)),
    _query("Get-Acl", "file permissions", *_PATH, Param("InputObject"), Param("Audit", True), Param("Filter"),
           Param("Include"), Param("Exclude"), Param("AllCentralAccessPolicies", True), positional=("Path",)),
    _named("Get-FileHash", *_PATH, Param("InputStream"), Param("Algorithm"), positional=("Path",), pipeline="Path",
           run=reads_files(required=False)),
    _named("Get-AuthenticodeSignature", Param("FilePath", aliases=("Path",)), Param("LiteralPath", aliases=("PSPath",)),
           Param("SourcePathOrExtension"), Param("Content"), positional=("FilePath",), pipeline="FilePath",
           run=reads_files("FilePath", "LiteralPath")),
    _named("Get-Variable", Param("Name"), Param("ValueOnly", True), Param("Include"), Param("Exclude"),
           Param("Scope"), positional=("Name",), aliases=("gv",), run=computed),

    # Files: archives, metadata.
    _named("Expand-Archive", *_PATH, Param("DestinationPath"), Param("Force", True), Param("PassThru", True),
           Param("Encoding"), positional=("Path", "DestinationPath"), should_process=True, run=expand_archive),
    _named("Compress-Archive", *_PATH, Param("DestinationPath"), Param("CompressionLevel"), Param("Update", True),
           Param("Force", True), Param("PassThru", True), positional=("Path", "DestinationPath"),
           should_process=True, run=compress_archive),
    _named("Unblock-File", *_PATH, positional=("Path",), should_process=True, run=unblock_file),

    # Network.
    _named("Test-Connection", Param("TargetName", aliases=("ComputerName", "RemoteAddress", "Cn")), Param("Count"),
           Param("Delay"), Param("BufferSize", aliases=("Size", "Bytes", "BS")), Param("MaxHops", aliases=("Ttl",)),
           Param("TimeoutSeconds"), Param("Source"), Param("IPv4", True), Param("IPv6", True),
           Param("ResolveDestination", True), Param("Ping", True), Param("Repeat", True, ("Continuous",)),
           Param("Quiet", True), Param("Traceroute", True), Param("MtuSize", True, ("MtuSizeDetect",)),
           Param("TcpPort"), Param("DontFragment", True), Param("Detailed", True), Param("AsJob", True),
           Param("Credential"), positional=("TargetName",), pipeline="TargetName", run=network("a host")),
    _named("Test-NetConnection", Param("ComputerName", aliases=("RemoteAddress", "cn")), Param("Port", aliases=("RemotePort",)),
           Param("CommonTCPPort"), Param("TraceRoute", True), Param("Hops"), Param("InformationLevel"),
           Param("DiagnoseRouting", True), Param("ConstrainSourceAddress"), Param("ConstrainInterface"),
           positional=("ComputerName", "Port"), aliases=("tnc",), run=network("internetbeacon.msedge.net")),
    _named("Find-Module", Param("Name"), Param("MinimumVersion"), Param("MaximumVersion"), Param("RequiredVersion"),
           Param("AllVersions", True), Param("IncludeDependencies", True), Param("Filter"), Param("Tag"),
           Param("Includes"), Param("DscResource"), Param("RoleCapability"), Param("Command"), Param("Proxy"),
           Param("ProxyCredential"), Param("Repository"), Param("Credential"), Param("AllowPrerelease", True),
           positional=("Name",), run=network("the PowerShell Gallery")),
    _named("Send-MailMessage", Param("To"), Param("Subject", aliases=("sub",)), Param("Body"), Param("From"),
           Param("Cc"), Param("Bcc"), Param("Attachments", aliases=("PsPath",)), Param("SmtpServer", aliases=("ComputerName",)),
           Param("Port"), Param("UseSsl", True), Param("Credential"), Param("BodyAsHtml", True, ("BAH",)),
           Param("Encoding", aliases=("BE",)), Param("Priority"), Param("ReplyTo"), Param("DeliveryNotificationOption", aliases=("DNO",)),
           positional=("To", "Subject", "Body", "SmtpServer"), run=network("a mail server", upload=True)),

    # Code that is not read here.
    _named("Import-Module", Param("Name"), Param("FullyQualifiedName"), Param("Assembly"), Param("ModuleInfo"),
           Param("Prefix"), Param("Function"), Param("Cmdlet"), Param("Variable"), Param("Alias"),
           Param("Force", True), Param("PassThru", True), Param("AsCustomObject", True), Param("MinimumVersion", aliases=("Version",)),
           Param("MaximumVersion"), Param("RequiredVersion"), Param("ArgumentList", aliases=("Args",)),
           Param("DisableNameChecking", True), Param("NoClobber", True), Param("Scope"), Param("Global", True),
           Param("SkipEditionCheck", True), Param("UseWindowsPowerShell", True), Param("PSSession"),
           Param("CimSession"), positional=("Name",), aliases=("ipmo",), pipeline="Name", run=import_module),
    _named("Invoke-Item", *_PATH, *(Param(n) for n in ("Filter", "Include", "Exclude", "Credential")),
           positional=("Path",), aliases=("ii",), pipeline="Path", should_process=True,
           run=unknown_code("Invoke-Item")),
    _named("Register-ObjectEvent", Param("InputObject"), Param("EventName"), Param("SourceIdentifier"),
           Param("Action"), Param("MessageData"), Param("SupportEvent", True), Param("Forward", True),
           Param("MaxTriggerCount"), positional=("InputObject", "EventName", "SourceIdentifier", "Action"),
           run=unknown_code("Register-ObjectEvent -Action")),
    _named("Unregister-Event", Param("SourceIdentifier"), Param("SubscriptionId", aliases=("Id",)),
           Param("Force", True), positional=("SourceIdentifier",), should_process=True, run=quiet),
)
