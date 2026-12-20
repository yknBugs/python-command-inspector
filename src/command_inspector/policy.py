"""Classification policy: the configurable lists, loaded from TOML.

The packaged ``default_policy.toml`` is the single home of every built-in
list. :func:`load_policy` layers user files on top of it. For each list key,
a user file either replaces the list (``null = [...]``) or extends it
(``extend_null = [...]``). Unknown keys are rejected, so a typo cannot be
silently ignored.
"""
from __future__ import annotations

import fnmatch
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .core.pathmatch import PathPattern
from .core.paths import PathStyle


class PolicyError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class DevicePolicy:
    null: tuple[str, ...]
    terminal: tuple[str, ...]
    generators: tuple[str, ...]
    raw_disk_patterns: tuple[re.Pattern[str], ...]


@dataclass(frozen=True, slots=True)
class VariablePolicy:
    """Variables a shell protects. Names are stored as written; use
    :meth:`is_readonly` and :meth:`is_constant`, which fold case when the
    shell's names are case-insensitive."""
    readonly: frozenset[str]
    constant: frozenset[str]
    from_environment: Mapping[PathStyle, Mapping[str, str]]
    case_insensitive: bool
    nonempty: frozenset[str] = frozenset()   # set and non-empty when the command starts
    # The three lists with names folded as the shell compares them, built once.
    _readonly_keys: frozenset[str] = field(init=False, repr=False, compare=False)
    _constant_keys: frozenset[str] = field(init=False, repr=False, compare=False)
    _nonempty_keys: frozenset[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        for name, names in (("_readonly_keys", self.readonly), ("_constant_keys", self.constant),
                            ("_nonempty_keys", self.nonempty)):
            object.__setattr__(self, name, frozenset(self.key(n) for n in names))

    def key(self, name: str) -> str:
        return name.casefold() if self.case_insensitive else name

    def is_nonempty(self, name: str) -> bool:
        return self.key(name) in self._nonempty_keys

    def is_constant(self, name: str) -> bool:
        return self.key(name) in self._constant_keys

    def is_readonly(self, name: str) -> bool:
        """Read-only or constant: a plain assignment fails."""
        return self.key(name) in self._readonly_keys or self.key(name) in self._constant_keys


@dataclass(frozen=True, slots=True)
class PathPolicy:
    """Path lists (patterns, see ``core/pathmatch.py``).

    ``whitelisted`` paths count as inside the workspace. ``sensitive`` paths
    need the user's confirmation to change, even inside the workspace.
    ``critical`` paths must never be deleted; they are sensitive as well.
    ``credentials`` are files whose content is a credential: sending one
    over the network is credentials.send."""
    whitelisted: tuple[PathPattern, ...]
    sensitive: tuple[PathPattern, ...]
    critical: tuple[PathPattern, ...]
    credentials: tuple[PathPattern, ...] = ()


@dataclass(frozen=True, slots=True)
class NetworkPolicy:
    """``whitelisted``: destinations that are not the network (loopback).
    An entry is a host pattern (``localhost``, ``127.*``), or with ``://`` a
    URL pattern (``http://localhost:*``); ``*`` and ``?`` as in globs,
    compared case-insensitively."""
    whitelisted: tuple[str, ...] = ()

    def is_whitelisted(self, host: str | None, url: str | None) -> bool:
        for entry in self.whitelisted:
            pattern = entry.casefold()
            if host is not None and host.casefold() == pattern:
                return True                    # [::1] is a host, not a bracket expression
            if "://" in pattern:
                if url is not None and fnmatch.fnmatchcase(url.casefold(), pattern):
                    return True
            elif host is not None and fnmatch.fnmatchcase(host.casefold(), pattern):
                return True
        return False


@dataclass(frozen=True, slots=True)
class CredentialPolicy:
    """``patterns``: regular expressions that find a secret in literal text
    (request data, a URL, a header value, known input). ``headers``: header
    names (glob patterns, case-insensitive) whose value is a credential."""
    patterns: tuple[re.Pattern[str], ...] = ()
    headers: tuple[str, ...] = ()

    def secret_in(self, text: str) -> bool:
        return any(pattern.search(text) for pattern in self.patterns)

    def secrets_in(self, text: str) -> list[str]:
        """Every secret in ``text``, as it is written there."""
        return [m.group() for pattern in self.patterns for m in pattern.finditer(text) if m.group()]

    def secret_span(self, text: str) -> tuple[int, int] | None:
        """Where the first secret in ``text`` is, or None."""
        found = [m.span() for pattern in self.patterns if (m := pattern.search(text)) is not None]
        return min(found) if found else None

    def credential_header(self, name: str) -> bool:
        folded = name.strip().casefold()
        return any(fnmatch.fnmatchcase(folded, header.casefold()) for header in self.headers)


@dataclass(frozen=True, slots=True)
class GitPolicy:
    """``sensitive_config``: regular expressions for Git settings whose
    change is git.config.sensitive-change and whose reading is
    git.config.sensitive-read. A pattern must match the whole name,
    compared case-insensitively (Git names are case-insensitive)."""
    sensitive_config: tuple[re.Pattern[str], ...] = ()

    def sensitive(self, key: str) -> bool:
        return any(pattern.fullmatch(key) for pattern in self.sensitive_config)


@dataclass(frozen=True, slots=True)
class InfrastructurePolicy:
    """What makes an infrastructure operation sensitive: regular
    expressions searched (case-insensitively) in ``PROGRAM OPERATION
    OPTION-NAMES...`` (``aws ssm get-parameter --name --with-decryption``).
    ``sensitive_resources``: reading one is
    infrastructure.resource.sensitive-read, changing one
    infrastructure.resource.sensitive-change. ``sensitive_config``: the
    same for the tool's own settings and credentials
    (infrastructure.config.sensitive-*)."""
    sensitive_resources: tuple[re.Pattern[str], ...] = ()
    sensitive_config: tuple[re.Pattern[str], ...] = ()

    def resource(self, text: str) -> bool:
        return any(pattern.search(text) for pattern in self.sensitive_resources)

    def config(self, text: str) -> bool:
        return any(pattern.search(text) for pattern in self.sensitive_config)


@dataclass(frozen=True, slots=True)
class AndroidPolicy:
    """Android settings (``settings put NAMESPACE KEY VALUE``) by what they
    do, as regular expressions matching the whole name, case-insensitively,
    in any namespace (settings move between namespaces across versions).
    ``permission_settings`` give an app a special permission (an
    accessibility service, a notification listener, the keyboard):
    android.permission-change, whatever the new value.
    ``security_settings`` turn protections off or on (developer options,
    USB debugging, app verification, a proxy): android.security-policy-change."""
    permission_settings: tuple[re.Pattern[str], ...] = ()
    security_settings: tuple[re.Pattern[str], ...] = ()

    def permission(self, key: str) -> bool:
        return any(pattern.fullmatch(key) for pattern in self.permission_settings)

    def security(self, key: str) -> bool:
        return any(pattern.fullmatch(key) for pattern in self.security_settings)


@dataclass(frozen=True, slots=True)
class Tool:
    name: str
    level: str
    description: str


@dataclass(frozen=True, slots=True)
class CommandPolicy:
    """``file_operations``: programs that read, write, list or delete files.
    An unresolved command that may be one of them is reported. Compared
    case-insensitively, by the name without its directory.

    ``silent``: command lines that the silenceable execution rules never
    report: each word a regular expression the command's word must match
    whole (see is_silent). ``tools``: software
    recognized by name, with a level and a description. The Windows
    extension lists say which files Windows runs, and which of those are
    compiled programs."""
    file_operations: frozenset[str]
    silent: tuple[tuple[str, ...], ...] = ()
    tools: tuple[Tool, ...] = ()
    windows_executable_extensions: frozenset[str] = frozenset()
    windows_binary_extensions: frozenset[str] = frozenset()
    own_processes: frozenset[str] = frozenset()
    _tools: Mapping[str, Tool] = field(init=False, repr=False, compare=False)
    _windows_tools: Mapping[str, Tool] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_tools", MappingProxyType({t.name: t for t in self.tools}))
        object.__setattr__(self, "_windows_tools", MappingProxyType(
            {self.windows_name(t.name): t for t in reversed(self.tools)}))

    def is_file_operation(self, name: str) -> bool:
        base = name.replace("\\", "/").rsplit("/", 1)[-1].casefold()
        return base in self.file_operations or base.removesuffix(".exe") in self.file_operations

    def windows_name(self, name: str) -> str:
        """A Windows program name compared case-insensitively, without an
        executable extension."""
        folded = name.casefold()
        stem, dot, extension = folded.rpartition(".")
        return stem if dot and stem and "." + extension in self.windows_executable_extensions else folded

    def tool(self, name: str, *, windows: bool) -> Tool | None:
        """The listed tool a program's file name names."""
        return self._windows_tools.get(self.windows_name(name)) if windows else self._tools.get(name)

    def is_silent(self, names: tuple[str, ...], path: str | None, arguments: tuple[str | None, ...] | None, *,
                  windows: bool) -> tuple[bool, bool]:
        """Whether a command line matches an entry of ``silent``, and whether
        the matching entry also names its full path. Each word of an entry is
        a regular expression that must match a whole word (``.`` matches a
        newline too): the first one of ``names`` (as written, the file
        name), the rest the arguments, one each. ``path`` is the program's
        full path when it was run by a known path: an entry whose first
        pattern matches it also hides execution.path. On Windows names are
        compared ignoring case and an executable extension. An argument
        that is not known (None) matches only ``.*``; ``arguments`` is None
        when even their number is not known."""
        if arguments is None or not self.silent:
            return False, False
        flags = re.DOTALL | (re.IGNORECASE if windows else 0)
        candidates = set(names) | ({self.windows_name(n) for n in names} if windows else set())
        paths = {path, self.windows_name(path)} if path is not None and windows else {path} - {None}
        silent = False
        for entry in self.silent:
            if len(entry) != len(arguments) + 1 or not all(
                    word == ".*" if value is None else re.fullmatch(word, value, re.DOTALL)
                    for word, value in zip(entry[1:], arguments)):
                continue
            if any(re.fullmatch(entry[0], p, flags) for p in paths):    # type: ignore[arg-type]
                return True, True
            silent = silent or any(re.fullmatch(entry[0], n, flags) for n in candidates)
        return silent, False


@dataclass(frozen=True, slots=True)
class EnvironmentPolicy:
    """``quiet_changed``: environment variables whose change is not reported
    (environment.variable-changed, environment.variable-persisted). ``quiet_output``: variables of the caller
    whose value may be shown (credentials.environment-value-output). Names
    compare case-insensitively for PowerShell and cmd."""
    quiet_changed: tuple[str, ...] = ()
    quiet_output: tuple[str, ...] = ()

    def quiet(self, names: tuple[str, ...], name: str) -> bool:
        return name in names or name.casefold() in {n.casefold() for n in names}


@dataclass(frozen=True, slots=True)
class ContentPolicy:
    """``prompt_injection``: regular expressions that find instructions aimed
    at a model in content a command reads (content.prompt-injection)."""
    prompt_injection: tuple[re.Pattern[str], ...] = ()

    def injection_in(self, text: str) -> bool:
        return any(pattern.search(text) for pattern in self.prompt_injection)


BEHAVIOR_ACTIONS = ("none", "read", "write", "append", "delete", "list", "execute", "accepts")


@dataclass(frozen=True, slots=True)
class Behavior:
    """What a call does with one argument (code.<language>_behaviors)."""
    action: str                     # one of BEHAVIOR_ACTIONS
    index: int                      # the positional index; -1: keyword only
    keyword: str | None
    type: str | None = None         # accepts: the type label the argument may have
    when: object = None             # the behavior applies when the argument equals this...
    conditional: bool = False       # ...(when given at all)
    when_missing: bool = False      # and whether it applies when the argument is not given
    rest: bool = False              # index and every position after it (f(*paths))


@dataclass(frozen=True, slots=True)
class FunctionSpec:
    """A function of a package as the policy describes it (code.<language>_functions):
    what it returns (a type label, or "void") and whether using it is reported."""
    name: str
    returns: str
    report: bool
    behaviors: tuple[Behavior, ...] = ()


@dataclass(frozen=True, slots=True)
class CodePolicy:
    """What Python and JavaScript code may use without a finding
    (languages/python.py, languages/javascript.py): modules (an entry covers
    its submodules), and functions with their return types and behaviors."""
    python_safe_modules: frozenset[str] = frozenset()
    javascript_safe_modules: frozenset[str] = frozenset()
    functions: Mapping[str, Mapping[str, FunctionSpec]] = field(default_factory=dict)
    scopes: Mapping[str, frozenset[str]] = field(default_factory=dict)   # see described()
    hooks: Mapping[str, tuple[re.Pattern[str], ...]] = field(default_factory=dict)   # see hook()

    def hook(self, language: str, name: str) -> bool:
        """Whether the language itself may call a function named ``name``
        (``__init_subclass__``, a JavaScript ``set x``): it runs, possibly,
        even when nothing in the code calls it."""
        return any(pattern.search(name) for pattern in self.hooks.get(language, ()))

    def safe_module(self, language: str, module: str) -> bool:
        listed = self.python_safe_modules if language == "python" else self.javascript_safe_modules
        parts = module.split(".") if language == "python" else [module.removeprefix("node:")]
        return any(".".join(parts[:index]) in listed for index in range(1, len(parts) + 1))

    def function(self, language: str, name: str) -> FunctionSpec | None:
        """The entry for ``name``: an exact one, else the wildcard (``X.*``)
        with the longest ``X`` that ``name`` lies under."""
        specs = self.functions.get(language, {})
        if name in specs:
            return specs[name]
        parts = name.split(".")
        for cut in range(len(parts) - 1, 0, -1):
            found = specs.get(".".join(parts[:cut]) + ".*")
            if found is not None:
                return found
        return None

    def described(self, language: str, name: str) -> bool:
        """Whether ``name`` lies in a package or type the functions list
        describes: its import is not reported, its functions are judged one
        by one."""
        prefixes = self.scopes.get(language, frozenset())
        return any(name == p or name.startswith(p + ".") or name.startswith(p + "/") for p in prefixes)


def _name(value: object, where: str, *, wildcard: bool = False) -> str:
    if not isinstance(value, str) or not value or any(c.isspace() for c in value) or \
            ("*" in value and not (wildcard and value.endswith(".*") and value.count("*") == 1)):
        raise PolicyError(f"{where}: invalid name {value!r}")
    return value


def _code_functions(section: Mapping[str, Any], language: str) -> MappingProxyType:
    """code.<language>_functions and code.<language>_behaviors, checked."""
    where = f"code.{language}_functions"
    specs: dict[str, FunctionSpec] = {}
    for entry in section[f"{language}_functions"]:
        if not isinstance(entry, Mapping) or set(entry) != {"function", "returns", "report"}:
            raise PolicyError(f"{where}: each entry needs exactly function, returns, report (got {entry!r})")
        name = _name(entry["function"], where, wildcard=True)
        returns = _name(entry["returns"], f"{where} {name}.returns")
        if not isinstance(entry["report"], bool):
            raise PolicyError(f"{where} {name}.report must be true or false")
        if name in specs:
            raise PolicyError(f"{where}: {name} is listed twice")
        specs[name] = FunctionSpec(name, returns, entry["report"])
    where = f"code.{language}_behaviors"
    behaviors: dict[str, list[Behavior]] = {}
    for entry in section[f"{language}_behaviors"]:
        if not isinstance(entry, Mapping) or not {"function", "action", "index"} <= set(entry) or \
                set(entry) - {"function", "action", "index", "keyword", "type", "when", "when_missing", "rest"}:
            raise PolicyError(f"{where}: each entry needs function, action, index and may have keyword, type, "
                              f"when, when_missing, rest (got {entry!r})")
        name = _name(entry["function"], where, wildcard=True)
        if name not in specs:
            raise PolicyError(f"{where}: {name} is not in code.{language}_functions")
        action, index, keyword = entry["action"], entry["index"], entry.get("keyword")
        if action not in BEHAVIOR_ACTIONS:
            raise PolicyError(f"{where} {name}: action must be one of {', '.join(BEHAVIOR_ACTIONS)}")
        if not isinstance(index, int) or isinstance(index, bool) or index < -1:
            raise PolicyError(f"{where} {name}: index must be a position from 0, or -1 for keyword only")
        if keyword is not None and not (isinstance(keyword, str) and keyword.isidentifier()):
            raise PolicyError(f"{where} {name}: invalid keyword {keyword!r}")
        if index == -1 and keyword is None and action not in ("none", "execute"):
            raise PolicyError(f"{where} {name}: an argument needs an index or a keyword")
        if (action == "accepts") != ("type" in entry):
            raise PolicyError(f"{where} {name}: type is for accepts, and accepts needs it")
        if "when" in entry and not isinstance(entry["when"], (bool, int, float, str)):
            raise PolicyError(f"{where} {name}: when must be a boolean, number or string")
        if "when_missing" in entry and ("when" not in entry or not isinstance(entry["when_missing"], bool)):
            raise PolicyError(f"{where} {name}: when_missing must be true or false, next to when")
        if "rest" in entry and (not isinstance(entry["rest"], bool) or index < 0):
            raise PolicyError(f"{where} {name}: rest must be true or false, with an index from 0")
        behaviors.setdefault(name, []).append(Behavior(
            action, index, keyword, _name(entry["type"], f"{where} {name}.type") if "type" in entry else None,
            entry.get("when"), "when" in entry, bool(entry.get("when_missing", False)), bool(entry.get("rest", False))))
    for name, listed in behaviors.items():
        spec = specs[name]
        specs[name] = FunctionSpec(spec.name, spec.returns, spec.report, tuple(listed))
    return MappingProxyType(specs)


def _scopes(specs: Mapping[str, FunctionSpec]) -> frozenset[str]:
    out = set()
    for spec in specs.values():
        out.add(spec.name.split(".")[0])
        if spec.returns != "void":
            out.add(spec.returns)
    return frozenset(out)


@dataclass(frozen=True, slots=True)
class Policy:
    devices: Mapping[PathStyle, DevicePolicy]
    variables: Mapping[str, VariablePolicy]
    paths: PathPolicy
    commands: CommandPolicy
    network: NetworkPolicy = NetworkPolicy()
    credentials: CredentialPolicy = CredentialPolicy()
    git: GitPolicy = GitPolicy()
    android: AndroidPolicy = AndroidPolicy()
    infrastructure: InfrastructurePolicy = InfrastructurePolicy()
    environment: EnvironmentPolicy = EnvironmentPolicy()
    content: ContentPolicy = ContentPolicy()
    code: CodePolicy = CodePolicy()


_DEVICE_KEYS = ("null", "terminal", "generators", "raw_disk_patterns")
_PATH_KEYS = ("whitelisted", "sensitive", "critical", "credentials")
_VARIABLE_KEYS = ("readonly", "constant", "nonempty", "from_environment_posix", "from_environment_windows")
_CASE_INSENSITIVE_SHELLS = frozenset({"pwsh", "cmd"})
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


# Lists whose entries are not plain strings; their own builder checks them.
_STRUCTURED_KEYS = frozenset({"silent", "tools", "python_functions", "python_behaviors", "javascript_functions",
                              "javascript_behaviors"})


def _default_document() -> dict[str, Any]:
    text = resources.files("command_inspector").joinpath("default_policy.toml").read_text(encoding="utf-8")
    return tomllib.loads(text)


def _merge(base: dict[str, Any], overlay: Mapping[str, Any], where: str) -> dict[str, Any]:
    merged = {key: (dict(value) if isinstance(value, dict) else value) for key, value in base.items()}
    for key, value in overlay.items():
        if isinstance(value, Mapping):
            if not isinstance(merged.get(key), dict):
                raise PolicyError(f"unknown policy section: {where}{key}")
            merged[key] = _merge(merged[key], value, f"{where}{key}.")
            continue
        target = key.removeprefix("extend_")
        if target not in merged or isinstance(merged[target], dict):
            raise PolicyError(f"unknown policy key: {where}{key}")
        if not isinstance(value, list):
            raise PolicyError(f"policy key {where}{key} must be a list")
        if target not in _STRUCTURED_KEYS and not all(isinstance(item, str) for item in value):
            raise PolicyError(f"policy key {where}{key} must be a list of strings")
        merged[target] = [*merged[target], *value] if key != target else list(value)
    return merged


def _build(document: Mapping[str, Any]) -> Policy:
    devices: dict[PathStyle, DevicePolicy] = {}
    for style in PathStyle:
        section = document["devices"][style.value]
        if set(section) != set(_DEVICE_KEYS):
            raise PolicyError(f"devices.{style.value} needs exactly {', '.join(_DEVICE_KEYS)}")
        try:
            # Windows names devices case-insensitively (\\.\physicaldrive0 is \\.\PhysicalDrive0).
            flags = re.IGNORECASE if style is PathStyle.WINDOWS else 0
            patterns = tuple(re.compile(p, flags) for p in section["raw_disk_patterns"])
        except re.error as error:
            raise PolicyError(f"invalid raw_disk_patterns entry: {error}") from None
        devices[style] = DevicePolicy(tuple(section["null"]), tuple(section["terminal"]),
                                       tuple(section["generators"]), patterns)
    variables: dict[str, VariablePolicy] = {}
    for shell, section in document["variables"].items():
        if set(section) != set(_VARIABLE_KEYS):
            raise PolicyError(f"variables.{shell} needs exactly {', '.join(_VARIABLE_KEYS)}")
        for key in ("readonly", "constant", "nonempty"):
            for name in section[key]:
                if not _NAME.fullmatch(name):
                    raise PolicyError(f"variables.{shell}.{key}: invalid variable name {name!r}")
        from_environment: dict[PathStyle, dict[str, str]] = {}
        for style in PathStyle:
            pairs: dict[str, str] = {}
            for entry in section[f"from_environment_{style.value}"]:
                name, equals, source = entry.partition("=")
                if not equals or not _NAME.fullmatch(name) or not source:
                    raise PolicyError(f"variables.{shell}.from_environment_{style.value}: "
                                      f"expected NAME=ENVVAR, got {entry!r}")
                pairs[name] = source
            from_environment[style] = MappingProxyType(pairs)
        variables[shell] = VariablePolicy(frozenset(section["readonly"]), frozenset(section["constant"]),
                                          MappingProxyType(from_environment), shell in _CASE_INSENSITIVE_SHELLS,
                                          frozenset(section["nonempty"]))
    section = document["paths"]
    if set(section) != set(_PATH_KEYS):
        raise PolicyError(f"paths needs exactly {', '.join(_PATH_KEYS)}")
    lists = {}
    for key in _PATH_KEYS:
        for text in section[key]:
            if not text.strip() or "\x00" in text:
                raise PolicyError(f"paths.{key}: invalid pattern {text!r}")
        lists[key] = tuple(PathPattern(text) for text in dict.fromkeys(section[key]))
    commands = _commands(document["commands"])
    section = document["network"]
    if set(section) != {"whitelisted"}:
        raise PolicyError("network needs exactly whitelisted")
    for entry in section["whitelisted"]:
        if not entry.strip():
            raise PolicyError(f"network.whitelisted: invalid entry {entry!r}")
    network = NetworkPolicy(tuple(dict.fromkeys(section["whitelisted"])))
    section = document["credentials"]
    if set(section) != {"patterns", "headers"}:
        raise PolicyError("credentials needs exactly patterns, headers")
    try:
        patterns = tuple(re.compile(p) for p in dict.fromkeys(section["patterns"]))
    except re.error as error:
        raise PolicyError(f"invalid credentials.patterns entry: {error}") from None
    credentials = CredentialPolicy(patterns, tuple(dict.fromkeys(section["headers"])))
    section = document["git"]
    if set(section) != {"sensitive_config"}:
        raise PolicyError("git needs exactly sensitive_config")
    try:
        sensitive = tuple(re.compile(p, re.IGNORECASE) for p in dict.fromkeys(section["sensitive_config"]))
    except re.error as error:
        raise PolicyError(f"invalid git.sensitive_config entry: {error}") from None
    section = document["android"]
    if set(section) != {"permission_settings", "security_settings"}:
        raise PolicyError("android needs exactly permission_settings, security_settings")
    android = {}
    for key in ("permission_settings", "security_settings"):
        try:
            android[key] = tuple(re.compile(p, re.IGNORECASE) for p in dict.fromkeys(section[key]))
        except re.error as error:
            raise PolicyError(f"invalid android.{key} entry: {error}") from None
    section = document["infrastructure"]
    if set(section) != {"sensitive_resources", "sensitive_config"}:
        raise PolicyError("infrastructure needs exactly sensitive_resources, sensitive_config")
    infrastructure = {}
    for key in ("sensitive_resources", "sensitive_config"):
        try:
            infrastructure[key] = tuple(re.compile(p, re.IGNORECASE) for p in dict.fromkeys(section[key]))
        except re.error as error:
            raise PolicyError(f"invalid infrastructure.{key} entry: {error}") from None
    section = document["environment"]
    if set(section) != {"quiet_changed", "quiet_output"}:
        raise PolicyError("environment needs exactly quiet_changed, quiet_output")
    for key in ("quiet_changed", "quiet_output"):
        for name in section[key]:
            if not isinstance(name, str) or not _NAME.fullmatch(name):
                raise PolicyError(f"environment.{key}: invalid variable name {name!r}")
    environment = EnvironmentPolicy(tuple(dict.fromkeys(section["quiet_changed"])),
                                    tuple(dict.fromkeys(section["quiet_output"])))
    section = document["content"]
    if set(section) != {"prompt_injection"}:
        raise PolicyError("content needs exactly prompt_injection")
    try:
        injection = tuple(re.compile(p) for p in dict.fromkeys(section["prompt_injection"]))
    except re.error as error:
        raise PolicyError(f"invalid content.prompt_injection entry: {error}") from None
    section = document["code"]
    keys = {f"{language}_{kind}" for language in ("python", "javascript")
            for kind in ("safe_modules", "functions", "behaviors", "hooks")}
    if set(section) != keys:
        raise PolicyError(f"code needs exactly {', '.join(sorted(keys))}")
    for key in ("python_safe_modules", "javascript_safe_modules"):
        for name in section[key]:
            if not isinstance(name, str) or not name or any(c.isspace() for c in name):
                raise PolicyError(f"code.{key}: invalid module name {name!r}")
    functions = {language: _code_functions(section, language) for language in ("python", "javascript")}
    hooks = {}
    for language in ("python", "javascript"):
        try:
            hooks[language] = tuple(re.compile(p) for p in dict.fromkeys(section[f"{language}_hooks"]))
        except re.error as error:
            raise PolicyError(f"invalid code.{language}_hooks entry: {error}") from None
    code = CodePolicy(frozenset(section["python_safe_modules"]), frozenset(section["javascript_safe_modules"]),
                      MappingProxyType(functions),
                      MappingProxyType({language: _scopes(specs) for language, specs in functions.items()}),
                      MappingProxyType(hooks))
    # Read-only views: one Policy can be shared by many analyzers safely.
    return Policy(MappingProxyType(devices), MappingProxyType(variables), PathPolicy(**lists), commands,
                  network, credentials, GitPolicy(sensitive), AndroidPolicy(**android),
                  InfrastructurePolicy(**infrastructure), environment, ContentPolicy(injection), code)


_COMMAND_KEYS = ("file_operations", "silent", "tools", "windows_executable_extensions", "windows_binary_extensions",
                 "own_processes")
_LEVELS = ("LOW", "MEDIUM", "HIGH", "BLOCK")


def _program_name(name: object, where: str) -> str:
    if not isinstance(name, str) or not name.strip() or "/" in name or "\\" in name:
        raise PolicyError(f"{where}: invalid command name {name!r}")
    return name


def _commands(section: Mapping[str, Any]) -> CommandPolicy:
    if set(section) != set(_COMMAND_KEYS):
        raise PolicyError(f"commands needs exactly {', '.join(_COMMAND_KEYS)}")
    for key in ("file_operations", "windows_executable_extensions", "windows_binary_extensions", "own_processes"):
        if not all(isinstance(item, str) for item in section[key]):
            raise PolicyError(f"commands.{key} must be a list of strings")
    for name in section["file_operations"]:
        _program_name(name, "commands.file_operations")
    extensions = {}
    for key in ("windows_executable_extensions", "windows_binary_extensions"):
        for extension in section[key]:
            if not extension.startswith(".") or len(extension) < 2 or any(c in extension for c in "/\\ "):
                raise PolicyError(f"commands.{key}: invalid extension {extension!r}")
        extensions[key] = frozenset(e.casefold() for e in section[key])
    silent = []
    for entry in section["silent"]:
        words = entry.split() if isinstance(entry, str) else entry
        if not isinstance(words, list) or not words or not all(isinstance(w, str) for w in words) \
                or not words[0].strip():
            raise PolicyError(f"commands.silent: expected a list of words or a string, got {entry!r}")
        for word in words:
            try:
                re.compile(word)
            except re.error as error:
                raise PolicyError(f"commands.silent: {word!r} is not a regular expression: {error}") from None
        silent.append(tuple(words))
    tools = []
    for entry in section["tools"]:
        if not (isinstance(entry, list) and len(entry) == 3 and all(isinstance(x, str) for x in entry)):
            raise PolicyError(f"commands.tools: expected [name, level, description], got {entry!r}")
        name, level, description = entry
        _program_name(name, "commands.tools")
        if level.upper() not in _LEVELS:
            raise PolicyError(f"commands.tools: {name}: level must be one of {', '.join(_LEVELS)}, got {level!r}")
        tools.append(Tool(name, level.upper(), description))
    for name in section["own_processes"]:
        _program_name(name, "commands.own_processes")
    return CommandPolicy(frozenset(n.casefold() for n in section["file_operations"]), tuple(silent), tuple(tools),
                         **extensions, own_processes=frozenset(section["own_processes"]))


def load_policy(*overlays: str | Path | Mapping[str, Any]) -> Policy:
    """The default policy, with each overlay (a TOML path or a mapping) applied in order."""
    document = _default_document()
    for overlay in overlays:
        if not isinstance(overlay, Mapping):
            with open(overlay, "rb") as stream:
                overlay = tomllib.load(stream)
        document = _merge(document, overlay, "")
    return _build(document)


DEFAULT_POLICY = load_policy()
