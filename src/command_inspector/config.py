"""Analyzer configuration: limits, enabled rules and the classification policy.

Everything tunable is here or in the policy file; nothing is read from the
environment or discovered on disk.
"""
from __future__ import annotations

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .core.limits import Limits
from .languages.names import accepted, canonical_language
from .policy import DEFAULT_POLICY, Policy, load_policy


class ConfigurationError(ValueError):
    pass


SHELLS = frozenset({"bash", "pwsh", "cmd"})


@dataclass(frozen=True)
class AnalyzerConfig:
    shell: str = "bash"
    limits: Limits = field(default_factory=Limits)
    policy: Policy = DEFAULT_POLICY
    # Rule IDs not to report. "file.*" disables a family, "file.delete.*" a group.
    disabled_rules: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        # The default shell, by any name it goes by ("powershell" is pwsh, "sh" bash).
        shell = canonical_language(self.shell)
        if shell not in SHELLS:
            raise ConfigurationError(f"unsupported shell: {self.shell!r} (one of {accepted(shells=True)})")
        object.__setattr__(self, "shell", shell)
        if not isinstance(self.disabled_rules, tuple) or not all(isinstance(r, str) for r in self.disabled_rules):
            raise ConfigurationError("disabled_rules must be a tuple of strings")
        from .rules.catalog import unknown_rule_patterns
        unknown = unknown_rule_patterns(self.disabled_rules)
        if unknown:
            raise ConfigurationError(f"unknown rules: {', '.join(unknown)}")

    def rule_enabled(self, rule: str) -> bool:
        return not any(rule == entry or entry.endswith(".*") and rule.startswith(entry[:-1])
                       for entry in self.disabled_rules)

    @classmethod
    def from_mapping(cls, mapping: Mapping[str, Any], *, base: Path | None = None) -> AnalyzerConfig:
        if not isinstance(mapping, Mapping):
            raise ConfigurationError("the configuration must be a table")
        unknown = set(mapping) - {"shell", "limits", "rules", "policy"}
        if unknown:
            raise ConfigurationError(f"unknown configuration keys: {', '.join(sorted(map(str, unknown)))}")
        limits_setting = mapping.get("limits", {})
        if not isinstance(limits_setting, Mapping):
            raise ConfigurationError("limits must be a table")
        try:
            limits = Limits.from_mapping(dict(limits_setting))
        except (TypeError, ValueError) as error:
            raise ConfigurationError(str(error)) from None
        rules = mapping.get("rules", {})
        if not isinstance(rules, Mapping):
            raise ConfigurationError("rules must be a table")
        if set(rules) - {"disabled"}:
            raise ConfigurationError("unknown rules keys")
        disabled = rules.get("disabled", ())
        # A list of rule ids; one string would be read letter by letter.
        if isinstance(disabled, (str, bytes)) or not isinstance(disabled, (list, tuple)):
            raise ConfigurationError("rules.disabled must be a list of rule ids")
        if not isinstance(mapping.get("shell", "bash"), str):
            raise ConfigurationError("shell must be a string")
        policy_setting = mapping.get("policy")
        overlays: list[Any] = []
        if isinstance(policy_setting, str):
            overlays.append(base / policy_setting if base is not None else policy_setting)
        elif isinstance(policy_setting, Mapping):
            overlays.append(policy_setting)
        elif policy_setting is not None:
            raise ConfigurationError("policy must be a file path or a table")
        return cls(shell=mapping.get("shell", "bash"), limits=limits,
                   disabled_rules=tuple(disabled),
                   policy=load_policy(*overlays) if overlays else DEFAULT_POLICY)


def load_config(path: str | Path) -> AnalyzerConfig:
    path = Path(path)
    with open(path, "rb") as stream:
        return AnalyzerConfig.from_mapping(tomllib.load(stream), base=path.parent)
