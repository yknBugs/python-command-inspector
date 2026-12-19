"""Findings and the report. The JSON keys are the ones v1 produced."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .catalog import CATALOG_VERSION, Level

SCHEMA_VERSION = "2.0"
ANALYZER_VERSION = "2.6.37"


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    level: Level
    type: str
    title: str
    detail: str
    data: dict[str, Any] = field(default_factory=dict)
    evidence: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"rule": self.rule, "level": self.level.name, "type": self.type, "title": self.title,
                "detail": self.detail, "data": self.data, "evidence": list(self.evidence)}


@dataclass(frozen=True, slots=True)
class Report:
    findings: tuple[Finding, ...] = ()
    # Past ``Limits.findings_per_rule``: how many findings of each rule are left out.
    omitted: dict[str, int] = field(default_factory=dict)

    @property
    def level(self) -> Level:
        return max((f.level for f in self.findings), default=Level.NONE)

    @property
    def num_findings(self) -> int:
        return len(self.findings)

    def to_dict(self) -> dict[str, Any]:
        """The versions, the number of findings and the findings; ``level``
        (the highest) only when there is a finding; ``omitted_findings``
        (rule -> how many were left out) only when a rule reached its limit."""
        report: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "analyzer_version": ANALYZER_VERSION,
                                  "rule_catalog_version": CATALOG_VERSION}
        if self.findings:
            report["level"] = self.level.name
        report["num_findings"] = self.num_findings
        if self.omitted:
            report["omitted_findings"] = dict(self.omitted)
        report["findings"] = [f.to_dict() for f in self.findings]
        return report
