"""Shared domain models for scans and findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class SourceFile:
    name: str
    language: str
    content: str


@dataclass(slots=True)
class Finding:
    finding_id: str
    rule_id: str
    title: str
    severity: str
    confidence: int
    cwe: str
    file: str
    line: int
    column: int
    evidence: str
    explanation: str
    remediation: str
    source: str = "Static Analysis"
    data_flow: list[str] = field(default_factory=list)
    verification: str = "Not requested"
    verification_note: str = ""
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda item: (SEVERITY_ORDER.get(item.severity, 9), item.file, item.line))
