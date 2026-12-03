"""Shared domain models for scans and findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
from pathlib import PurePosixPath
from typing import Any


@dataclass(slots=True)
class SourceFile:
    name: str
    language: str
    content: str


def distinguish_source_files(sources: list[SourceFile]) -> list[SourceFile]:
    """Assign unique report paths while preserving the original paths of other files."""
    reserved_names = {source.name for source in sources}
    if len(reserved_names) == len(sources):
        return sources

    distinct: list[SourceFile] = []
    next_suffix: dict[str, int] = {}
    for source in sources:
        name = source.name
        if name not in next_suffix:
            next_suffix[name] = 2
            distinct.append(source)
            continue

        suffix = PurePosixPath(name).suffix
        stem = name.removesuffix(suffix)
        number = next_suffix[name]
        candidate = f"{stem} ({number}){suffix}"
        while candidate in reserved_names:
            number += 1
            candidate = f"{stem} ({number}){suffix}"
        next_suffix[name] = number + 1
        reserved_names.add(candidate)
        distinct.append(replace(source, name=candidate))
    return distinct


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
