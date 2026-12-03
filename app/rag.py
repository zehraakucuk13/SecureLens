"""Small, deterministic offline retrieval engine for secure coding knowledge."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .models import SourceFile


TOKEN_PATTERN = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]+")
IDENTIFIER_BOUNDARY = re.compile(r"[_.-]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def _tokens(value: str) -> list[str]:
    tokens = []
    for match in TOKEN_PATTERN.finditer(value):
        term = match.group().rstrip(".-")
        spellings = [term, *term.split("."), *IDENTIFIER_BOUNDARY.split(term)]
        tokens.extend(dict.fromkeys(part.lower() for part in spellings if len(part) >= 2))
    return tokens


def source_query(sources: list[SourceFile]) -> str:
    if not sources:
        return ""
    # Give each file a share of the budget and sample both ends of large files.
    per_file = min(4000, 16000 // len(sources))
    parts = []
    for source in sources:
        content = source.content
        if len(content) > per_file:
            head = per_file // 2
            content = f"{content[:head]} {content[len(content) - (per_file - head):]}"
        parts.extend((source.language, source.name, content))
    return " ".join(parts)


class KnowledgeBase:
    """Local TF-IDF-style retriever with CWE hints and exact API matches."""

    def __init__(self, path: Path | None = None) -> None:
        if path is not None:
            sources = [path]
        else:
            sources = sorted((Path(__file__).resolve().parent / "knowledge").glob("*.json"))
        self.entries = []
        seen_ids: set[str] = set()
        required = {"id", "title", "keywords", "summary", "detection", "remediation", "reference"}
        for source in sources:
            loaded = json.loads(source.read_text(encoding="utf-8"))
            if not isinstance(loaded, list):
                raise ValueError(f"Knowledge file must contain a JSON list: {source.name}")
            for entry in loaded:
                if not isinstance(entry, dict) or not required.issubset(entry):
                    raise ValueError(f"Invalid knowledge entry in {source.name}")
                entry_id = str(entry["id"]).upper()
                if entry_id in seen_ids:
                    raise ValueError(f"Duplicate knowledge entry: {entry_id}")
                seen_ids.add(entry_id)
                self.entries.append(entry)
        self._documents = [
            Counter(_tokens(" ".join([
                entry["id"], entry["title"], *entry["keywords"], entry["summary"], entry["detection"],
                entry["remediation"], entry.get("owasp", ""), *entry.get("signals", []), entry.get("safe_pattern", ""),
                *entry.get("code_signals", []),
            ])))
            for entry in self.entries
        ]
        self._code_signals = [set(term.lower() for term in entry.get("code_signals", [])) for entry in self.entries]
        document_frequency: Counter[str] = Counter()
        for document in self._documents:
            document_frequency.update(document.keys())
        total = max(len(self._documents), 1)
        self._idf = {term: math.log((total + 1) / (frequency + 1)) + 1 for term, frequency in document_frequency.items()}

    def retrieve(self, query: str, cwe_hints: list[str] | None = None, limit: int = 5) -> list[dict[str, Any]]:
        query_terms = Counter(_tokens(query))
        hints = {hint.upper() for hint in (cwe_hints or [])}
        scores: list[tuple[float, dict[str, Any]]] = []
        for entry, document, code_signals in zip(self.entries, self._documents, self._code_signals, strict=True):
            score = sum(
                min(count, document.get(term, 0), 2) * self._idf.get(term, 1.0)
                for term, count in query_terms.items()
            )
            score += 5.0 * len(code_signals & query_terms.keys())
            if entry["id"].upper() in hints:
                score += 25.0
            if score > 0:
                scores.append((score, entry))
        scores.sort(key=lambda item: (item[1]["id"].upper() not in hints, -item[0], item[1]["id"]))
        if not scores:
            scores = [(0.0, entry) for entry in self.entries[:limit]]
        return [{**entry, "retrieval_score": round(score, 3)} for score, entry in scores[:limit]]

    @property
    def size(self) -> int:
        return len(self.entries)
