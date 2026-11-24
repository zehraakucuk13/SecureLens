"""Small, deterministic offline retrieval engine for secure coding knowledge."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any


TOKEN_PATTERN = re.compile(r"[a-zA-Z0-9_.-]{2,}")


def _tokens(value: str) -> list[str]:
    return [token.lower() for token in TOKEN_PATTERN.findall(value)]


class KnowledgeBase:
    """Local TF-IDF-style retriever with an exact CWE boost."""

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
            _tokens(" ".join([
                entry["id"], entry["title"], *entry["keywords"], entry["summary"], entry["detection"],
                entry["remediation"], entry.get("owasp", ""), *entry.get("signals", []), entry.get("safe_pattern", ""),
            ]))
            for entry in self.entries
        ]
        document_frequency: Counter[str] = Counter()
        for document in self._documents:
            document_frequency.update(set(document))
        total = max(len(self._documents), 1)
        self._idf = {term: math.log((total + 1) / (frequency + 1)) + 1 for term, frequency in document_frequency.items()}

    def retrieve(self, query: str, cwe_hints: list[str] | None = None, limit: int = 5) -> list[dict[str, Any]]:
        query_terms = Counter(_tokens(query))
        hints = {hint.upper() for hint in (cwe_hints or [])}
        scores: list[tuple[float, dict[str, Any]]] = []
        for entry, document in zip(self.entries, self._documents, strict=True):
            document_terms = Counter(document)
            score = sum(
                min(count, document_terms.get(term, 0)) * self._idf.get(term, 1.0)
                for term, count in query_terms.items()
            )
            if entry["id"].upper() in hints:
                score += 25.0
            if score > 0:
                scores.append((score, entry))
        scores.sort(key=lambda item: (-item[0], item[1]["id"]))
        if not scores:
            scores = [(0.0, entry) for entry in self.entries[:limit]]
        return [{**entry, "retrieval_score": round(score, 3)} for score, entry in scores[:limit]]

    @property
    def size(self) -> int:
        return len(self.entries)
