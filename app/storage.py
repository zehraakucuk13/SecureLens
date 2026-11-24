"""SQLite persistence for scan metadata and reports."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ScanStore:
    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    progress INTEGER NOT NULL,
                    source_name TEXT NOT NULL,
                    language TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    result_json TEXT,
                    error TEXT
                )
                """
            )
            connection.commit()

    def create(self, scan_id: str, source_name: str, language: str, mode: str) -> None:
        now = _now()
        with self._lock, closing(self._connect()) as connection:
            connection.execute(
                "INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (scan_id, now, now, "queued", "Queued", 2, source_name, language, mode, None, None),
            )
            connection.commit()

    def update(
        self,
        scan_id: str,
        *,
        status: str | None = None,
        stage: str | None = None,
        progress: int | None = None,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        assignments = ["updated_at = ?"]
        values: list[Any] = [_now()]
        for column, value in (("status", status), ("stage", stage), ("progress", progress), ("error", error)):
            if value is not None:
                assignments.append(f"{column} = ?")
                values.append(value)
        if result is not None:
            assignments.append("result_json = ?")
            values.append(json.dumps(result, ensure_ascii=False))
        values.append(scan_id)
        with self._lock, closing(self._connect()) as connection:
            connection.execute(f"UPDATE scans SET {', '.join(assignments)} WHERE id = ?", values)
            connection.commit()

    def get(self, scan_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def list(self, limit: int = 30) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 100))
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (safe_limit,)
            ).fetchall()
        return [self._row_to_dict(row, summary=True) for row in rows]

    @staticmethod
    def _row_to_dict(row: sqlite3.Row, summary: bool = False) -> dict[str, Any]:
        item = dict(row)
        raw_result = item.pop("result_json", None)
        if raw_result:
            result = json.loads(raw_result)
            item["result"] = {
                "summary": result.get("summary", {}),
                "finding_count": len(result.get("findings", [])),
                "ai_status": result.get("ai_status", "unknown"),
            } if summary else result
        else:
            item["result"] = None
        return item
