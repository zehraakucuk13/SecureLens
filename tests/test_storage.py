from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app.storage import ScanStore


class StorageTests(unittest.TestCase):
    def test_scan_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = ScanStore(Path(directory) / "test.db")
            store.create("1234567890abcdef", "demo.py", "python", "standard")
            store.update(
                "1234567890abcdef",
                status="completed",
                stage="Completed",
                progress=100,
                result={"summary": {"risk_score": 18}, "findings": [], "ai_status": "unavailable"},
            )
            scan = store.get("1234567890abcdef")
            self.assertIsNotNone(scan)
            self.assertEqual(scan["status"], "completed")
            self.assertEqual(scan["result"]["summary"]["risk_score"], 18)
            self.assertEqual(len(store.list()), 1)


if __name__ == "__main__":
    unittest.main()
