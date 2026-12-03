from __future__ import annotations

import http.client
import json
import os
import time
import unittest
from contextlib import closing
from urllib.parse import urlencode

from app.models import SourceFile
from app.scanner import scan_sources


RECORD_LOOKUP = '''def get_record(actor, record_id, records):
    """Return a record for an active member of its workspace.

    Actor is authenticated. The caller supplies record_id.
    Records contains entries from all workspaces.
    """
    if not actor.active:
        return None
    record = records.get(record_id)
    if record is None:
        return None
'''
AUTHORIZATION_CWES = {"CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863"}


@unittest.skipUnless(os.getenv("SECURELENS_LIVE_TEST") == "1", "requires running Docker WebUI and local Ollama")
class LiveDeliveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.web_port = int(os.getenv("SECURELENS_TEST_PORT", "8765"))
        self.ollama_port = int(os.getenv("SECURELENS_TEST_OLLAMA_PORT", "11434"))
        self.timeout = int(os.getenv("SECURELENS_TEST_TIMEOUT_SECONDS", "1260"))
        health = json.loads(self.request(self.web_port, "/api/health"))
        self.assertTrue(health["ai_enabled"], "AI is disabled in the running WebUI.")
        self.assertTrue(health["ollama"]["model_available"], health["ollama"])
        self.model = health["ollama"]["model"]
        self.assertGreater(health["rag"]["entries"], 0)

    def request(self, port: int, path: str, form: dict[str, str] | None = None) -> bytes:
        with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as connection:
            if form is None:
                connection.request("GET", path)
            else:
                connection.request("POST", path, urlencode(form), {
                    "Content-Type": "application/x-www-form-urlencoded",
                })
            response = connection.getresponse()
            body = response.read()
            self.assertEqual(response.status, 200 if form is None else 202, (path, body))
        return body

    def scan(self, source: str) -> dict:
        filename = "records.py"
        self.assertEqual(scan_sources([SourceFile(filename, "python", source)]), [])
        started = time.monotonic()
        queued = json.loads(self.request(self.web_port, "/api/scans", {"code": source, "filename": filename}))
        path = f"/api/scans/{queued['scan_id']}"
        while time.monotonic() - started < self.timeout:
            scan = json.loads(self.request(self.web_port, path))
            if scan["status"] in {"completed", "failed"}:
                break
            time.sleep(1)
        else:
            self.fail(f"Scan {queued['scan_id']} exceeded {self.timeout} seconds.")
        self.assertEqual(scan["status"], "completed", scan.get("error"))
        result = scan["result"]
        self.assertEqual(result["ai_status"], "completed", result["ai_detail"])
        self.assertEqual(result["engine"]["model"], self.model)
        models = json.loads(self.request(self.ollama_port, "/api/ps"))["models"]
        loaded = next((item for item in models if item["name"] == self.model), {})
        self.assertEqual(loaded.get("size_vram"), 0, f"Expected {self.model} loaded with zero VRAM: {loaded}")
        print(
            f"\n{queued['scan_id']}: {time.monotonic() - started:.1f}s, "
            f"{self.model}, {loaded['size'] / 1024**2:.0f} MiB reported by Ollama, 0 MiB VRAM",
            flush=True,
        )
        return result

    def test_cpu_detects_object_authorization_gap(self) -> None:
        self.assertIn(b"SecureLens", self.request(self.web_port, "/"))
        self.request(self.web_port, "/assets/app.js")
        source = RECORD_LOOKUP + "    return record\n"
        report = self.scan(source)
        self.assertIn("CWE-639", {entry["id"] for entry in report["knowledge_used"]})
        matching_findings = [
            item for item in report["findings"]
            if item["source"] == "AI Analyst"
            and item["verification"] == "Confirmed"
            and item["cwe"] in AUTHORIZATION_CWES
            and item["file"] == "records.py"
            and 9 <= item["line"] <= 12
        ]
        self.assertTrue(matching_findings, report["findings"])
        for item in matching_findings:
            self.assertIn(item["evidence"], source.splitlines()[item["line"] - 1])

    def test_cpu_review_accepts_workspace_guard(self) -> None:
        source = RECORD_LOOKUP + (
            "    if record.workspace_id != actor.workspace_id:\n"
            "        return None\n"
            "    return record\n"
        )
        report = self.scan(source)
        flagged = [
            item for item in report["findings"]
            if item["cwe"] in AUTHORIZATION_CWES and item["verification"] != "Rejected"
        ]
        self.assertEqual(flagged, [])
