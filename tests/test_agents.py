from __future__ import annotations

import io
import json
import unittest
from unittest.mock import patch

from app.agents import AnalysisPipeline, _ai_finding_id, _bounded_sources
from app.models import SourceFile
from app.ollama_client import OllamaClient
from app.scanner import scan_sources


class AgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pipeline = AnalysisPipeline()
        self.source = SourceFile(
            "lookup.py",
            "python",
            "def lookup(record_id, workspace_id, records):\n"
            "    return records.get(record_id)\n",
        )
        self.candidate = {
            "title": "Missing object authorization",
            "severity": "high",
            "confidence": 80,
            "cwe": "CWE-639",
            "file": self.source.name,
            "line": 2,
            "evidence": "return records.get(record_id)",
        }
        self.stages: list[str] = []

    def run_pipeline(self, *responses: dict, sources: list[SourceFile] | None = None) -> tuple[dict, list]:
        tags = {"models": [{"name": self.pipeline.ollama.model}]}
        generated = [{"response": json.dumps(response)} for response in responses]
        body = [io.BytesIO(json.dumps(response).encode("utf-8")) for response in [tags, *generated]]
        with patch("app.agents.settings") as config, patch.object(
            self.pipeline.ollama._opener, "open", side_effect=body
        ) as http:
            config.ai_enabled = True
            config.app_version = "test"
            selected = [self.source] if sources is None else sources
            result = self.pipeline.run("local-test", selected, "standard", lambda stage, _: self.stages.append(stage))
        return result, [call.args[0] for call in http.call_args_list]

    def test_uses_source_rag_and_preserves_rejected_candidate_without_risk_points(self) -> None:
        finding_id = _ai_finding_id(self.source.name, 2, self.candidate["title"])
        result, requests = self.run_pipeline(
            {"findings": [
                self.candidate,
                {**self.candidate, "line": 1, "title": "Wrong line"},
                {**self.candidate, "line": 999, "title": "Bad line number"},
                {**self.candidate, "evidence": "made-up code", "title": "Unsupported evidence"},
            ]},
            {"verdicts": [{"finding_id": finding_id, "claim_supported": "no", "confidence": 90, "rationale": "Test verdict."}]},
        )
        self.assertEqual(result["ai_status"], "completed")
        self.assertEqual(result["summary"]["risk_score"], 0)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["source"], "AI Analyst")
        self.assertEqual(result["findings"][0]["verification"], "Rejected")
        self.assertIn("CWE-639", {entry["id"] for entry in result["knowledge_used"]})
        self.assertIn("Independent verification", self.stages)
        self.assertTrue(requests[0].full_url.endswith("/api/tags"))
        for request in requests[1:]:
            payload = json.loads(request.data)
            self.assertTrue(request.full_url.endswith("/api/generate"))
            self.assertEqual(payload["options"]["num_gpu"], 0)
            self.assertIn("2:     return records.get(record_id)", payload["prompt"])
            self.assertIn("CWE-639", payload["prompt"])
        self.assertNotEqual(json.loads(requests[1].data)["system"], json.loads(requests[2].data)["system"])

    def test_model_contract_errors_report_partial_analysis(self) -> None:
        for responses in [({},), ({"findings": [self.candidate]}, {"verdicts": []})]:
            with self.subTest(responses=responses):
                result, _ = self.run_pipeline(*responses)
                self.assertEqual(result["ai_status"], "partial")
                self.assertTrue(result["knowledge_used"])

    def test_reviews_documented_scope_when_only_existence_is_checked(self) -> None:
        policy = "Change a project owned by the caller's account."
        self.source = SourceFile(
            "project.py",
            "python",
            f'def label(actor, project_id, projects, title):\n    """{policy}"""\n'
            "    project = projects.get(project_id)\n"
            "    if project is None:\n"
            "        return False\n"
            "    project.title = title\n",
        )
        finding_id = _ai_finding_id(self.source.name, 6, "Missing object-level authorization")
        result, requests = self.run_pipeline(
            {"findings": []},
            {"scope_requirement": "required", "quote": policy},
            {"verdicts": [{"finding_id": finding_id, "claim_supported": "yes", "confidence": 90, "rationale": policy}]},
        )
        finding, = result["findings"]
        self.assertEqual((finding["line"], finding["evidence"], finding["verification"]),
                         (6, "project.title = title", "Confirmed"))
        focused = json.loads(requests[2].data)
        self.assertEqual(focused["format"]["properties"]["quote"]["enum"], [policy])
        self.assertIn("Actual preconditions: project is not None", focused["prompt"])

    def test_leaves_paths_with_additional_guards_to_general_review(self) -> None:
        self.source = SourceFile(
            "project.py",
            "python",
            'def lookup(actor, project_id, projects):\n    """Return a project owned by the caller."""\n'
            "    project = projects.get(project_id)\n"
            "    if project is None:\n"
            "        return None\n"
            "    if project.owner != actor.account:\n"
            "        return None\n"
            "    return project\n",
        )
        result, requests = self.run_pipeline({"findings": []})
        self.assertEqual(result["ai_status"], "completed")
        self.assertFalse(result["findings"])
        self.assertEqual(len(requests), 2)

    def test_independently_verifies_a_path_through_documented_cross_scope_data(self) -> None:
        policy = "Read an invoice owned by the caller's organization."
        self.source = SourceFile(
            "invoice.py",
            "python",
            f'def read_invoice(viewer, code, index):\n    """{policy}\n'
            '    The caller supplies code. The index covers multiple organizations.\n    """\n'
            "    invoice = index.get(code)\n"
            "    return invoice\n",
        )
        result, requests = self.run_pipeline(
            {"findings": []},
            {"scope_requirement": "required", "quote": policy},
        )
        finding, = result["findings"]
        self.assertEqual(finding["verification"], "Confirmed")
        self.assertIn("The index covers multiple organizations.", finding["verification_note"])
        self.assertIn("return invoice", finding["verification_note"])
        self.assertEqual(len(requests), 3)

    def test_bounded_prompt_leaves_room_for_later_source_files(self) -> None:
        long = SourceFile("long.py", "python", "x = 0\n" * 10000)
        rendered, lines = _bounded_sources([long, self.source], 500)
        self.assertLessEqual(len(rendered), 500)
        self.assertEqual(lines[self.source.name][2].strip(), self.candidate["evidence"])

    def test_report_and_both_agents_use_the_same_distinct_paths(self) -> None:
        sources = [
            SourceFile("check.py", "python", "import hashlib\nhashlib.md5(b'example')\n"),
            SourceFile("check.py", "python", "import hashlib\nhashlib.sha1(b'example')\n"),
        ]
        verdicts = [{
            "finding_id": finding.finding_id, "claim_supported": "yes",
            "confidence": 90, "rationale": "Test verdict.",
        } for finding in scan_sources(sources)]
        result, requests = self.run_pipeline({"findings": []}, {"verdicts": verdicts}, sources=sources)
        paths = {entry["name"] for entry in result["files"]}
        self.assertEqual(paths, {"check.py", "check (2).py"})
        self.assertEqual({finding["file"] for finding in result["findings"]}, paths)
        self.assertEqual({finding["verification"] for finding in result["findings"]}, {"Confirmed"})
        for request in requests[1:]:
            prompt = json.loads(request.data)["prompt"]
            self.assertIn('<file name="check.py" language=python>\n1: import hashlib\n2: hashlib.md5', prompt)
            self.assertIn('<file name="check (2).py" language=python>\n1: import hashlib\n2: hashlib.sha1', prompt)


class OllamaClientTests(unittest.TestCase):
    def test_model_must_match_the_installed_tag_and_be_local(self) -> None:
        client = OllamaClient("http://127.0.0.1:11434", "qwen2.5-coder:3b")
        with patch.object(client, "_request", return_value={"models": [
            {"name": "qwen2.5-coder:1.5b"},
            {"name": "qwen2.5-coder:3b", "remote_host": "https://cloud.example"},
        ]}):
            self.assertFalse(client.status()["model_available"])
        with patch.object(client, "_request", return_value={"models": [{"name": "qwen2.5-coder:3b"}]}):
            self.assertTrue(client.status()["model_available"])

    def test_rejects_cloud_endpoints_and_model_tags(self) -> None:
        with self.assertRaises(ValueError):
            OllamaClient("https://inference.example", "qwen2.5-coder:3b")
        with self.assertRaises(ValueError):
            OllamaClient("http://localhost:11434", "example:cloud")


if __name__ == "__main__":
    unittest.main()
