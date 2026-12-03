from __future__ import annotations

import unittest

from app.models import SourceFile
from app.scanner import scan_sources


class ScannerTests(unittest.TestCase):
    def test_python_tainted_command_is_critical(self) -> None:
        source = SourceFile(
            "command.py",
            "python",
            "import os\nname = input()\nos.system('printf ' + name)\n",
        )
        findings = scan_sources([source])
        command = next(finding for finding in findings if finding.cwe == "CWE-78")
        self.assertEqual(command.severity, "critical")
        self.assertGreaterEqual(command.confidence, 90)
        self.assertEqual(command.line, 3)
        self.assertEqual(len(command.data_flow), 2)

    def test_python_sql_interpolation_is_detected(self) -> None:
        source = SourceFile(
            "database.py",
            "python",
            "def lookup(cursor, request):\n    user = request.args['user']\n    cursor.execute(f\"SELECT * FROM users WHERE name='{user}'\")\n",
        )
        findings = scan_sources([source])
        self.assertTrue(any(finding.cwe == "CWE-89" and finding.line == 3 for finding in findings))

    def test_javascript_dom_taint_is_detected(self) -> None:
        source = SourceFile(
            "page.js",
            "javascript",
            "const value = location.search;\ndocument.querySelector('#output').innerHTML = value;\n",
        )
        findings = scan_sources([source])
        self.assertTrue(any(finding.cwe == "CWE-79" and finding.severity == "high" for finding in findings))

    def test_hardcoded_placeholder_is_ignored(self) -> None:
        source = SourceFile("config.py", "python", 'api_key = "your_key_placeholder"\n')
        findings = scan_sources([source])
        self.assertFalse(any(finding.cwe == "CWE-798" for finding in findings))

    def test_safe_parameterized_query_has_no_sql_finding(self) -> None:
        source = SourceFile(
            "safe.py",
            "python",
            "def lookup(cursor, user):\n    cursor.execute('SELECT * FROM users WHERE name = ?', (user,))\n",
        )
        findings = scan_sources([source])
        self.assertFalse(any(finding.cwe == "CWE-89" for finding in findings))

    def test_duplicate_paths_keep_distinct_findings_and_preserve_reserved_names(self) -> None:
        sources = [
            SourceFile("src/check.py", "python", "import hashlib\nhashlib.md5(b'example')\n"),
            SourceFile("src/check.py", "python", "import hashlib\nhashlib.sha1(b'example')\n"),
            SourceFile("src/check (2).py", "python", "print('safe')\n"),
        ]
        findings = scan_sources(sources)
        self.assertEqual({(finding.file, finding.line, finding.cwe) for finding in findings}, {
            ("src/check.py", 2, "CWE-327"),
            ("src/check (3).py", 2, "CWE-327"),
        })
        self.assertEqual(len({finding.finding_id for finding in findings}), 2)
        self.assertEqual([source.name for source in sources], ["src/check.py", "src/check.py", "src/check (2).py"])

    def test_python_request_path_to_send_file_is_detected(self) -> None:
        source = SourceFile(
            "download.py",
            "python",
            "from flask import request, send_file\n"
            "def download():\n"
            "    requested_file = request.args.get('file')\n"
            "    return send_file(requested_file)\n",
        )
        findings = scan_sources([source])
        path_finding = next(finding for finding in findings if finding.cwe == "CWE-22")
        self.assertEqual(path_finding.line, 4)
        self.assertEqual(path_finding.severity, "high")
        self.assertIn("send_file", path_finding.data_flow[1])

    def test_javascript_request_path_to_read_file_is_detected(self) -> None:
        source = SourceFile(
            "download.js",
            "javascript",
            "const filename = req.query.file;\nfs.readFile(filename, callback);\n",
        )
        findings = scan_sources([source])
        self.assertTrue(any(finding.cwe == "CWE-22" and finding.line == 2 for finding in findings))


if __name__ == "__main__":
    unittest.main()
