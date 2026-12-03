from __future__ import annotations

import unittest

from app.models import SourceFile
from app.rag import KnowledgeBase, source_query


class KnowledgeBaseTests(unittest.TestCase):
    def test_expanded_corpus_has_forty_entries(self) -> None:
        knowledge = KnowledgeBase()
        self.assertEqual(knowledge.size, 40)
        for entry in knowledge.entries:
            with self.subTest(cwe=entry["id"]):
                self.assertTrue(entry["signals"])
                self.assertTrue(entry["safe_pattern"])

    def test_exact_cwe_hint_has_priority(self) -> None:
        knowledge = KnowledgeBase()
        entries = knowledge.retrieve("database query", cwe_hints=["CWE-89"], limit=3)
        self.assertEqual(entries[0]["id"], "CWE-89")

    def test_semantic_terms_retrieve_relevant_entry(self) -> None:
        knowledge = KnowledgeBase()
        entries = knowledge.retrieve("untrusted input reaches shell command subprocess")
        self.assertEqual(entries[0]["id"], "CWE-78")

    def test_authorization_language_retrieves_idor(self) -> None:
        knowledge = KnowledgeBase()
        entries = knowledge.retrieve("request object id selects another tenant record without ownership check")
        self.assertEqual(entries[0]["id"], "CWE-639")

    def test_javascript_prototype_terms_are_available(self) -> None:
        knowledge = KnowledgeBase()
        entries = knowledge.retrieve("recursive merge accepts __proto__ from request")
        self.assertEqual(entries[0]["id"], "CWE-1321")

    def test_raw_identifiers_retrieve_relevant_knowledge(self) -> None:
        sources = [
            SourceFile("lookup.ts", "javascript", "const tenantRecord = catalog.findById(recordId);"),
        ]
        entries = KnowledgeBase().retrieve(source_query(sources), limit=3)
        self.assertIn("CWE-639", {entry["id"] for entry in entries})

    def test_sql_api_and_statement_retrieve_sql_injection_without_hints(self) -> None:
        source = SourceFile(
            "lookup.py", "python",
            'def lookup(handle, tag):\n'
            '    return handle.execute("SELECT name FROM tags WHERE tag = ?", (tag,)).fetchone()\n',
        )
        entries = KnowledgeBase().retrieve(source_query([source]))
        self.assertEqual(entries[0]["id"], "CWE-89")

    def test_source_query_samples_large_and_later_files(self) -> None:
        first = "first_marker\n" + (" " * 20000) + "\nlast_marker"
        sources = [SourceFile("first.py", "python", first), SourceFile("second.py", "python", "other_marker")]
        query = source_query(sources)
        self.assertLess(len(query), 4200)
        for marker in ("first_marker", "last_marker", "other_marker"):
            self.assertIn(marker, query)


if __name__ == "__main__":
    unittest.main()
