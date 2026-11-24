from __future__ import annotations

import unittest

from app.rag import KnowledgeBase


class KnowledgeBaseTests(unittest.TestCase):
    def test_expanded_corpus_has_forty_entries(self) -> None:
        knowledge = KnowledgeBase()
        self.assertEqual(knowledge.size, 40)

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


if __name__ == "__main__":
    unittest.main()
