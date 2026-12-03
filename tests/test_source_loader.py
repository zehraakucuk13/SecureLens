from __future__ import annotations

import io
import unittest
import zipfile
from unittest.mock import patch

from app.source_loader import SourceValidationError, load_zip


def make_zip(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class SourceLoaderTests(unittest.TestCase):
    def test_supported_sources_are_loaded(self) -> None:
        content = make_zip({"src/main.py": "print('safe')", "src/ui.ts": "const safe = true;", "README.md": "ignored"})
        files = load_zip(content)
        self.assertEqual([file.name for file in files], ["src/main.py", "src/ui.ts"])
        self.assertEqual([file.language for file in files], ["python", "javascript"])

    def test_parent_traversal_is_rejected(self) -> None:
        content = make_zip({"../outside.py": "print('never extracted')"})
        with self.assertRaises(SourceValidationError):
            load_zip(content)

    def test_binary_source_is_rejected(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("binary.py", b"\x00\x01\x02")
        with self.assertRaises(SourceValidationError):
            load_zip(buffer.getvalue())

    def test_unreadable_archive_member_is_reported_as_a_validation_error(self) -> None:
        content = make_zip({"src/main.py": "print('safe')"})
        with patch.object(zipfile.ZipFile, "read", side_effect=zipfile.BadZipFile("Unreadable member")):
            with self.assertRaisesRegex(SourceValidationError, "Unreadable archive member"):
                load_zip(content)


if __name__ == "__main__":
    unittest.main()
