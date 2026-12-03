"""Safe source upload handling. Uploaded programs are read, never executed."""

from __future__ import annotations

import io
import re
import zipfile
import zlib
from pathlib import PurePosixPath

from .config import settings
from .models import SourceFile


ALLOWED_SUFFIXES = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
}


class SourceValidationError(ValueError):
    pass


def language_for_name(name: str, fallback: str = "auto") -> str:
    normalized = name.lower()
    for suffix, language in ALLOWED_SUFFIXES.items():
        if normalized.endswith(suffix):
            return language
    if fallback in {"python", "javascript"}:
        return fallback
    raise SourceValidationError(f"Unsupported source type: {name}")


def _safe_name(name: str) -> str:
    candidate = name.replace("\\", "/")
    path = PurePosixPath(candidate)
    if path.is_absolute() or ".." in path.parts or re.match(r"^[a-zA-Z]:", candidate):
        raise SourceValidationError("Archive contains an unsafe path.")
    clean = "/".join(part for part in path.parts if part not in {"", "."})
    if not clean:
        raise SourceValidationError("Source file has an empty name.")
    return clean[:240]


def _decode(content: bytes, name: str) -> str:
    if b"\x00" in content:
        raise SourceValidationError(f"Binary content is not accepted: {name}")
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        return content.decode("utf-8", errors="replace")


def load_plain_file(name: str, content: bytes, language: str = "auto") -> list[SourceFile]:
    if len(content) > settings.max_file_bytes:
        raise SourceValidationError(f"File exceeds the {settings.max_file_bytes // 1024} KB limit: {name}")
    safe_name = _safe_name(name)
    return [SourceFile(safe_name, language_for_name(safe_name, language), _decode(content, safe_name))]


def load_zip(content: bytes) -> list[SourceFile]:
    if len(content) > settings.max_upload_bytes:
        raise SourceValidationError("Archive exceeds the upload limit.")
    files: list[SourceFile] = []
    total_size = 0
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
    except zipfile.BadZipFile as exc:
        raise SourceValidationError("Invalid ZIP archive.") from exc

    with archive:
        members = [member for member in archive.infolist() if not member.is_dir()]
        if len(members) > settings.max_files:
            raise SourceValidationError(f"Archive contains more than {settings.max_files} files.")
        for member in members:
            if member.flag_bits & 0x1:
                raise SourceValidationError("Encrypted archives are not accepted.")
            safe_name = _safe_name(member.filename)
            try:
                language = language_for_name(safe_name)
            except SourceValidationError:
                continue
            if member.file_size > settings.max_file_bytes:
                raise SourceValidationError(f"Archived file exceeds the size limit: {safe_name}")
            total_size += member.file_size
            if total_size > settings.max_upload_bytes:
                raise SourceValidationError("Expanded archive exceeds the total size limit.")
            if member.compress_size > 0 and member.file_size / member.compress_size > 150:
                raise SourceValidationError("Archive expansion ratio is unsafe.")
            try:
                data = archive.read(member)
            except (zipfile.BadZipFile, NotImplementedError, EOFError, zlib.error) as exc:
                raise SourceValidationError(f"Unreadable archive member: {safe_name}") from exc
            files.append(SourceFile(safe_name, language, _decode(data, safe_name)))
    if not files:
        raise SourceValidationError("The archive contains no supported Python or JavaScript files.")
    return files


def load_uploaded(name: str, content: bytes, language: str = "auto") -> list[SourceFile]:
    if name.lower().endswith(".zip"):
        return load_zip(content)
    return load_plain_file(name, content, language)


def load_pasted(code: str, name: str, language: str) -> list[SourceFile]:
    encoded = code.encode("utf-8")
    if not code.strip():
        raise SourceValidationError("Source code is empty.")
    if language not in {"python", "javascript"}:
        language = language_for_name(name)
    return load_plain_file(name, encoded, language)
