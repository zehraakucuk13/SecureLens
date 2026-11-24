"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent


def _as_bool(value: str, default: bool) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    return default


@dataclass(frozen=True)
class Settings:
    app_name: str = os.getenv("SECURELENS_APP_NAME", "SecureLens")
    app_version: str = os.getenv("SECURELENS_VERSION", "local")
    data_dir: Path = Path(os.getenv("SECURELENS_DATA_DIR", str(BASE_DIR / "data")))
    ollama_url: str = os.getenv("OLLAMA_URL", "http://host.docker.internal:11434").rstrip("/")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:3b")
    ai_enabled: bool = _as_bool(os.getenv("AI_ENABLED", "true"), True)
    max_upload_bytes: int = int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
    max_file_bytes: int = int(os.getenv("MAX_FILE_BYTES", str(2 * 1024 * 1024)))
    max_files: int = int(os.getenv("MAX_FILES", "80"))
    ollama_timeout_seconds: int = int(os.getenv("OLLAMA_TIMEOUT_SECONDS", "600"))

    @property
    def database_path(self) -> Path:
        return self.data_dir / "securelens.db"


settings = Settings()
