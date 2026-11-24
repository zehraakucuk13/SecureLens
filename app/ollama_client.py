"""Minimal Ollama client implemented with the Python standard library."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any


class OllamaError(RuntimeError):
    pass


class OllamaClient:
    def __init__(self, base_url: str, model: str, timeout: int = 180) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    def _request(self, path: str, payload: dict[str, Any] | None = None, timeout: int | None = None) -> Any:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST" if payload is not None else "GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout or self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise OllamaError(f"Ollama request failed: {exc}") from exc

    def status(self) -> dict[str, Any]:
        try:
            response = self._request("/api/tags", timeout=3)
            models = [item.get("name", "") for item in response.get("models", [])]
            base_name = self.model.split(":", 1)[0]
            available = self.model in models or any(name.split(":", 1)[0] == base_name for name in models)
            return {
                "reachable": True,
                "model": self.model,
                "model_available": available,
                "installed_models": models,
            }
        except OllamaError as exc:
            return {
                "reachable": False,
                "model": self.model,
                "model_available": False,
                "installed_models": [],
                "detail": str(exc),
            }

    def generate_json(self, system: str, prompt: str, num_predict: int = 1200) -> dict[str, Any]:
        response = self._request(
            "/api/generate",
            {
                "model": self.model,
                "system": system,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "keep_alive": "15m",
                "options": {
                    "temperature": 0.05,
                    "top_p": 0.85,
                    "num_ctx": 8192,
                    "num_predict": num_predict,
                },
            },
        )
        raw = response.get("response", "")
        if not isinstance(raw, str):
            raise OllamaError("Ollama returned an invalid response.")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            match = re.search(r"\{.*\}", raw, flags=re.DOTALL)
            if not match:
                raise OllamaError("Ollama did not return JSON.")
            try:
                parsed = json.loads(match.group(0))
            except json.JSONDecodeError as exc:
                raise OllamaError("Ollama returned malformed JSON.") from exc
        if not isinstance(parsed, dict):
            raise OllamaError("Ollama JSON root must be an object.")
        return parsed
