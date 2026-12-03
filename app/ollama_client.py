"""Minimal Ollama client implemented with the Python standard library."""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from typing import Any


class OllamaError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OllamaClient:
    def __init__(self, base_url: str, model: str, timeout: int = 180) -> None:
        url = urllib.parse.urlsplit(base_url)
        if (
            url.scheme not in {"http", "https"}
            or url.hostname not in {"localhost", "127.0.0.1", "::1", "host.docker.internal"}
            or url.port == 0
            or url.username is not None
            or url.path not in {"", "/"}
            or url.query
            or url.fragment
        ):
            raise ValueError("OLLAMA_URL must point directly to a local Ollama server.")

        model = model.strip()
        name = model.rsplit("/", 1)[-1].lower()
        if not name or name.endswith((":cloud", "-cloud")):
            raise ValueError("OLLAMA_MODEL must name a locally installed model.")

        self.base_url = urllib.parse.urlunsplit((url.scheme, url.netloc, "", "", ""))
        self.model = model if ":" in name else f"{model}:latest"
        self.timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def _request(self, path: str, payload: dict[str, Any] | None = None, timeout: int | None = None) -> dict[str, Any]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST" if payload is not None else "GET",
        )
        try:
            with self._opener.open(request, timeout=timeout or self.timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OllamaError(f"Ollama request failed: {exc}") from exc
        if not isinstance(result, dict):
            raise OllamaError("Ollama returned an invalid API response.")
        return result

    def status(self) -> dict[str, Any]:
        try:
            response = self._request("/api/tags", timeout=3)
            entries = response.get("models")
            if not isinstance(entries, list):
                raise OllamaError("Ollama did not return a model list.")
            models = [
                item["name"] for item in entries
                if isinstance(item, dict) and isinstance(item.get("name"), str)
                and not item.get("remote_host") and not item.get("remote_model")
            ]
            return {
                "reachable": True,
                "model": self.model,
                "model_available": self.model in models,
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

    def generate_json(
        self, system: str, prompt: str, num_predict: int = 1200, *, schema: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        response = self._request(
            "/api/generate",
            {
                "model": self.model,
                "system": system,
                "prompt": prompt,
                "stream": False,
                "format": schema if schema is not None else "json",
                "keep_alive": "15m",
                "options": {
                    "temperature": 0 if schema is not None else 0.05,
                    "top_p": 0.85,
                    "num_gpu": 0,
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
