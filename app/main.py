"""FastAPI entry point for the local SecureLens web application."""

from __future__ import annotations

import logging
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .agents import AnalysisPipeline
from .config import BASE_DIR, settings
from .source_loader import SourceValidationError, load_pasted, load_uploaded
from .storage import ScanStore


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("securelens")

settings.data_dir.mkdir(parents=True, exist_ok=True)
store = ScanStore(settings.database_path)
pipeline = AnalysisPipeline()
executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="securelens-scan")
MAX_REQUEST_BODY_BYTES = settings.max_upload_bytes + 512 * 1024

app = FastAPI(
    title="SecureLens API",
    version=settings.app_version,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    max_body_size=MAX_REQUEST_BODY_BYTES,
    form_limits={"max_files": settings.max_files, "max_part_size": settings.max_file_bytes},
)

STATIC_DIR = BASE_DIR / "app" / "static"
app.mount("/assets", StaticFiles(directory=STATIC_DIR), name="assets")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    if request.method == "POST":
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_REQUEST_BODY_BYTES:
                    return JSONResponse({"detail": "Request exceeds the configured upload limit."}, status_code=413)
            except ValueError:
                return JSONResponse({"detail": "Invalid Content-Length header."}, status_code=400)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> dict:
    ollama = pipeline.ollama.status() if settings.ai_enabled else {
        "reachable": False, "model": pipeline.ollama.model, "model_available": False, "installed_models": []
    }
    return {
        "status": "ready",
        "app": settings.app_name,
        "version": settings.app_version,
        "offline_mode": True,
        "ai_enabled": settings.ai_enabled,
        "ollama": ollama,
        "rag": {"ready": True, "entries": pipeline.knowledge.size, "engine": "Local TF-IDF retrieval"},
        "storage": {"ready": settings.database_path.exists(), "path": "Local SQLite database"},
        "supported_languages": ["Python", "JavaScript", "TypeScript"],
    }


@app.post("/api/scans", status_code=202)
async def create_scan(
    code: str = Form(default=""),
    filename: str = Form(default="snippet.py"),
    language: str = Form(default="auto"),
    mode: str = Form(default="standard"),
    files: list[UploadFile] | None = File(default=None),
) -> dict:
    if mode not in {"standard", "deep"}:
        raise HTTPException(status_code=400, detail="Analysis mode must be standard or deep.")
    sources = []
    total_bytes = 0
    expanded_bytes = 0
    try:
        if files:
            for upload in files:
                content = await upload.read(settings.max_upload_bytes + 1)
                total_bytes += len(content)
                if total_bytes > settings.max_upload_bytes:
                    raise SourceValidationError("Combined uploads exceed the configured limit.")
                loaded = load_uploaded(upload.filename or "source.txt", content, language)
                expanded_bytes += sum(len(source.content.encode("utf-8")) for source in loaded)
                if expanded_bytes > settings.max_upload_bytes:
                    raise SourceValidationError("Combined source text exceeds the configured limit.")
                sources.extend(loaded)
        if code.strip():
            if expanded_bytes + len(code.encode("utf-8")) > settings.max_upload_bytes:
                raise SourceValidationError("Combined source text exceeds the configured limit.")
            sources.extend(load_pasted(code, filename, language))
    except SourceValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not sources:
        raise HTTPException(status_code=400, detail="Add source code or upload a supported file.")
    if len(sources) > settings.max_files:
        raise HTTPException(status_code=400, detail=f"A scan can contain at most {settings.max_files} source files.")

    scan_id = uuid.uuid4().hex[:16]
    source_name = sources[0].name if len(sources) == 1 else f"{len(sources)} source files"
    detected_languages = sorted({source.language for source in sources})
    store.create(scan_id, source_name, ", ".join(detected_languages), mode)
    executor.submit(_process_scan, scan_id, sources, mode)
    return {"scan_id": scan_id, "status": "queued"}


def _process_scan(scan_id: str, sources, mode: str) -> None:
    def progress(stage: str, percent: int) -> None:
        store.update(scan_id, status="running", stage=stage, progress=percent)

    try:
        result = pipeline.run(scan_id, sources, mode, progress)
        store.update(scan_id, status="completed", stage="Completed", progress=100, result=result)
    except Exception as exc:  # Defensive boundary: the UI receives a safe message; details remain local.
        logger.exception("Scan %s failed", scan_id)
        store.update(scan_id, status="failed", stage="Failed", progress=100, error=f"Analysis failed: {type(exc).__name__}")


@app.get("/api/scans")
def list_scans(limit: int = 30) -> dict:
    return {"scans": store.list(limit)}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str) -> dict:
    if not re_full_scan_id(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found.")
    scan = store.get(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


def re_full_scan_id(value: str) -> bool:
    return len(value) == 16 and all(character in "0123456789abcdef" for character in value)


@app.get("/api/config")
def public_config() -> dict:
    return {
        "app_name": settings.app_name,
        "version": settings.app_version,
        "model": pipeline.ollama.model,
        "max_upload_mb": settings.max_upload_bytes // (1024 * 1024),
        "supported_extensions": [".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".zip"],
    }


@app.get("/{path:path}")
def spa_fallback(path: str) -> FileResponse:
    if path.startswith("api/"):
        raise HTTPException(status_code=404, detail="API route not found.")
    return FileResponse(STATIC_DIR / "index.html")
