"""Build a self-contained RAG delivery ZIP from the current project files."""

from pathlib import Path
from tempfile import NamedTemporaryFile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    members = {
        "HOW_TO_IMPLEMENT.md": ROOT / "docs/HOW_TO_IMPLEMENT.md",
        "LICENSE": ROOT / "LICENSE",
        "rag_demo.py": ROOT / "rag_demo.py",
    }
    sources = [ROOT / "app" / name for name in ("__init__.py", "models.py", "ollama_client.py", "rag.py")]
    sources.extend(sorted((ROOT / "app/knowledge").glob("*.json")))
    members.update({path.relative_to(ROOT).as_posix(): path for path in sources})

    with NamedTemporaryFile(dir=ROOT, prefix=".rag-", suffix=".zip", delete=False) as temp_file:
        temporary = Path(temp_file.name)
    destination = ROOT / "rag.zip"
    try:
        with ZipFile(temporary, "w") as archive:
            for name, source in sorted(members.items()):
                archive.writestr(ZipInfo(name), source.read_bytes(), compress_type=ZIP_DEFLATED)
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)

    print(f"Built {destination.name} with {len(members)} files.")


if __name__ == "__main__":
    main()
