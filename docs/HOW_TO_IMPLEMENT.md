# SecureLens RAG setup and runnable example

After extracting `rag.zip`, this guide, the MIT license, `rag_demo.py`, `app/rag.py`, and the 40 CWE records under `app/knowledge/` are available in the same directory. The example requires Python 3.10 or later and does not require installing Python packages.

The Docker version of SecureLens uses local TF-IDF-style retrieval. It converts the application source and any static findings into a query, then adds detection guidance and safe implementation details from the most relevant CWE records to the local Ollama prompt. This guide also includes an example that converts the same knowledge base into dense vectors with Ollama.

## Windows with local Ollama

Open PowerShell in the directory containing `rag.zip` and extract the archive. The first command runs only the local RAG retrieval example.

```powershell
Expand-Archive -LiteralPath .\rag.zip -DestinationPath .\securelens-rag-demo
Set-Location .\securelens-rag-demo
python -B .\rag_demo.py
```

While Ollama is running, verify that `qwen2.5-coder:3b` appears in the output of `ollama list`. If the service is stopped, start it in a separate terminal with `ollama serve`. To send the retrieval result to the local model, run the following commands in the terminal where you extracted the archive.

```powershell
ollama list
python -B .\rag_demo.py --ask
ollama ps
```

By default, the example uses `http://127.0.0.1:11434` and the `qwen2.5-coder:3b` model. If Ollama uses a different port on the same machine, provide the address with `--ollama-url`. The model request uses the CPU through `num_gpu=0`.

## Ubuntu WSL

Prepare Python 3.10 or later and Linux Ollama inside the same Ubuntu WSL distribution. Copy `rag.zip` to a working directory in Ubuntu. If the archive is stored on Windows, access it through its path under `/mnt/c/`. Extract the archive and run the RAG retrieval example from the Ubuntu terminal.

```bash
python3 -m zipfile -e rag.zip securelens-rag-demo
cd securelens-rag-demo
python3 -B rag_demo.py
```

If Ollama is stopped, start the local service in a separate Ubuntu terminal.

```bash
OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 ollama serve
```

In the Ubuntu terminal where you extracted the archive, verify the model tag and run the example.

```bash
ollama list
python3 -B rag_demo.py --ask
ollama ps
```

Both processes run in the same Ubuntu distribution and communicate through `127.0.0.1`. The same RAG package and client code can therefore be used on Windows and Ubuntu.

## Preparing models for offline use

Before evaluation, Ollama and the `qwen2.5-coder:3b` model cache must be ready on the target machine. Preload the model on a preparation machine that has internet access.

```text
ollama pull qwen2.5-coder:3b
```

To transfer the model to another machine, copy the `blobs` and `manifests` directories from the Ollama model directory together. Before starting Ollama on the target machine, set `OLLAMA_MODELS` to the directory that contains both folders. Verify the model tag with `ollama list`, then run the scan offline.

## Example result and project integration

`rag_demo.py` inspects a short Python source sample containing a parameterized SQL query as text. Local retrieval returns `CWE-89 SQL Injection` as the first record. With `--ask`, the model selects the applicable CWE record and returns its parameter-binding recommendation in the `recommended_guard` field.

In your own code, keep the archive's `app/knowledge/` directory beside `app/rag.py` under the same `app/` directory. Retrieve the most relevant records from source text as follows.

```python
from app.rag import KnowledgeBase, source_query
from rag_demo import SOURCE

knowledge = KnowledgeBase()
entries = knowledge.retrieve(source_query([SOURCE]), limit=3)
print([entry["id"] for entry in entries])
```

Add each record's `id`, `detection`, and `safe_pattern` fields to the model prompt together with the source text. The `ask()` function in `rag_demo.py` passes this context to the existing `OllamaClient.generate_json()` call. In the complete project, `app/agents.py` supplies the same records to the Analyst and Verifier agents.

To run the WebUI with the prepared SecureLens Docker image, open `start.bat` from the project root. Paste the sample source from `rag_demo.py` into **New Scan** at `http://127.0.0.1:8765`. The report's knowledge section displays the local CWE records used during the scan. The default connection from Docker to host Ollama is `http://host.docker.internal:11434`.

## Ollama vector embedding example

Cache a small embedding model on the preparation machine.

```text
ollama pull all-minilm
```

Before evaluation, verify that `ollama list` shows both the embedding model and the `qwen2.5-coder:3b` response model.

Run vector retrieval from the extracted archive with the following command. On Windows, use `python` instead of `python3`.

```bash
python3 -B rag_demo.py --embed-model all-minilm --ask
```

The example sends the source query and CWE records to Ollama's local `/api/embed` endpoint. It selects the top three records by cosine similarity between the query vector and the record vectors. The `--ask` option adds these records as context for the response model. Embedding retrieval is demonstrated by the optional `--embed-model` mode; the WebUI starts with its built-in local TF-IDF retrieval.

## Rebuilding the package

Run the following command from the GitHub repository root. It places the current knowledge records, retrieval code, this guide, the runnable example, and the license into `rag.zip` at the repository root.

```text
python scripts/build_rag_zip.py
```
