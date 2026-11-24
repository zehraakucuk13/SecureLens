# SecureLens

**SecureLens is an offline agentic AI system for source-code vulnerability detection.** It combines deterministic static analysis, lightweight source-to-sink tracking, a curated local security RAG, and two independent Ollama agents. The entire runtime is designed for a CPU-only local machine.

SecureLens supports Python, JavaScript, and TypeScript source. Uploaded programs are treated as untrusted text and are never executed.

## What the project delivers

- a modern local WebUI with no CDN, cloud API, analytics, or external assets;
- Python AST analysis and JavaScript/TypeScript data-flow heuristics;
- local rules for command injection, SQL injection, code injection, XSS, unsafe deserialization, hard-coded credentials, weak cryptography, TLS misconfiguration, and debug exposure;
- a curated local CWE knowledge base with deterministic retrieval;
- an Ollama **Analyst Agent** that looks beyond fixed signatures;
- an independent Ollama **Verifier Agent** that challenges each candidate finding;
- file, line, severity, confidence, CWE, evidence, data-flow, impact, and remediation output;
- local scan history without source-code retention;
- Markdown and JSON report export;
- bounded ZIP uploads and a restricted, non-root Docker runtime;
- one-time setup and one-click Windows startup scripts.

## Architecture

```text
Browser on localhost
        |
        v
SecureLens WebUI + API (restricted Docker container)
        |
        +-- Static Engine
        |     +-- Python AST and taint tracking
        |     +-- JavaScript/TypeScript bounded data-flow rules
        |     +-- Language-independent security rules
        |
        +-- Local RAG
        |     +-- Curated CWE records
        |     +-- TF-IDF-style retrieval with CWE boosting
        |
        +-- Analyst Agent ------+
        |                       | local requests only
        +-- Verifier Agent -----+--> Ollama / Qwen2.5-Coder 3B
        |
        +-- SQLite report history
```

The agents are logical roles that use the same small local model with different system instructions. This keeps memory requirements practical while preserving an agentic review and verification workflow.

## Hardware and software requirements

Recommended minimum:

- Windows 10 or Windows 11;
- 8 GB RAM;
- 4 CPU cores;
- approximately 6 GB of free disk space for Docker images and the Ollama model;
- Docker Desktop;
- Ollama;
- internet access **only during the first setup** to download the base container and model.

No GPU is required. A GPU can accelerate inference but is not part of the project requirements.

## First-time setup on Windows

### 1. Install the two local runtimes

Install and start:

1. [Docker Desktop](https://www.docker.com/products/docker-desktop/)
2. [Ollama for Windows](https://ollama.com/download/windows)

The project does not silently install system software or change firewall and antivirus settings.

### 2. Run the setup script

Open PowerShell in the project directory:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\setup.ps1
```

The script performs these transparent actions:

1. verifies that Docker Desktop is running;
2. verifies that Ollama is installed;
3. starts Ollama locally when necessary;
4. downloads `qwen2.5-coder:3b` when it is missing;
5. creates `.env` from `.env.example`;
6. builds the SecureLens Docker image.

The model download and Docker build are the only setup steps that need internet access.

## One-click start

After setup, double-click:

```text
start.bat
```

Alternatively, use PowerShell:

```powershell
.\start.ps1
```

SecureLens opens at [http://localhost:8765](http://localhost:8765).

To start without opening a browser:

```powershell
.\start.ps1 -NoBrowser
```

To stop the application:

```powershell
.\stop.ps1
```

## Offline operation

After the initial image and model downloads, SecureLens can run without internet access. The normal runtime uses:

- the local browser;
- the local Docker container;
- the local SQLite volume;
- the local Ollama service at `host.docker.internal:11434`;
- the bundled local knowledge base.

No commercial model, remote API, hosted vector database, telemetry service, or external JavaScript package is used at runtime.

For an offline assessment machine, prepare Docker and Ollama while online, run `setup.ps1`, disconnect the machine from the internet, and then run `start.bat`.

## Manual installation and start

The scripts are conveniences; every operation can be inspected and run manually:

```powershell
ollama pull qwen2.5-coder:3b
Copy-Item .env.example .env
docker compose build
docker compose up --detach
```

Open `http://localhost:8765`. Stop with:

```powershell
docker compose down
```

## Using SecureLens

1. Open **New Scan**.
2. Paste a source snippet or upload supported source files or a ZIP project.
3. Select **Standard** or **Deep review**.
4. Select **Run security scan**.
5. Follow the live Static Analysis, Local Knowledge Retrieval, AI Analyst, Verification, and Report Generation stages.
6. Review evidence, data flow, confidence, verifier status, and remediation for each finding.
7. Export the report as Markdown or JSON when required.

Supported extensions:

```text
.py .js .jsx .mjs .cjs .ts .tsx .zip
```

Default limits are 2 MB per source file, 10 MB total upload, and 80 source files per scan.

## Standard and deep modes

**Standard** is appropriate for normal CPU-only demonstrations. It runs the complete agentic pipeline with a bounded source context.

**Deep review** sends more source context and retrieved knowledge to the local agents. It may improve review coverage but takes longer and consumes more CPU and memory.

## RAG design

The bundled RAG is intentionally transparent and fully offline. The `app/knowledge/` corpus contains 40 structured records aligned with the 2025 CWE Top 25 and OWASP Top 10 risk areas, with additional Python and JavaScript secure-coding cases. Each record includes:

- CWE identifier and title;
- detection concepts and keywords;
- a concise security explanation;
- specific remediation guidance;
- code-review signals and a concise safe implementation pattern;
- the canonical CWE reference URL for report attribution.

At scan time, SecureLens builds a lexical relevance score from the source languages, deterministic findings, evidence, and CWE hints. Exact CWE matches receive an explicit boost. The top records become grounded context for the Analyst and Verifier agents.

This approach avoids a second embedding model and reduces CPU and RAM consumption. Adding curated entries extends the RAG without retraining the LLM.

## Agent responsibilities

### Static Engine

Generates reproducible findings and source-to-sink traces. It does not depend on an LLM.

### Analyst Agent

Reviews the code, deterministic findings, and retrieved security knowledge. It can identify evidence-based issues not covered by fixed signatures. Its JSON output is schema-checked, file-checked, line-bounded, confidence-bounded, and deduplicated.

### Verifier Agent

Independently checks each candidate against the source and local knowledge. It returns **Confirmed**, **Uncertain**, or **Rejected** with a rationale. A verifier response does not silently delete deterministic evidence; the UI preserves the finding and exposes the verdict for human review.

## Safe handling of untrusted code

SecureLens does not run uploaded programs. Specifically, it does not:

- import uploaded Python modules;
- invoke Node.js on uploaded JavaScript;
- install dependencies from an uploaded project;
- run compilers, package scripts, tests, shells, or build tools;
- extract ZIP content to the filesystem;
- mount host project folders into the container.

ZIP files are read in memory. SecureLens rejects parent paths, absolute paths, encrypted members, binary source, excessive member counts, oversized members, excessive total expansion, and suspicious compression ratios.

The container runs as a non-root user with a read-only root filesystem, all Linux capabilities removed, `no-new-privileges`, CPU/RAM/process limits, a small temporary filesystem, and a dedicated Docker bridge network. Only the named report-data volume is writable. The application has no URL-fetching feature; its only designed outbound request is to the configured local Ollama endpoint.

See [SECURITY.md](SECURITY.md) for the complete boundary and limitations.

## Configuration

Copy `.env.example` to `.env` and edit only when necessary:

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECURELENS_PORT` | `8765` | Local browser port |
| `OLLAMA_URL` | `http://host.docker.internal:11434` | Local Ollama endpoint visible to Docker |
| `OLLAMA_MODEL` | `qwen2.5-coder:3b` | Local coding model |
| `AI_ENABLED` | `true` | Enable Analyst and Verifier agents |
| `MAX_UPLOAD_BYTES` | `10485760` | Total request source limit |
| `MAX_FILE_BYTES` | `2097152` | Individual source limit |
| `MAX_FILES` | `80` | Maximum source count |
| `OLLAMA_TIMEOUT_SECONDS` | `600` | Per-agent local inference timeout for CPU inference |

If the assessment laptop has very limited memory, use a smaller Ollama model:

```powershell
ollama pull qwen2.5-coder:1.5b
```

Then set:

```dotenv
OLLAMA_MODEL=qwen2.5-coder:1.5b
```

The recommended assessed configuration remains `qwen2.5-coder:3b` because it provides a better balance between reasoning and CPU requirements.

## Tests

The core tests use only the Python standard library:

```powershell
python -m unittest discover -s tests -v
```

The test suite covers:

- Python tainted command execution;
- Python dynamic SQL construction;
- JavaScript DOM injection data flow;
- false-positive suppression for placeholder secrets;
- safe parameterized queries;
- safe ZIP loading and archive path rejection;
- binary source rejection;
- CWE retrieval ranking;
- SQLite scan lifecycle.

Two intentionally vulnerable text fixtures are available in `samples/`. Do not execute them. Upload them through the SecureLens interface to verify the analysis workflow.

## Project structure

```text
SecureLens/
├── app/
│   ├── agents.py              Agentic orchestration
│   ├── main.py                Local FastAPI application
│   ├── ollama_client.py       Local Ollama client
│   ├── rag.py                 Offline retrieval engine
│   ├── scanner.py             Static and data-flow analysis
│   ├── source_loader.py       Bounded upload handling
│   ├── storage.py             Local report history
│   ├── knowledge/             Curated CWE knowledge
│   └── static/                Local WebUI assets
├── tests/                     Core unit tests
├── samples/                   Non-executed demonstration inputs
├── Dockerfile                 Restricted application image
├── docker-compose.yml         Local runtime and limits
├── setup.ps1                  Transparent first-time setup
├── start.ps1 / start.bat      One-click start
├── stop.ps1                   Safe stop
└── SECURITY.md                Threat model and limitations
```

## Troubleshooting

### Docker Desktop is installed but the script says it is not running

Open Docker Desktop, wait until the engine reports that it is running, and run `setup.ps1` again.

### Ollama is unavailable in System Status

Verify the host service:

```powershell
ollama list
ollama serve
```

Only one `ollama serve` process should run. Keep the default `OLLAMA_URL` when SecureLens is inside Docker.

### The model is missing

While online, run:

```powershell
ollama pull qwen2.5-coder:3b
```

Then restart SecureLens.

### The WebUI does not open

Inspect the local service:

```powershell
docker compose ps
docker compose logs securelens
```

Also verify that port `8765` is free or change `SECURELENS_PORT` in `.env`.

### AI analysis is slow

CPU inference can take several minutes for large inputs. Start with one or two files in Standard mode. The deterministic engine and RAG results still complete if Ollama is unavailable.

### Reset local report history

Stopping the application does not delete reports. To remove the named Docker volume, explicitly run:

```powershell
docker compose down
docker volume rm securelens_data
```

This deletion is irreversible. It is never performed by the setup, start, or stop scripts.

## Evaluation notes

SecureLens is designed to analyze previously unseen vulnerable code through a hybrid strategy. Deterministic rules provide reproducible evidence; local retrieval supplies secure-coding context; the Analyst reasons about code beyond memorized signatures; and the Verifier challenges false positives.

No static or AI-assisted tool can guarantee discovery of every real zero-day vulnerability. SecureLens therefore presents evidence, data flow, confidence, and independent verification instead of claiming certainty.

## License

This project is provided under the MIT License. See [LICENSE](LICENSE).
