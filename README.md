# SecureLens

**SecureLens is an offline agentic AI system for source-code vulnerability detection.** It combines deterministic static analysis, lightweight source-to-sink tracking, a curated local security RAG, and two independent Ollama agents. The entire runtime is designed for a CPU-only local machine.

SecureLens supports Python, JavaScript, and TypeScript source. Uploaded programs are treated as untrusted text and are never executed.

## Course delivery

| Information | Value |
| --- | --- |
| Group number | 9 |
| License | [MIT](LICENSE) |

| Group member | Student number |
| --- | --- |
| Zülal Güneş | 23118080789 |
| Fatma Zehra Küçük | 23118080700 |
| Melih Çelik | C22112020010 |

The delivery package includes the local RAG records, retrieval code, and a runnable example. The included `HOW_TO_IMPLEMENT.md` explains Windows Ollama and Ubuntu WSL setup, an example query, and vector embedding with Ollama. [rag.zip](rag.zip) · [Setup and runnable example guide](docs/HOW_TO_IMPLEMENT.md)

The group representative will submit one link: the [SecureLens GitHub repository](https://github.com/zehraakucuk13/SecureLens).

## What the project delivers

- a modern local WebUI with no CDN, cloud API, analytics, or external assets;
- Python AST analysis and JavaScript/TypeScript data-flow heuristics;
- local rules for command injection, SQL injection, code injection, XSS, unsafe deserialization, hard-coded credentials, weak cryptography, TLS misconfiguration, and debug exposure;
- a curated local CWE knowledge base with deterministic retrieval;
- an Ollama **Analyst Agent** that looks beyond fixed signatures;
- an independent Ollama **Verifier Agent** that challenges candidate findings against the supplied source;
- file, line, severity, confidence, CWE, evidence, data-flow, impact, and remediation output;
- local scan history containing reports and their evidence excerpts;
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
- a prepared `securelens:local` image and locally cached model. An online preparation machine can build the image and download the model before delivery.

Both agent calls request CPU-only inference with `num_gpu=0`. Ollama runs on the host and supplies the inference memory. [Ollama runner source](https://github.com/ollama/ollama/blob/main/llm/llama_server.go)

## First-time setup on Windows

### 1. Install the two local runtimes

Install and start:

1. [Docker Desktop](https://www.docker.com/products/docker-desktop/)
2. [Ollama for Windows](https://ollama.com/download/windows)

The project does not silently install system software or change firewall and antivirus settings.

### 2. Run the setup script

Open PowerShell in the project directory on the preparation machine:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\setup.ps1
```

The script checks Docker, creates `.env` from `.env.example` when needed, and reads the effective Compose configuration. With AI enabled, it checks the local Ollama service and downloads the configured model tag when missing. The default is **`qwen2.5-coder:3b`**. It then builds `securelens:local` with the WebUI and RAG corpus included.

### 3. Configure the local Ollama service

The Windows Docker Desktop container reaches the host Ollama server at `http://host.docker.internal:11434`. Keep that URL in `.env` with the default Ollama port. The SecureLens client accepts the Docker host name and loopback addresses and connects directly with proxies and redirects disabled. [Docker Desktop networking](https://docs.docker.com/desktop/features/networking/)

If Ollama is already running, quit it and restart it with cloud features disabled. With the Ollama tray app closed, run the following in a separate PowerShell window and leave it open. [Ollama local-only setup](https://docs.ollama.com/faq)

```powershell
$env:OLLAMA_NO_CLOUD = '1'
ollama serve
```

From another PowerShell window, run `ollama list` and verify that the exact tag from `OLLAMA_MODEL` is present.

## One-click start

After setup, double-click:

```text
start.bat
```

Alternatively, use PowerShell:

```powershell
.\start.ps1
```

SecureLens opens at [http://127.0.0.1:8765](http://127.0.0.1:8765). The launcher starts Docker Desktop if needed and waits for its Linux engine. It uses the published port and the prepared image with `--no-build --pull never`. The **System Status** page shows whether the configured model is ready. [Docker Compose startup options](https://docs.docker.com/reference/cli/docker/compose/up/)

To start without opening a browser:

```powershell
.\start.ps1 -NoBrowser
```

To stop the application:

```powershell
.\stop.ps1
```

## Offline operation

The assessment run uses only the local browser, Docker container, SQLite volume, Ollama service, and bundled RAG. With the image and model already prepared on that machine, disconnect its internet access, keep Docker and local Ollama running, and launch `start.bat`.

### Deliver to a machine that is offline from first launch

1. On a preparation machine with the same container architecture, run `setup.ps1`. Export the prepared image with `docker save --output ..\securelens-local.tar securelens:local`.
2. Transfer the project folder and image archive. If the target lacks the exact Ollama tag, also transfer an Ollama model directory containing the tag's manifests and blobs. For a clean handoff, use a dedicated `OLLAMA_MODELS` directory on the preparation machine before pulling the model. [Ollama model storage](https://docs.ollama.com/faq)
3. On the target, load the image with `docker load --input ..\securelens-local.tar`. If using a transferred model directory, set `OLLAMA_MODELS` to its path before starting the host Ollama service in local-only mode. Confirm the tag with `ollama list`.
4. Copy `.env.example` to `.env` if needed and make `OLLAMA_MODEL` match that tag. Run `start.bat` and verify **System Status**. The RAG is included in the image.

To use a dedicated transferred model directory with the manual Ollama start, set it in the same PowerShell window:

```powershell
$env:OLLAMA_MODELS = 'C:\SecureLensModels'
$env:OLLAMA_NO_CLOUD = '1'
ollama serve
```

## Manual installation and start

Prepare the default model and image while online:

```powershell
ollama pull qwen2.5-coder:3b
Copy-Item .env.example .env
docker compose build
```

Start from the prepared image while offline:

```powershell
docker compose up --detach --no-build --pull never --wait --wait-timeout 60
```

Open `http://127.0.0.1:8765`. Stop with:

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

Default limits are 2 MB per source file, 10 MB for the combined source text after archive expansion, and 80 source files per scan. When files share a path, the report gives subsequent copies a unique name such as `main (2).py` so each finding stays attached to its own file.

## Standard and deep modes

**Standard** is appropriate for CPU-only demonstrations. The AI reviews numbered source excerpts within a 10,000-character budget shared across files. The static scanner checks the submitted source independently.

**Deep review** increases the source budget to 14,000 characters and retrieves up to seven records. AI coverage depends on the excerpts that fit in the budget. Submit a smaller set of related files for a focused review.

## RAG design

The bundled RAG is intentionally transparent and fully offline. The `app/knowledge/` corpus contains 40 structured records aligned with the 2025 CWE Top 25 and OWASP Top 10 risk areas, with additional Python and JavaScript secure-coding cases. Each record includes:

- CWE identifier and title;
- detection concepts and keywords;
- a concise security explanation;
- specific remediation guidance;
- code-review signals and a concise safe implementation pattern;
- the canonical CWE reference URL for report attribution.

At scan time, retrieval uses file names and bounded excerpts from the beginning and end of the source files, alongside static findings when available. The index scores full identifiers, dotted members, and the words in snake case and camel case identifiers. Curated matches for API and configuration names boost the relevant records. Exact CWE hints rank first. The top records provide detection guidance and safe implementation patterns to both agents.

This approach avoids a second embedding model and reduces CPU and RAM consumption. Adding curated entries extends the RAG without retraining the LLM.

## Agent responsibilities

### Static Engine

Generates reproducible findings and source-to-sink traces. It does not depend on an LLM.

### Analyst Agent

Reviews the code, deterministic findings, and retrieved security knowledge. A candidate must identify a file and a numbered line in the reviewed excerpt and quote evidence present on that line. The pipeline validates and deduplicates candidates before verification.

When retrieval includes `CWE-639`, the analyst can also inspect documented Python object-access rules. For up to two fully visible lookup paths with only account-status or existence checks, the parser supplies the lookup, operation, and actual preconditions. Ollama classifies the documented rule and cites its source text. The resulting candidate goes through the independent verifier.

### Verifier Agent

Checks candidates whose cited lines fit in the reviewed excerpts. For a Python object-access candidate with a documented caller-selected key and cross-scope data, it independently checks the parsed source path and cites the gates and operation. Other candidates are reviewed by Ollama, up to ten per scan. The report shows each verdict and its rationale. Rejected AI findings are excluded from the aggregate risk score.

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
| `MAX_UPLOAD_BYTES` | `10485760` | Total upload and expanded source limits |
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
- CWE retrieval ranking from raw code, plus bounded sampling across files;
- simulated Ollama Analyst and Verifier responses, including source evidence, CPU settings, and incomplete responses;
- SQLite scan lifecycle.

Two intentionally vulnerable text fixtures are available in `samples/`. Do not execute them. Upload them through the SecureLens interface to verify the analysis workflow.

### Live CPU acceptance tests

On Windows, run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\test-offline.ps1` from the project directory after preparing the model and image. Wait at the prompt, turn off Wi-Fi and disconnect Ethernet, then press Enter. The script checks physical adapters before startup and after the tests, restarts the WebUI with its cached image, and writes the results to `data/offline-test-*.log`.

Keep Docker and Ollama running, disconnect internet access, and run these commands from the project directory. The tests contact only loopback and create two reports in local history.

```powershell
$env:SECURELENS_LIVE_TEST = '1'
python -B -m unittest discover -s tests -p test_live_delivery.py -v
Remove-Item Env:SECURELENS_LIVE_TEST
```

The tests check a synthetic authorization gap outside the static rules and a guarded version of the same code. They record scan duration and Ollama's reported model memory, and check that the loaded model uses zero VRAM. The positive case requires a confirmed AI Analyst finding with matching source evidence. For nondefault ports set `SECURELENS_TEST_PORT` and `SECURELENS_TEST_OLLAMA_PORT`.

For a manual check, start a scan from the WebUI and run `ollama ps` immediately after it completes. The configured model should show **100% CPU** in the `PROCESSOR` column. [Ollama processor reporting](https://docs.ollama.com/faq)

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
Invoke-RestMethod http://127.0.0.1:11434/api/tags
```

If the host check passes and the WebUI still reports Ollama as unavailable, check Docker Desktop's connection to `host.docker.internal` and confirm the port in `.env`. See the local Ollama startup command above.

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

Use the live acceptance tests to evaluate two labeled source fixtures. Assess performance on previously unseen code with independently selected examples and review the reported line, evidence, and verifier decision.

## License

This project is provided under the MIT License. See [LICENSE](LICENSE).
