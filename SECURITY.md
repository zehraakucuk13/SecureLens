# SecureLens Security Model

SecureLens is designed to inspect untrusted source code without executing it. The project is a defensive educational tool, not a sandbox for running malware.

## Security boundary

- Uploaded source is decoded and parsed as data only.
- Python analysis uses the standard-library AST parser. JavaScript and TypeScript analysis uses bounded text and data-flow rules.
- The application does not invoke package managers, interpreters, compilers, or uploaded executables during a scan.
- Full uploads are processed in memory. SQLite stores reports with file names and short evidence excerpts.
- ZIP uploads are processed in memory. Files are never extracted to the host or container filesystem.
- Archive member count, individual file size, total expanded size, expansion ratio, encryption, binary content, and paths are validated.
- Ollama requests connect directly to loopback or `host.docker.internal`, with proxies and redirects disabled. Run the host Ollama service in local-only mode as described in the README.

## Container restrictions

The provided Compose configuration applies these controls:

- non-root application user;
- read-only root filesystem;
- only `/app/data` is writable through a named volume;
- all Linux capabilities are dropped;
- `no-new-privileges` is enabled;
- process, CPU, memory, upload, and temporary-filesystem limits are applied;
- no Docker socket, host folder, or privileged device is mounted;
- the application uses a dedicated bridge network so the Windows host can reach both the WebUI and local Ollama service.

## Important limitations

SecureLens does not guarantee detection of every vulnerability or real-world zero-day. A finding is evidence for human review, not proof that an exploit is possible. The local LLM can make mistakes, so deterministic evidence, confidence, and verifier output are displayed separately.

Do not modify the project to execute uploaded code. If dynamic analysis is added in future work, it requires a separate disposable virtual machine with a substantially stronger isolation design.

## Reporting a project issue

Do not include secrets, personal data, or active exploit payloads in a report. Record the affected component, expected security boundary, observed behavior, and a minimal non-destructive reproduction.
