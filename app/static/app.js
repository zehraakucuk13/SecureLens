"use strict";

const state = {
  sourceMode: "paste",
  files: [],
  activeScan: null,
  result: null,
  pollTimer: null,
  toastTimer: null,
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function toast(message) {
  const element = $("#toast");
  element.textContent = message;
  element.classList.add("show");
  window.clearTimeout(state.toastTimer);
  state.toastTimer = window.setTimeout(() => element.classList.remove("show"), 3400);
}

async function api(path, options = {}) {
  const response = await fetch(path, options);
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(payload.detail || `Request failed with status ${response.status}.`);
  }
  return payload;
}

function setView(name) {
  $$(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === name));
  $$(".view").forEach((view) => view.classList.toggle("active", view.id === `view-${name}`));
  const headings = {
    scan: ["SECURITY WORKSPACE", "New security scan"],
    history: ["LOCAL RECORDS", "Scan history"],
    system: ["RUNTIME", "System status"],
  };
  $("#page-eyebrow").textContent = headings[name][0];
  $("#page-title").textContent = headings[name][1];
  $("#sidebar").classList.remove("open");
  if (name === "history") loadHistory();
  if (name === "system") loadHealth();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function setSourceMode(mode) {
  state.sourceMode = mode;
  $$(".source-tab").forEach((tab) => tab.classList.toggle("active", tab.dataset.source === mode));
  $("#paste-pane").classList.toggle("active", mode === "paste");
  $("#upload-pane").classList.toggle("active", mode === "upload");
}

function setFiles(fileList) {
  const accepted = [".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".zip"];
  state.files = Array.from(fileList).filter((file) => accepted.some((extension) => file.name.toLowerCase().endsWith(extension)));
  renderFiles();
  if (state.files.length !== fileList.length) toast("Unsupported files were excluded.");
}

function renderFiles() {
  const list = $("#file-list");
  if (!state.files.length) {
    list.innerHTML = "";
    return;
  }
  list.innerHTML = state.files.map((file, index) => `
    <div class="file-row">
      <span>${escapeHtml(file.name)} · ${formatBytes(file.size)}</span>
      <button type="button" data-remove-file="${index}" aria-label="Remove ${escapeHtml(file.name)}">Remove</button>
    </div>`).join("");
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

function selectedMode() {
  return $("input[name='mode']:checked").value;
}

async function startScan() {
  const form = new FormData();
  form.append("mode", selectedMode());
  if (state.sourceMode === "paste") {
    const code = $("#code-input").value;
    if (!code.trim()) {
      toast("Paste source code before starting the scan.");
      $("#code-input").focus();
      return;
    }
    form.append("code", code);
    form.append("filename", $("#filename").value.trim() || "snippet.py");
    form.append("language", $("#language").value);
  } else {
    if (!state.files.length) {
      toast("Select at least one supported source file.");
      return;
    }
    state.files.forEach((file) => form.append("files", file, file.name));
    form.append("language", "auto");
  }

  const button = $("#start-scan");
  button.disabled = true;
  button.querySelector("span").textContent = "Starting scan";
  $("#results-section").classList.add("hidden");
  try {
    const response = await api("/api/scans", { method: "POST", body: form });
    state.activeScan = response.scan_id;
    showProgress("Queued", 2);
    $("#progress-scan-id").textContent = `SCAN ${response.scan_id.toUpperCase()}`;
    pollScan(response.scan_id);
  } catch (error) {
    toast(error.message);
    button.disabled = false;
    button.querySelector("span").textContent = "Run security scan";
  }
}

function showProgress(stage, progress) {
  $("#progress-panel").classList.remove("hidden");
  $("#progress-stage").textContent = stage;
  $("#progress-percent").textContent = `${progress}%`;
  $("#progress-bar").style.width = `${progress}%`;
}

async function pollScan(scanId) {
  window.clearTimeout(state.pollTimer);
  try {
    const scan = await api(`/api/scans/${scanId}`);
    showProgress(scan.stage, scan.progress);
    if (scan.status === "completed") {
      state.result = scan.result;
      $("#start-scan").disabled = false;
      $("#start-scan span").textContent = "Run security scan";
      renderReport(scan.result);
      window.setTimeout(() => $("#progress-panel").classList.add("hidden"), 550);
      return;
    }
    if (scan.status === "failed") {
      throw new Error(scan.error || "The scan failed.");
    }
    state.pollTimer = window.setTimeout(() => pollScan(scanId), 850);
  } catch (error) {
    toast(error.message);
    $("#start-scan").disabled = false;
    $("#start-scan span").textContent = "Run security scan";
    $("#progress-panel").classList.add("hidden");
  }
}

function renderReport(result) {
  const summary = result.summary;
  $("#risk-score").textContent = summary.risk_score;
  $("#risk-rating").textContent = `${summary.rating.toUpperCase()} EXPOSURE`;
  ["critical", "high", "medium", "low"].forEach((severity) => {
    $(`#count-${severity}`).textContent = summary[severity] || 0;
  });
  $("#finding-total").textContent = `${summary.total} ${summary.total === 1 ? "RESULT" : "RESULTS"}`;
  $("#ai-status").textContent = aiStatusLabel(result.ai_status);
  $("#ai-detail").textContent = result.ai_detail;
  $("#scan-scope").innerHTML = [
    ["Files", summary.files_scanned],
    ["Mode", result.mode],
    ["Model", result.engine.model],
    ["Execution", "None"],
  ].map(([label, value]) => `<div class="meta-row"><span>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong></div>`).join("");
  $("#knowledge-list").innerHTML = result.knowledge_used.map((entry) => `
    <div class="knowledge-item"><span>${escapeHtml(entry.id)}</span><strong>${escapeHtml(entry.title)}</strong></div>`).join("");
  renderFindings(result.findings);
  $("#results-section").classList.remove("hidden");
  $("#results-section").scrollIntoView({ behavior: "smooth", block: "start" });
}

function aiStatusLabel(status) {
  const labels = {
    completed: "AI review completed",
    partial: "AI review partially completed",
    model_missing: "Model is not installed",
    unavailable: "Static and RAG only",
    disabled: "AI review disabled",
  };
  return labels[status] || "Review status unavailable";
}

function renderFindings(findings) {
  const filter = $("#severity-filter").value;
  const visible = filter === "all" ? findings : findings.filter((finding) => finding.severity === filter);
  const list = $("#findings-list");
  if (!visible.length) {
    list.innerHTML = `<div class="empty-state panel">No findings match this filter.</div>`;
    return;
  }
  list.innerHTML = visible.map((finding, index) => `
    <details class="finding-card" ${index === 0 ? "open" : ""}>
      <summary>
        <span class="severity-label ${escapeHtml(finding.severity)}">${escapeHtml(finding.severity.toUpperCase())}</span>
        <span class="finding-title"><strong>${escapeHtml(finding.title)}</strong><span>${escapeHtml(finding.file)}:${finding.line} · ${escapeHtml(finding.cwe)}</span></span>
        <span class="finding-score"><strong>${finding.confidence}%</strong><span>CONFIDENCE</span></span>
      </summary>
      <div class="finding-body">
        <h4>EVIDENCE</h4>
        <pre class="evidence-block">${escapeHtml(finding.evidence || "No code excerpt available.")}</pre>
        <h4>SECURITY IMPACT</h4>
        <p>${escapeHtml(finding.explanation)}</p>
        ${finding.data_flow?.length ? `<h4>DATA FLOW</h4><div class="data-flow">${finding.data_flow.map((step) => `<span>${escapeHtml(step)}</span>`).join("")}</div>` : ""}
        <h4>RECOMMENDED REMEDIATION</h4>
        <p>${escapeHtml(finding.remediation)}</p>
        ${finding.verification_note ? `<h4>VERIFIER NOTE</h4><p>${escapeHtml(finding.verification_note)}</p>` : ""}
        <div class="finding-meta-grid">
          <div><span>RULE</span><strong>${escapeHtml(finding.rule_id)}</strong></div>
          <div><span>DETECTED BY</span><strong>${escapeHtml(finding.source)}</strong></div>
          <div><span>VERIFICATION</span><strong>${escapeHtml(finding.verification)}</strong></div>
        </div>
      </div>
    </details>`).join("");
}

async function loadHistory() {
  const list = $("#history-list");
  list.innerHTML = `<div class="empty-state compact">Loading local records.</div>`;
  try {
    const data = await api("/api/scans?limit=50");
    if (!data.scans.length) {
      list.innerHTML = `<div class="empty-state compact">No scans recorded yet.</div>`;
      return;
    }
    list.innerHTML = data.scans.map((scan) => {
      const summary = scan.result?.summary || {};
      return `<button class="history-row" type="button" data-scan-id="${escapeHtml(scan.id)}">
        <span class="history-name"><strong>${escapeHtml(scan.source_name)}</strong><span>${escapeHtml(scan.id.toUpperCase())}</span></span>
        <span class="history-status">${escapeHtml(scan.status)}</span>
        <span>${scan.result?.finding_count ?? "—"}</span>
        <span>${summary.risk_score ?? "—"}</span>
        <span>${formatDate(scan.created_at)}</span>
      </button>`;
    }).join("");
  } catch (error) {
    list.innerHTML = `<div class="empty-state compact">${escapeHtml(error.message)}</div>`;
  }
}

async function openHistoricalScan(scanId) {
  try {
    const scan = await api(`/api/scans/${scanId}`);
    if (!scan.result) {
      toast("This scan does not have a completed report.");
      return;
    }
    state.result = scan.result;
    state.activeScan = scan.id;
    setView("scan");
    renderReport(scan.result);
  } catch (error) {
    toast(error.message);
  }
}

function formatDate(value) {
  try {
    return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));
  } catch {
    return value;
  }
}

async function loadHealth() {
  try {
    const health = await api("/api/health");
    setBadge("#app-health", true, "READY");
    $("#app-version").textContent = "Offline mode enabled";
    const ollamaReady = health.ollama.reachable && health.ollama.model_available;
    setBadge("#ollama-health", ollamaReady, ollamaReady ? "READY" : health.ollama.reachable ? "MODEL MISSING" : "UNAVAILABLE");
    $("#ollama-value").textContent = ollamaReady
      ? `${health.ollama.model} is installed and reachable`
      : health.ollama.reachable
        ? `${health.ollama.model} must be installed`
        : "Ollama is not reachable on the configured endpoint";
    setBadge("#rag-health", health.rag.ready, health.rag.ready ? "READY" : "UNAVAILABLE");
    $("#rag-value").textContent = `${health.rag.entries} curated entries · ${health.rag.engine}`;
    setBadge("#storage-health", health.storage.ready, health.storage.ready ? "READY" : "UNAVAILABLE");
    $("#storage-value").textContent = health.storage.path;
    $("#model-name").textContent = health.ollama.model;
    $("#connection-indicator").classList.toggle("online", ollamaReady);
  } catch (error) {
    setBadge("#app-health", false, "UNAVAILABLE");
    $("#app-version").textContent = error.message;
    $("#model-name").textContent = "API unavailable";
    $("#connection-indicator").classList.remove("online");
  }
}

function setBadge(selector, ready, label) {
  const badge = $(selector);
  badge.textContent = label;
  badge.classList.toggle("ready", ready);
}

function exportJson() {
  if (!state.result) return toast("Complete a scan before exporting a report.");
  download(`securelens-${state.result.scan_id}.json`, JSON.stringify(state.result, null, 2), "application/json");
}

function exportMarkdown() {
  if (!state.result) return toast("Complete a scan before exporting a report.");
  const result = state.result;
  const lines = [
    "# SecureLens Security Report", "",
    `- Scan ID: \`${result.scan_id}\``,
    `- Completed: ${result.completed_at}`,
    `- Risk: ${result.summary.rating} (${result.summary.risk_score}/100)`,
    `- Findings: ${result.summary.total}`,
    `- AI review: ${result.ai_status}`, "",
    "## Findings", "",
  ];
  result.findings.forEach((finding, index) => {
    lines.push(
      `### ${index + 1}. ${finding.title}`, "",
      `- Severity: **${finding.severity.toUpperCase()}**`,
      `- Location: \`${finding.file}:${finding.line}\``,
      `- Classification: ${finding.cwe}`,
      `- Confidence: ${finding.confidence}%`,
      `- Detection: ${finding.source}`, "",
      "**Evidence**", "", "```text", finding.evidence || "No excerpt available.", "```", "",
      "**Security impact**", "", finding.explanation, "",
      "**Recommended remediation**", "", finding.remediation, "",
    );
  });
  lines.push("## Safety Boundary", "", "The uploaded source was parsed as untrusted text and was never executed.");
  download(`securelens-${result.scan_id}.md`, lines.join("\n"), "text/markdown");
}

function download(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function bindEvents() {
  $$(".nav-item").forEach((item) => item.addEventListener("click", () => setView(item.dataset.view)));
  $$(".source-tab").forEach((tab) => tab.addEventListener("click", () => setSourceMode(tab.dataset.source)));
  $("#mobile-menu").addEventListener("click", () => $("#sidebar").classList.toggle("open"));
  $("#drop-zone").addEventListener("click", () => $("#file-input").click());
  $("#file-input").addEventListener("change", (event) => setFiles(event.target.files));
  ["dragenter", "dragover"].forEach((name) => $("#drop-zone").addEventListener(name, (event) => {
    event.preventDefault();
    $("#drop-zone").classList.add("dragging");
  }));
  ["dragleave", "drop"].forEach((name) => $("#drop-zone").addEventListener(name, (event) => {
    event.preventDefault();
    $("#drop-zone").classList.remove("dragging");
  }));
  $("#drop-zone").addEventListener("drop", (event) => setFiles(event.dataTransfer.files));
  $("#file-list").addEventListener("click", (event) => {
    const button = event.target.closest("[data-remove-file]");
    if (!button) return;
    state.files.splice(Number(button.dataset.removeFile), 1);
    renderFiles();
  });
  $$(".mode-option input").forEach((input) => input.addEventListener("change", () => {
    $$(".mode-option").forEach((label) => label.classList.toggle("active", label.contains($("input[name='mode']:checked"))));
  }));
  $("#language").addEventListener("change", () => {
    const name = $("#filename");
    if (name.value === "snippet.py" || name.value === "snippet.js") name.value = $("#language").value === "python" ? "snippet.py" : "snippet.js";
  });
  $("#start-scan").addEventListener("click", startScan);
  $("#severity-filter").addEventListener("change", () => state.result && renderFindings(state.result.findings));
  $("#export-json").addEventListener("click", exportJson);
  $("#export-md").addEventListener("click", exportMarkdown);
  $("#refresh-history").addEventListener("click", loadHistory);
  $("#refresh-system").addEventListener("click", loadHealth);
  $("#history-list").addEventListener("click", (event) => {
    const row = event.target.closest("[data-scan-id]");
    if (row) openHistoricalScan(row.dataset.scanId);
  });
}

async function initialize() {
  bindEvents();
  try {
    const config = await api("/api/config");
    $("#model-name").textContent = config.model;
  } catch {
    $("#model-name").textContent = "API unavailable";
  }
  loadHealth();
}

document.addEventListener("DOMContentLoaded", initialize);
