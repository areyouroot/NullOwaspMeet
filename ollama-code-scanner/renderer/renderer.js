const el = (id) => document.getElementById(id);

let lastHtmlReportPath = null;
let findings = [];

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function appendLog(msg) {
  const out = el("logOutput");
  out.textContent += msg + "\n";
  out.scrollTop = out.scrollHeight;
}

function renderFindings() {
  el("findingsCount").textContent = String(findings.length);
  const tbody = el("findingsBody");
  if (!findings.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="empty">No findings yet.</td></tr>';
    return;
  }
  tbody.innerHTML = findings
    .map((f) => {
      const sev = String(f.severity || "medium").toLowerCase();
      return `<tr>
        <td><span class="badge ${escapeHtml(sev)}">${escapeHtml(f.severity)}</span></td>
        <td><code>${escapeHtml(f.file)}:${escapeHtml(f.line)}</code></td>
        <td><strong>${escapeHtml(f.owasp)}</strong><br/>${escapeHtml(f.title)}</td>
        <td>${escapeHtml(f.remediation)}</td>
      </tr>`;
    })
    .join("");
}

async function init() {
  const cfg = await window.scannerApi.loadConfig();
  el("ollamaBaseUrl").value = cfg.ollamaBaseUrl || "http://localhost:11434";
  el("ollamaModel").value = cfg.ollamaModel || "qwen2.5-coder:7b";
  el("contextLength").value = cfg.contextLength ?? 0;
  el("maxRequestChars").value = cfg.maxRequestChars ?? 0;
  el("sendEmail").checked = Boolean(cfg.sendEmail);
  el("emailFrom").value = cfg.emailFrom || "";
  el("emailTo").value = cfg.emailTo || "";
  el("gmailAppPassword").value = cfg.gmailAppPassword || "";

  window.scannerApi.onScanEvent((evt) => {
    if (evt.type === "log") {
      appendLog(evt.message);
    } else if (evt.type === "progress") {
      const pct = evt.total > 0 ? Math.round((evt.current / evt.total) * 100) : 0;
      el("progressBar").style.width = `${pct}%`;
      el("progressLabel").textContent = `Scanning ${evt.file} (chunk ${evt.chunkNum}/${evt.totalChunks}) — ${evt.current}/${evt.total}`;
    } else if (evt.type === "finding") {
      findings.push(evt.finding);
      renderFindings();
    }
  });
}

el("pickFolderBtn").addEventListener("click", async () => {
  const chosen = await window.scannerApi.pickFolder();
  if (chosen) el("targetPath").value = chosen;
});

el("pickFileBtn").addEventListener("click", async () => {
  const chosen = await window.scannerApi.pickFile();
  if (chosen) el("targetPath").value = chosen;
});

el("openReportBtn").addEventListener("click", async () => {
  if (lastHtmlReportPath) {
    await window.scannerApi.openReport(lastHtmlReportPath);
  }
});

el("startScanBtn").addEventListener("click", async () => {
  const targetPath = el("targetPath").value.trim();
  if (!targetPath) {
    el("statusText").textContent = "Target Required";
    appendLog("Error: Please select a target folder or file to scan.");
    return;
  }

  findings = [];
  renderFindings();
  lastHtmlReportPath = null;
  el("openReportBtn").disabled = true;
  el("startScanBtn").disabled = true;
  el("logOutput").textContent = "";
  el("progressBar").style.width = "0%";
  el("statusText").textContent = "Scanning...";
  el("progressLabel").textContent = "Initializing scan...";

  try {
    const result = await window.scannerApi.startScan({
      targetPath,
      ollamaBaseUrl: el("ollamaBaseUrl").value.trim(),
      ollamaModel: el("ollamaModel").value.trim(),
      contextLength: Number(el("contextLength").value || 0),
      maxRequestChars: Number(el("maxRequestChars").value || 0),
      sendEmail: el("sendEmail").checked,
      emailFrom: el("emailFrom").value.trim(),
      emailTo: el("emailTo").value.trim(),
      gmailAppPassword: el("gmailAppPassword").value,
    });

    lastHtmlReportPath = result.htmlPath;
    el("openReportBtn").disabled = false;
    el("progressBar").style.width = "100%";
    el("statusText").textContent = `Done (${result.findings.length} findings)`;
    el("progressLabel").textContent = `Completed ${result.summary.filesScanned} files (${result.summary.chunksScanned} chunks). Email: ${result.emailStatus}.`;
  } catch (err) {
    el("statusText").textContent = "Failed";
    appendLog(`Scan failed: ${err.message}`);
  } finally {
    el("startScanBtn").disabled = false;
  }
});

init();
