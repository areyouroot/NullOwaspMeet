const fs = require("fs");
const path = require("path");
const nodemailer = require("nodemailer");

const TOOL_DIR = path.resolve(__dirname);
const REPORTS_DIR = path.join(TOOL_DIR, "reports");

const DEFAULT_IGNORE_DIRS = new Set([
  "node_modules",
  ".git",
  "reports",
  "dist",
  "build",
  "coverage",
  ".vscode",
  "ollama-code-scanner",
]);

const SKIP_EXTENSIONS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
  ".pdf", ".pptx", ".docx", ".xlsx", ".zip", ".tar", ".gz",
  ".exe", ".dll", ".so", ".dylib", ".bin", ".woff", ".woff2", ".ttf",
  ".lock",
]);

const SKIP_FILENAMES = new Set(["package-lock.json", "yarn.lock", "pnpm-lock.yaml"]);

const OWASP_SYSTEM_PROMPT = `You are an expert Application Security (AppSec) code reviewer.
Analyze the provided source code chunk for security vulnerabilities, especially the OWASP Top 10 (2021), including:
- A01 Broken Access Control (e.g., IDOR: req.params.id lookup without ownership/auth check)
- A02 Cryptographic Failures (e.g., hardcoded API keys/secrets, MD5/SHA1 password hashing)
- A03 Injection (e.g., SQL injection via string concatenation, OS command injection via exec(), XSS via unsanitized HTML/marked)
- A04 Insecure Design (e.g., unauthenticated password reset, negative transfer amounts)
- A05 Security Misconfiguration (e.g., stack trace/env disclosure, permissive CORS '*', missing security headers)
- A06 Vulnerable/Outdated Components
- A07 Identification & Authentication Failures (e.g., weak default passwords, unsigned base64 tokens, naive secret comparison)
- A08 Software & Data Integrity Failures (e.g., insecure deserialization via node-serialize, prototype pollution via lodash.merge)
- A09 Security Logging & Monitoring Failures (e.g., missing audit logs or rate limiting on login/reset)
- A10 Server-Side Request Forgery (SSRF) (e.g., fetching user-supplied URLs without allowlist)

Respond ONLY with valid JSON matching this exact schema:
{
  "secure": boolean,
  "findings": [
    {
      "severity": "Critical" | "High" | "Medium" | "Low",
      "owasp": "A0X:2021 - Category Name",
      "title": "Short vulnerability title",
      "line": "Approximate line number or range",
      "evidence": "Brief code snippet or explanation",
      "remediation": "How to fix it"
    }
  ]
}
If there are no security issues in this chunk, return {"secure": true, "findings": []}.`;

function loadEnvConfig() {
  require("dotenv").config({ path: path.join(TOOL_DIR, ".env"), override: true });
  return {
    ollamaBaseUrl: (process.env.OLLAMA_BASE_URL || "http://localhost:11434").replace(/\/+$/, ""),
    ollamaModel: process.env.OLLAMA_MODEL || "qwen2.5-coder:7b",
    contextLength: Number(process.env.OLLAMA_CONTEXT_LENGTH || 0),
    maxRequestChars: Number(process.env.OLLAMA_MAX_REQUEST_CHARS || 0),
    ignoreDirs: process.env.SCAN_IGNORE_DIRS || "node_modules,.git,reports,dist,build,coverage,.vscode",
    sendEmail: String(process.env.SEND_EMAIL || "false").toLowerCase() === "true",
    emailFrom: process.env.EMAIL_FROM || "",
    emailTo: process.env.EMAIL_TO || "",
    gmailAppPassword: process.env.GMAIL_APP_PASSWORD || "",
    emailSubject: process.env.EMAIL_SUBJECT || "Ollama LLM Code Security Scan Report",
  };
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function buildIgnoreSet(ignoreDirsCsv) {
  const set = new Set(DEFAULT_IGNORE_DIRS);
  const extras = String(ignoreDirsCsv || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  for (const dir of extras) set.add(dir);
  return set;
}

function isSelfOrIgnored(fullPath, ignoreSet) {
  const resolved = path.resolve(fullPath);
  if (resolved === TOOL_DIR || resolved.startsWith(TOOL_DIR + path.sep)) {
    return true;
  }
  return ignoreSet.has(path.basename(resolved));
}

function collectFiles(targetPath, ignoreSet) {
  const resolvedTarget = path.resolve(targetPath);
  if (!fs.existsSync(resolvedTarget)) {
    throw new Error(`Target path does not exist: ${resolvedTarget}`);
  }
  const stat = fs.statSync(resolvedTarget);
  if (stat.isFile()) {
    return isSelfOrIgnored(resolvedTarget, ignoreSet) ? [] : [resolvedTarget];
  }

  const results = [];
  function walk(dir) {
    if (isSelfOrIgnored(dir, ignoreSet)) return;
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (isSelfOrIgnored(full, ignoreSet)) continue;
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (SKIP_EXTENSIONS.has(ext) || SKIP_FILENAMES.has(entry.name)) continue;
        results.push(full);
      }
    }
  }
  walk(resolvedTarget);
  return results;
}

async function detectModelBudget(ollamaBaseUrl, ollamaModel, overrideCtx, overrideMaxChars, log) {
  let contextTokens = overrideCtx > 0 ? overrideCtx : 8192;

  if (overrideCtx <= 0) {
    try {
      const res = await fetch(`${ollamaBaseUrl}/api/show`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model: ollamaModel }),
      });
      if (res.ok) {
        const data = await res.json();
        const modelInfo = data.model_info || {};
        for (const [k, v] of Object.entries(modelInfo)) {
          if (k.endsWith(".context_length") && typeof v === "number" && v > 0) {
            contextTokens = v;
            break;
          }
        }
        if (typeof data.parameters === "string") {
          const match = data.parameters.match(/num_ctx\s+(\d+)/i);
          if (match) contextTokens = Number(match[1]);
        }
      }
    } catch (err) {
      log(`Could not query Ollama /api/show (${err.message}); using fallback context ${contextTokens}.`);
    }
  }

  const usableTokens = Math.max(1024, Math.floor(contextTokens * 0.65) - 900);
  const maxChunkChars = overrideMaxChars > 0 ? overrideMaxChars : Math.max(2000, Math.floor(usableTokens * 3.5));

  return { contextTokens, maxChunkChars };
}

function splitFileIntoChunks(filePath, content, maxChunkChars) {
  const lines = content.split(/\r?\n/);
  const chunks = [];
  let currentLines = [];
  let currentChars = 0;
  let startLine = 1;

  for (let i = 0; i < lines.length; i++) {
    const numbered = `${i + 1}: ${lines[i]}`;
    if (currentChars + numbered.length + 1 > maxChunkChars && currentLines.length > 0) {
      chunks.push({ filePath, startLine, endLine: i, text: currentLines.join("\n") });
      currentLines = [];
      currentChars = 0;
      startLine = i + 1;
    }
    const safeLine = numbered.length > maxChunkChars ? numbered.slice(0, maxChunkChars) : numbered;
    currentLines.push(safeLine);
    currentChars += safeLine.length + 1;
  }

  if (currentLines.length > 0) {
    chunks.push({ filePath, startLine, endLine: lines.length, text: currentLines.join("\n") });
  }

  return chunks;
}

function parseLlmJson(rawText) {
  const trimmed = String(rawText || "").trim();
  try {
    return JSON.parse(trimmed);
  } catch (_) {
    const match = trimmed.match(/\{[\s\S]*\}/);
    if (match) {
      try {
        return JSON.parse(match[0]);
      } catch (_) {}
    }
  }
  return { secure: true, findings: [], parseError: true };
}

async function analyzeChunkWithOllama(ollamaBaseUrl, ollamaModel, relPath, chunk, chunkNum, totalChunks, contextTokens) {
  const prompt = `${OWASP_SYSTEM_PROMPT}

File: ${relPath} (Lines ${chunk.startLine}-${chunk.endLine}, Chunk ${chunkNum}/${totalChunks})
\`\`\`
${chunk.text}
\`\`\``;

  const res = await fetch(`${ollamaBaseUrl}/api/generate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: ollamaModel,
      prompt,
      format: "json",
      stream: false,
      options: {
        num_ctx: contextTokens,
        temperature: 0.1,
      },
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Ollama API error (${res.status}): ${errText}`);
  }

  const data = await res.json();
  return parseLlmJson(data.response);
}

function buildHtmlReport(summary, findings) {
  const sevColor = (s) => {
    const map = { critical: "#7f1d1d", high: "#dc2626", medium: "#d97706", low: "#2563eb" };
    return map[String(s || "medium").toLowerCase()] || "#475569";
  };

  const rows = findings.length
    ? findings
        .map(
          (f) => `<tr>
            <td><span style="display:inline-block;padding:2px 8px;border-radius:999px;color:#fff;font-size:11px;font-weight:700;background:${sevColor(f.severity)};">${escapeHtml(f.severity)}</span></td>
            <td><code>${escapeHtml(f.file)}:${escapeHtml(f.line)}</code></td>
            <td><strong>${escapeHtml(f.owasp)}</strong><br/>${escapeHtml(f.title)}</td>
            <td style="font-size:12px;">${escapeHtml(f.evidence)}</td>
            <td style="font-size:12px;color:#166534;">${escapeHtml(f.remediation)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" style="text-align:center;color:#64748b;">No vulnerabilities reported by ${escapeHtml(summary.model)}.</td></tr>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Ollama LLM Code Security Scan Report</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 24px; background: #f1f5f9; color: #0f172a; }
    .container { max-width: 1020px; margin: 0 auto; background: #fff; border-radius: 12px; overflow: hidden; box-shadow: 0 4px 16px rgba(15,23,42,0.08); }
    .header { background: linear-gradient(135deg, #0f172a, #0f766e); color: #fff; padding: 24px 28px; }
    .header h1 { margin: 0 0 6px 0; font-size: 22px; }
    .header p { margin: 0; color: #ccfbf1; font-size: 13px; }
    .content { padding: 24px 28px; }
    table { width: 100%; border-collapse: collapse; margin-top: 14px; font-size: 13px; }
    th { background: #f1f5f9; text-align: left; padding: 10px; border-bottom: 2px solid #cbd5e1; }
    td { padding: 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    code { background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 12px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>Ollama LLM Code Security Scan Report</h1>
      <p>Model: <strong>${escapeHtml(summary.model)}</strong> &bull; Context: <strong>${summary.contextTokens} tokens</strong> &bull; Max Chunk: <strong>${summary.maxChunkChars} chars</strong> &bull; Scanned: ${escapeHtml(summary.finishedAt)}</p>
    </div>
    <div class="content">
      <p>
        <strong>Target Path:</strong> <code>${escapeHtml(summary.targetPath)}</code><br/>
        <strong>Files Scanned:</strong> ${summary.filesScanned} &bull;
        <strong>Chunks Analyzed:</strong> ${summary.chunksScanned} &bull;
        <strong>Total Findings:</strong> <strong style="color:#dc2626;">${findings.length}</strong>
      </p>
      <table>
        <thead>
          <tr><th>Severity</th><th>File &amp; Line</th><th>OWASP / Issue</th><th>Evidence</th><th>Remediation</th></tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  </div>
</body>
</html>`;
}

async function sendEmailReport(cfg, htmlPath, jsonPath, summary, findingsCount, log) {
  if (!cfg.sendEmail) {
    log("SEND_EMAIL is disabled; skipping email notification.");
    return "skipped";
  }
  if (!cfg.emailFrom || !cfg.emailTo || !cfg.gmailAppPassword) {
    log("Missing EMAIL_FROM, EMAIL_TO, or GMAIL_APP_PASSWORD; skipping email.");
    return "missing_credentials";
  }

  const transporter = nodemailer.createTransport({
    service: "gmail",
    auth: { user: cfg.emailFrom, pass: cfg.gmailAppPassword },
  });

  const html = fs.readFileSync(htmlPath, "utf8");
  const subject = `${cfg.emailSubject} (${findingsCount} findings - ${summary.model})`;

  await transporter.sendMail({
    from: cfg.emailFrom,
    to: cfg.emailTo,
    subject,
    html,
    attachments: [
      { filename: "ollama-scan-report.html", path: htmlPath },
      { filename: "ollama-scan-report.json", path: jsonPath },
    ],
  });

  log(`Email report sent to ${cfg.emailTo} via Gmail SMTP.`);
  return "sent";
}

async function runScan(options = {}, onProgress = () => {}) {
  fs.mkdirSync(REPORTS_DIR, { recursive: true });
  const envCfg = loadEnvConfig();
  const cfg = {
    ...envCfg,
    ...Object.fromEntries(Object.entries(options).filter(([, v]) => v !== undefined && v !== "")),
  };

  const log = (message) => {
    console.log(message);
    onProgress({ type: "log", message });
  };

  if (!cfg.targetPath) {
    throw new Error("Target path is required. Select a folder/file in the UI or pass it as a CLI argument.");
  }

  const targetPath = path.isAbsolute(cfg.targetPath)
    ? cfg.targetPath
    : path.resolve(TOOL_DIR, cfg.targetPath);

  log(`Ollama Code Scanner starting...`);
  log(`Target: ${targetPath}`);
  log(`Self-ignored tool dir: ${TOOL_DIR}`);

  const { contextTokens, maxChunkChars } = await detectModelBudget(
    cfg.ollamaBaseUrl,
    cfg.ollamaModel,
    Number(cfg.contextLength || 0),
    Number(cfg.maxRequestChars || 0),
    log
  );
  log(`Model: ${cfg.ollamaModel} | Context: ${contextTokens} tokens | Max chunk size: ${maxChunkChars} chars`);

  const ignoreSet = buildIgnoreSet(cfg.ignoreDirs);
  const files = collectFiles(targetPath, ignoreSet);
  log(`Discovered ${files.length} files to scan (tool folder excluded).`);

  const workItems = [];
  for (const file of files) {
    const relPath = path.relative(targetPath, file) || path.basename(file);
    const content = fs.readFileSync(file, "utf8");
    if (!content.trim()) continue;
    const chunks = splitFileIntoChunks(relPath, content, maxChunkChars);
    chunks.forEach((chunk, idx) => {
      workItems.push({ relPath, chunk, chunkNum: idx + 1, totalChunks: chunks.length });
    });
  }

  const allFindings = [];
  const totalWork = workItems.length;

  for (let i = 0; i < totalWork; i++) {
    const item = workItems[i];
    onProgress({
      type: "progress",
      current: i + 1,
      total: totalWork,
      file: item.relPath,
      chunkNum: item.chunkNum,
      totalChunks: item.totalChunks,
    });
    log(`Scanning ${item.relPath} [chunk ${item.chunkNum}/${item.totalChunks}, lines ${item.chunk.startLine}-${item.chunk.endLine}]...`);
    try {
      const result = await analyzeChunkWithOllama(
        cfg.ollamaBaseUrl,
        cfg.ollamaModel,
        item.relPath,
        item.chunk,
        item.chunkNum,
        item.totalChunks,
        contextTokens
      );
      if (Array.isArray(result.findings)) {
        for (const f of result.findings) {
          const finding = {
            file: item.relPath,
            severity: f.severity || "Medium",
            owasp: f.owasp || "OWASP Top 10",
            title: f.title || "Potential Security Issue",
            line: f.line || `${item.chunk.startLine}-${item.chunk.endLine}`,
            evidence: f.evidence || "",
            remediation: f.remediation || "",
          };
          allFindings.push(finding);
          onProgress({ type: "finding", finding });
        }
      }
    } catch (err) {
      log(`Error scanning ${item.relPath} chunk ${item.chunkNum}: ${err.message}`);
    }
  }

  const summary = {
    model: cfg.ollamaModel,
    ollamaUrl: cfg.ollamaBaseUrl,
    targetPath,
    contextTokens,
    maxChunkChars,
    filesScanned: files.length,
    chunksScanned: totalWork,
    findingsCount: allFindings.length,
    finishedAt: new Date().toISOString(),
  };

  const jsonPath = path.join(REPORTS_DIR, "ollama-scan-report.json");
  const htmlPath = path.join(REPORTS_DIR, "ollama-scan-report.html");

  fs.writeFileSync(jsonPath, JSON.stringify({ summary, findings: allFindings }, null, 2));
  fs.writeFileSync(htmlPath, buildHtmlReport(summary, allFindings), "utf8");

  log(`Scan complete! ${allFindings.length} findings across ${files.length} files (${totalWork} chunks).`);
  log(`Reports saved:\n  - ${jsonPath}\n  - ${htmlPath}`);

  const emailStatus = await sendEmailReport(cfg, htmlPath, jsonPath, summary, allFindings.length, log);

  return { summary, findings: allFindings, jsonPath, htmlPath, emailStatus };
}

module.exports = { runScan, loadEnvConfig };

if (require.main === module) {
  const cliTarget = process.argv[2];
  runScan({ targetPath: cliTarget }).catch((err) => {
    console.error("Ollama Code Scanner failed:", err.message);
    process.exit(1);
  });
}
