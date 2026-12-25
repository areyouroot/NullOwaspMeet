const fs = require("fs");
const path = require("path");
const nodemailer = require("nodemailer");

require("dotenv").config({ path: path.join(__dirname, ".env") });

const TOOL_DIR = path.resolve(__dirname);
const REPORTS_DIR = path.join(TOOL_DIR, "reports");
fs.mkdirSync(REPORTS_DIR, { recursive: true });

const OLLAMA_BASE_URL = (process.env.OLLAMA_BASE_URL || "http://localhost:11434").replace(/\/+$/, "");
const OLLAMA_MODEL = process.env.OLLAMA_MODEL || "qwen2.5-coder:7b";
const ENV_CONTEXT_LENGTH = Number(process.env.OLLAMA_CONTEXT_LENGTH || 0);
const ENV_MAX_CHARS = Number(process.env.OLLAMA_MAX_REQUEST_CHARS || 0);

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

const extraIgnores = (process.env.SCAN_IGNORE_DIRS || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
for (const dir of extraIgnores) DEFAULT_IGNORE_DIRS.add(dir);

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

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function isSelfOrIgnored(fullPath) {
  const resolved = path.resolve(fullPath);
  // Always ignore the ollama-code-scanner tool folder itself
  if (resolved === TOOL_DIR || resolved.startsWith(TOOL_DIR + path.sep)) {
    return true;
  }
  const base = path.basename(resolved);
  if (DEFAULT_IGNORE_DIRS.has(base)) return true;
  return false;
}

function collectFiles(targetPath) {
  const resolvedTarget = path.resolve(targetPath);
  if (!fs.existsSync(resolvedTarget)) {
    throw new Error(`Target path does not exist: ${resolvedTarget}`);
  }
  const stat = fs.statSync(resolvedTarget);
  if (stat.isFile()) {
    return isSelfOrIgnored(resolvedTarget) ? [] : [resolvedTarget];
  }

  const results = [];
  function walk(dir) {
    if (isSelfOrIgnored(dir)) return;
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (isSelfOrIgnored(full)) continue;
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

async function detectModelBudget() {
  let contextTokens = ENV_CONTEXT_LENGTH > 0 ? ENV_CONTEXT_LENGTH : 8192;

  if (ENV_CONTEXT_LENGTH <= 0) {
    try {
      const res = await fetch(`${OLLAMA_BASE_URL}/api/show`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model: OLLAMA_MODEL }),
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
      console.warn(`Could not query Ollama /api/show (${err.message}); using fallback context ${contextTokens}.`);
    }
  }

  // Reserve ~35% of context for system prompt + OWASP examples + JSON output; ~3.5 chars/token
  const usableTokens = Math.max(1024, Math.floor(contextTokens * 0.65) - 900);
  const maxChunkChars = ENV_MAX_CHARS > 0 ? ENV_MAX_CHARS : Math.max(2000, Math.floor(usableTokens * 3.5));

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
      chunks.push({
        filePath,
        startLine,
        endLine: i,
        text: currentLines.join("\n"),
      });
      currentLines = [];
      currentChars = 0;
      startLine = i + 1;
    }
    // If a single line exceeds maxChunkChars, truncate safely
    const safeLine = numbered.length > maxChunkChars ? numbered.slice(0, maxChunkChars) : numbered;
    currentLines.push(safeLine);
    currentChars += safeLine.length + 1;
  }

  if (currentLines.length > 0) {
    chunks.push({
      filePath,
      startLine,
      endLine: lines.length,
      text: currentLines.join("\n"),
    });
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

async function analyzeChunkWithOllama(relPath, chunk, chunkNum, totalChunks, contextTokens) {
  const prompt = `${OWASP_SYSTEM_PROMPT}

File: ${relPath} (Lines ${chunk.startLine}-${chunk.endLine}, Chunk ${chunkNum}/${totalChunks})
\`\`\`
${chunk.text}
\`\`\``;

  const res = await fetch(`${OLLAMA_BASE_URL}/api/generate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: OLLAMA_MODEL,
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

async function sendEmailReport(htmlPath, jsonPath, summary, findingsCount) {
  if (String(process.env.SEND_EMAIL || "false").toLowerCase() !== "true") {
    console.log("SEND_EMAIL is not true; skipping email notification.");
    return;
  }

  const from = process.env.EMAIL_FROM;
  const to = process.env.EMAIL_TO;
  const pass = process.env.GMAIL_APP_PASSWORD;

  if (!from || !to || !pass) {
    console.warn("Missing EMAIL_FROM, EMAIL_TO, or GMAIL_APP_PASSWORD in .env; skipping email.");
    return;
  }

  const transporter = nodemailer.createTransport({
    service: "gmail",
    auth: { user: from, pass },
  });

  const html = fs.readFileSync(htmlPath, "utf8");
  const subject = `${process.env.EMAIL_SUBJECT || "Ollama LLM Code Security Scan Report"} (${findingsCount} findings - ${summary.model})`;

  await transporter.sendMail({
    from,
    to,
    subject,
    html,
    attachments: [
      { filename: "ollama-scan-report.html", path: htmlPath },
      { filename: "ollama-scan-report.json", path: jsonPath },
    ],
  });

  console.log(`Email report sent to ${to} via Gmail SMTP.`);
}

async function main() {
  const rawTarget = process.argv[2] || process.env.SCAN_TARGET_PATH || "..";
  const targetPath = path.isAbsolute(rawTarget) ? rawTarget : path.resolve(TOOL_DIR, rawTarget);

  console.log(`Ollama Code Scanner starting...`);
  console.log(`Target: ${targetPath}`);
  console.log(`Self-ignored tool dir: ${TOOL_DIR}`);

  const { contextTokens, maxChunkChars } = await detectModelBudget();
  console.log(`Model: ${OLLAMA_MODEL} | Context: ${contextTokens} tokens | Max chunk size: ${maxChunkChars} chars`);

  const files = collectFiles(targetPath);
  console.log(`Discovered ${files.length} files to scan (tool folder excluded).`);

  const allFindings = [];
  let chunksScanned = 0;

  for (const file of files) {
    const relPath = path.relative(targetPath, file) || path.basename(file);
    const content = fs.readFileSync(file, "utf8");
    if (!content.trim()) continue;

    const chunks = splitFileIntoChunks(relPath, content, maxChunkChars);
    for (let i = 0; i < chunks.length; i++) {
      chunksScanned++;
      console.log(`Scanning ${relPath} [chunk ${i + 1}/${chunks.length}, lines ${chunks[i].startLine}-${chunks[i].endLine}]...`);
      try {
        const result = await analyzeChunkWithOllama(relPath, chunks[i], i + 1, chunks.length, contextTokens);
        if (Array.isArray(result.findings)) {
          for (const f of result.findings) {
            allFindings.push({
              file: relPath,
              severity: f.severity || "Medium",
              owasp: f.owasp || "OWASP Top 10",
              title: f.title || "Potential Security Issue",
              line: f.line || `${chunks[i].startLine}-${chunks[i].endLine}`,
              evidence: f.evidence || "",
              remediation: f.remediation || "",
            });
          }
        }
      } catch (err) {
        console.error(`Error scanning ${relPath} chunk ${i + 1}:`, err.message);
      }
    }
  }

  const summary = {
    model: OLLAMA_MODEL,
    ollamaUrl: OLLAMA_BASE_URL,
    targetPath,
    contextTokens,
    maxChunkChars,
    filesScanned: files.length,
    chunksScanned,
    findingsCount: allFindings.length,
    finishedAt: new Date().toISOString(),
  };

  const jsonPath = path.join(REPORTS_DIR, "ollama-scan-report.json");
  const htmlPath = path.join(REPORTS_DIR, "ollama-scan-report.html");

  fs.writeFileSync(jsonPath, JSON.stringify({ summary, findings: allFindings }, null, 2));
  fs.writeFileSync(htmlPath, buildHtmlReport(summary, allFindings), "utf8");

  console.log(`Scan complete! ${allFindings.length} findings across ${files.length} files (${chunksScanned} chunks).`);
  console.log(`Reports saved:\n  - ${jsonPath}\n  - ${htmlPath}`);

  await sendEmailReport(htmlPath, jsonPath, summary, allFindings.length);
}

main().catch((err) => {
  console.error("Ollama Code Scanner failed:", err);
  process.exit(1);
});
