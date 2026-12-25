const fs = require("fs");
const path = require("path");

const REPORTS_DIR = path.resolve(process.cwd(), "reports");
fs.mkdirSync(REPORTS_DIR, { recursive: true });

function readJsonSafe(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, "utf8").trim();
    if (!raw) return null;
    return JSON.parse(raw);
  } catch (err) {
    console.warn(`Could not parse ${filePath}:`, err.message);
    return null;
  }
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function severityBadge(sev) {
  const s = String(sev || "medium").toLowerCase();
  const colors = {
    critical: { bg: "#7f1d1d", fg: "#fecaca" },
    high: { bg: "#dc2626", fg: "#ffffff" },
    medium: { bg: "#d97706", fg: "#ffffff" },
    low: { bg: "#2563eb", fg: "#ffffff" },
    info: { bg: "#475569", fg: "#ffffff" },
  };
  const c = colors[s] || colors.medium;
  return `<span style="display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;background:${c.bg};color:${c.fg};">${escapeHtml(s)}</span>`;
}

function parseSnykSca(scaJson) {
  if (!scaJson) return [];
  const projects = Array.isArray(scaJson) ? scaJson : [scaJson];
  const seen = new Set();
  const items = [];

  for (const proj of projects) {
    const vulns = proj.vulnerabilities || [];
    for (const v of vulns) {
      const key = `${v.id}|${v.packageName}|${v.version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      items.push({
        id: v.id || "N/A",
        title: v.title || "Untitled",
        severity: (v.severity || "medium").toLowerCase(),
        pkg: `${v.packageName || "unknown"}@${v.version || "?"}`,
        fixedIn: Array.isArray(v.fixedIn) && v.fixedIn.length ? v.fixedIn.join(", ") : "No fix available",
        cve: v.identifiers && Array.isArray(v.identifiers.CVE) && v.identifiers.CVE.length ? v.identifiers.CVE[0] : "-",
      });
    }
  }
  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  items.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  return items;
}

function parseSnykSast(sastJson) {
  if (!sastJson || !Array.isArray(sastJson.runs)) return [];
  const items = [];
  for (const run of sastJson.runs) {
    const rulesMap = {};
    const rules = run.tool?.driver?.rules || [];
    for (const r of rules) {
      rulesMap[r.id] = r;
    }
    for (const res of run.results || []) {
      const rule = rulesMap[res.ruleId] || {};
      const level = (res.level || "warning").toLowerCase();
      const severity = level === "error" ? "high" : level === "warning" ? "medium" : "low";
      const loc = res.locations?.[0]?.physicalLocation;
      const file = loc?.artifactLocation?.uri || "unknown";
      const line = loc?.region?.startLine || "-";
      items.push({
        ruleId: res.ruleId || "N/A",
        title: rule.shortDescription?.text || rule.name || res.ruleId || "Code Finding",
        severity,
        location: `${file}:${line}`,
        message: res.message?.text || "",
      });
    }
  }
  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  items.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  return items;
}

function generateReport() {
  const scaJson = readJsonSafe(path.join(REPORTS_DIR, "snyk-sca.json"));
  const sastJson = readJsonSafe(path.join(REPORTS_DIR, "snyk-sast.json"));
  const dastJson = readJsonSafe(path.join(REPORTS_DIR, "dast-report.json"));

  const scaItems = parseSnykSca(scaJson);
  const sastItems = parseSnykSast(sastJson);
  const dastItems = dastJson?.findings || [];
  const dastVulnItems = dastItems.filter((f) => f.vulnerable);

  const countBySeverity = (list) =>
    list.reduce(
      (acc, item) => {
        const s = String(item.severity || "medium").toLowerCase();
        acc[s] = (acc[s] || 0) + 1;
        return acc;
      },
      { critical: 0, high: 0, medium: 0, low: 0 }
    );

  const allItems = [...scaItems, ...sastItems, ...dastVulnItems];
  const sevTotals = countBySeverity(allItems);

  const runNumber = process.env.GITHUB_RUN_NUMBER || "Local";
  const branch = process.env.GITHUB_REF_NAME || "main";
  const repo = process.env.GITHUB_REPOSITORY || "NullOwaspMeet";
  const generatedAt = new Date().toISOString();

  const scaRows = scaItems.length
    ? scaItems
        .slice(0, 50)
        .map(
          (v) => `<tr>
            <td>${severityBadge(v.severity)}</td>
            <td><code>${escapeHtml(v.pkg)}</code></td>
            <td>${escapeHtml(v.title)}</td>
            <td><code>${escapeHtml(v.cve !== "-" ? v.cve : v.id)}</code></td>
            <td><code>${escapeHtml(v.fixedIn)}</code></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" style="text-align:center;color:#64748b;">No SCA vulnerabilities found or Snyk SCA report unavailable.</td></tr>`;

  const sastRows = sastItems.length
    ? sastItems
        .slice(0, 50)
        .map(
          (v) => `<tr>
            <td>${severityBadge(v.severity)}</td>
            <td><code>${escapeHtml(v.location)}</code></td>
            <td><strong>${escapeHtml(v.title)}</strong><br/><span style="color:#475569;font-size:12px;">${escapeHtml(v.message)}</span></td>
            <td><code>${escapeHtml(v.ruleId)}</code></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="4" style="text-align:center;color:#64748b;">No SAST findings found or Snyk Code report unavailable.</td></tr>`;

  const dastRows = dastItems.length
    ? dastItems
        .map(
          (d) => `<tr>
            <td>${severityBadge(d.severity)}</td>
            <td><strong>${escapeHtml(d.owasp)}</strong></td>
            <td><code>${escapeHtml(d.endpoint)}</code></td>
            <td><span style="display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;background:${
              d.vulnerable ? "#fee2e2;color:#991b1b" : "#dcfce7;color:#166534"
            };">${d.vulnerable ? "VULNERABLE" : "PASS"}</span></td>
            <td style="font-size:12px;color:#334155;">${escapeHtml(d.evidence)}</td>
            <td>${d.screenshot ? `<code>${escapeHtml(path.basename(d.screenshot))}</code>` : "-"}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6" style="text-align:center;color:#64748b;">No DAST report found.</td></tr>`;

  const screenshotCards = dastVulnItems
    .filter((d) => d.screenshot)
    .map(
      (d) => `<div style="border:1px solid #cbd5e1;border-radius:8px;padding:12px;margin-bottom:14px;background:#f8fafc;">
        <div style="margin-bottom:6px;">${severityBadge(d.severity)} <strong style="margin-left:6px;">${escapeHtml(d.owasp)}: ${escapeHtml(d.title)}</strong></div>
        <div style="font-size:12px;color:#475569;margin-bottom:8px;">Endpoint: <code>${escapeHtml(d.endpoint)}</code> &bull; Attached File: <code>${escapeHtml(path.basename(d.screenshot))}</code></div>
        <img src="${escapeHtml(d.screenshot)}" alt="${escapeHtml(d.title)}" style="max-width:100%;border:1px solid #cbd5e1;border-radius:4px;" />
      </div>`
    )
    .join("");

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Combined AppSec Report (SAST + SCA + DAST)</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 24px; background: #f1f5f9; color: #0f172a; }
    .container { max-width: 1040px; margin: 0 auto; background: #ffffff; border-radius: 12px; overflow: hidden; box-shadow: 0 4px 16px rgba(15,23,42,0.08); }
    .header { background: linear-gradient(135deg, #0f172a, #1e3a8a); color: #ffffff; padding: 28px 32px; }
    .header h1 { margin: 0 0 6px 0; font-size: 24px; }
    .header p { margin: 0; color: #cbd5e1; font-size: 13px; }
    .content { padding: 28px 32px; }
    .kpi-grid { width: 100%; border-collapse: separate; border-spacing: 12px; margin: -12px -12px 20px -12px; }
    .kpi-card { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; text-align: center; width: 25%; }
    .kpi-num { font-size: 28px; font-weight: 800; color: #0f172a; }
    .kpi-label { font-size: 12px; color: #64748b; text-transform: uppercase; letter-spacing: 0.04em; margin-top: 4px; }
    h2 { font-size: 18px; color: #0f172a; border-bottom: 2px solid #e2e8f0; padding-bottom: 8px; margin-top: 28px; }
    table.data { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
    table.data th { background: #f1f5f9; text-align: left; padding: 10px; border-bottom: 2px solid #cbd5e1; color: #334155; }
    table.data td { padding: 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    code { background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 12px; }
    .footer { background: #f8fafc; border-top: 1px solid #e2e8f0; padding: 16px 32px; font-size: 12px; color: #64748b; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>Combined AppSec Scan Report &mdash; SAST + SCA + DAST</h1>
      <p>Repository: <strong>${escapeHtml(repo)}</strong> &bull; Branch: <strong>${escapeHtml(branch)}</strong> &bull; Run: <strong>#${escapeHtml(runNumber)}</strong> &bull; Generated: ${escapeHtml(generatedAt)}</p>
    </div>
    <div class="content">
      <table class="kpi-grid">
        <tr>
          <td class="kpi-card">
            <div class="kpi-num">${allItems.length}</div>
            <div class="kpi-label">Total Findings</div>
          </td>
          <td class="kpi-card">
            <div class="kpi-num" style="color:#dc2626;">${scaItems.length}</div>
            <div class="kpi-label">Snyk SCA (Open Source)</div>
          </td>
          <td class="kpi-card">
            <div class="kpi-num" style="color:#d97706;">${sastItems.length}</div>
            <div class="kpi-label">Snyk SAST (Code)</div>
          </td>
          <td class="kpi-card">
            <div class="kpi-num" style="color:#2563eb;">${dastVulnItems.length}/${dastItems.length}</div>
            <div class="kpi-label">Custom DAST (OWASP Top 10)</div>
          </td>
        </tr>
      </table>

      <p style="font-size:13px;color:#334155;">
        <strong>Severity Breakdown:</strong>
        ${severityBadge("critical")} ${sevTotals.critical} &nbsp;
        ${severityBadge("high")} ${sevTotals.high} &nbsp;
        ${severityBadge("medium")} ${sevTotals.medium} &nbsp;
        ${severityBadge("low")} ${sevTotals.low}
      </p>

      <h2>1. Custom DAST Scan Results (OWASP Top 10 Live Verification)</h2>
      <table class="data">
        <thead>
          <tr><th>Severity</th><th>OWASP Category</th><th>Endpoint</th><th>Status</th><th>Evidence</th><th>Screenshot</th></tr>
        </thead>
        <tbody>${dastRows}</tbody>
      </table>

      ${
        screenshotCards
          ? `<h2>2. DAST Compromised Endpoint Screenshots</h2>
             <p style="font-size:12px;color:#475569;">Screenshots captured by headless Chromium during the DAST run (also attached to this email).</p>
             ${screenshotCards}`
          : ""
      }

      <h2>3. Snyk Open Source (SCA) Vulnerabilities</h2>
      <table class="data">
        <thead>
          <tr><th>Severity</th><th>Package</th><th>Vulnerability</th><th>CVE / ID</th><th>Fixed In</th></tr>
        </thead>
        <tbody>${scaRows}</tbody>
      </table>

      <h2>4. Snyk Code (SAST) Findings</h2>
      <table class="data">
        <thead>
          <tr><th>Severity</th><th>Location</th><th>Issue</th><th>Rule ID</th></tr>
        </thead>
        <tbody>${sastRows}</tbody>
      </table>
    </div>
    <div class="footer">
      Generated automatically by the NullOwaspMeet DevSecOps Pipeline (Snyk SCA + Snyk Code SAST + Custom Playwright DAST).
    </div>
  </div>
</body>
</html>`;

  const outPath = path.join(REPORTS_DIR, "combined-appsec-report.html");
  fs.writeFileSync(outPath, html, "utf8");
  console.log(`Combined AppSec report written to ${outPath}`);
}

generateReport();
