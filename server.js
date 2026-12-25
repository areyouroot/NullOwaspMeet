const express = require("express");
const crypto = require("crypto");
const http = require("http");
const https = require("https");
const { exec } = require("child_process");
const serialize = require("node-serialize");
const marked = require("marked");
const _ = require("lodash");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// A05: Security Misconfiguration - Permissive CORS & X-Powered-By left enabled
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "*");
  next();
});

// Hardcoded credentials (SAST / Secrets finding - A02 / A07)
const ADMIN_API_KEY = "demo-hardcoded-secret-do-not-use";
const JWT_SECRET = "super-weak-jwt-secret-123";

// A02: Cryptographic Failures - Weak MD5 password hashing
function weakHash(password) {
  return crypto.createHash("md5").update(String(password)).digest("hex");
}

// In-memory demo database
const users = [
  {
    id: 1,
    username: "admin",
    email: "admin@null-owasp.local",
    role: "admin",
    passwordHash: weakHash("admin123"),
    ssn: "123-45-6789",
    balance: 10000,
    secretNote: "Internal root API key: " + ADMIN_API_KEY,
  },
  {
    id: 2,
    username: "alice",
    email: "alice@null-owasp.local",
    role: "user",
    passwordHash: weakHash("password"),
    ssn: "987-65-4321",
    balance: 1500,
    secretNote: "Alice private medical & banking note",
  },
  {
    id: 3,
    username: "bob",
    email: "bob@null-owasp.local",
    role: "user",
    passwordHash: weakHash("123456"),
    ssn: "555-12-3456",
    balance: 750,
    secretNote: "Bob confidential HR review",
  },
];

// Simulated SQL query executor (vulnerable to SQLi string interpolation)
function dbQuery(sql) {
  const lower = sql.toLowerCase();
  if (lower.includes("' or '1'='1") || lower.includes("' or 1=1") || lower.includes("or 1=1")) {
    return users;
  }
  const match = sql.match(/username\s*=\s*'([^']*)'/i);
  if (match) {
    const term = match[1].toLowerCase();
    return users.filter(
      (u) => u.username.toLowerCase() === term || u.email.toLowerCase() === term
    );
  }
  return [];
}

// Health check for CI / DAST readiness
app.get("/health", (req, res) => {
  res.json({ ok: true, app: "NullOwaspMeet", timestamp: new Date().toISOString() });
});

// Landing page UI
app.get("/", (req, res) => {
  res.send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>NullOwaspMeet - OWASP Top 10 Demo App</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 960px; margin: 32px auto; padding: 0 16px; background: #0f172a; color: #e2e8f0; }
    h1 { color: #38bdf8; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; margin-top: 20px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; }
    .card h3 { margin-top: 0; color: #f8fafc; font-size: 16px; }
    .tag { display: inline-block; font-size: 11px; padding: 2px 8px; border-radius: 999px; background: #ef4444; color: #fff; margin-bottom: 8px; }
    a { color: #38bdf8; text-decoration: none; }
    input, button { padding: 6px 10px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; }
    button { background: #2563eb; border-color: #2563eb; cursor: pointer; }
  </style>
</head>
<body>
  <h1>NullOwaspMeet &mdash; OWASP Top 10 Vulnerable Lab</h1>
  <p>Intentionally vulnerable Express application for SAST, SCA, and DAST security testing.</p>
  <div class="grid">
    <div class="card">
      <span class="tag">A01: Broken Access Control</span>
      <h3>IDOR User Profile</h3>
      <p>View any user profile without auth checks.</p>
      <a href="/profile?id=1">View Admin Profile (?id=1)</a>
    </div>
    <div class="card">
      <span class="tag">A02: Cryptographic Failures</span>
      <h3>Exposed User Hashes</h3>
      <p>Weak MD5 hashes &amp; PII exposed via API.</p>
      <a href="/api/users">GET /api/users</a>
    </div>
    <div class="card">
      <span class="tag">A03: Injection (Command)</span>
      <h3>Network Ping</h3>
      <form action="/ping" method="get">
        <input name="host" value="127.0.0.1" />
        <button type="submit">Ping</button>
      </form>
    </div>
    <div class="card">
      <span class="tag">A03: Injection (XSS)</span>
      <h3>Markdown Preview</h3>
      <form action="/preview" method="get">
        <input name="md" value="# Hello NullOwaspMeet" />
        <button type="submit">Preview</button>
      </form>
    </div>
    <div class="card">
      <span class="tag">A03: Injection (SQLi)</span>
      <h3>User Search</h3>
      <form action="/users/search" method="get">
        <input name="q" value="alice" />
        <button type="submit">Search</button>
      </form>
    </div>
    <div class="card">
      <span class="tag">A05: Security Misconfiguration</span>
      <h3>Debug Error &amp; Stack Trace</h3>
      <p>Exposes stack trace and environment details.</p>
      <a href="/debug/error">Trigger /debug/error</a>
    </div>
    <div class="card">
      <span class="tag">A07: Auth Failures</span>
      <h3>Weak Login</h3>
      <form action="/login" method="post">
        <input name="username" placeholder="username" value="admin" />
        <input name="password" type="password" placeholder="password" value="admin123" />
        <button type="submit">Login</button>
      </form>
    </div>
    <div class="card">
      <span class="tag">A10: SSRF</span>
      <h3>URL Fetcher</h3>
      <form action="/fetch" method="get">
        <input name="url" value="http://127.0.0.1:3000/health" />
        <button type="submit">Fetch</button>
      </form>
    </div>
  </div>
</body>
</html>`);
});

// ============================================================================
// EXISTING CODE CASE VULNERABILITIES (Preserved)
// ============================================================================

// 1. Command Injection (CWE-78 / A03: Injection)
app.get("/ping", (req, res) => {
  const host = req.query.host || "127.0.0.1";
  const countFlag = process.platform === "win32" ? "-n" : "-c";
  exec(`ping ${countFlag} 1 ${host}`, (err, stdout, stderr) => {
    if (err && !stdout) return res.status(500).send(stderr || err.message);
    res.type("text/plain").send(stdout + (stderr ? "\n" + stderr : ""));
  });
});

// 2. Reflected XSS / Unsafe Markdown rendering (CWE-79 / A03: Injection)
app.get("/preview", (req, res) => {
  const md = req.query.md || "# Hello";
  const html = marked(md);
  res.send(`<!doctype html><html><head><title>Markdown Preview</title></head><body><h2>Preview</h2><div id="preview-output">${html}</div></body></html>`);
});

// 3. Insecure Deserialization (CWE-502 / A08: Software and Data Integrity Failures)
app.post("/session/load", (req, res) => {
  const payload = req.body && req.body.blob ? req.body.blob : "{}";
  const obj = serialize.unserialize(payload);
  res.json({ loaded: true, user: obj.user || null, data: obj });
});

// 4. Prototype Pollution / Object Merge (CWE-1321 / A08)
app.post("/config/merge", (req, res) => {
  const base = { role: "guest" };
  const merged = _.merge(base, req.body || {});
  res.json(merged);
});

// 5. Naive Auth Check (A07: Identification and Authentication Failures)
app.get("/admin/status", (req, res) => {
  if (req.headers["x-api-key"] === ADMIN_API_KEY) {
    return res.json({ status: "ok", env: process.env.NODE_ENV || "dev", secret: JWT_SECRET });
  }
  return res.status(401).json({ error: "unauthorized" });
});

// ============================================================================
// ADDITIONAL OWASP TOP 10 (2021) VULNERABILITIES
// ============================================================================

// A01:2021 - Broken Access Control (IDOR - No authentication or ownership check)
app.get("/api/users/:id", (req, res) => {
  const user = users.find((u) => u.id === Number(req.params.id));
  if (!user) return res.status(404).json({ error: "User not found" });
  return res.json(user);
});

app.get("/profile", (req, res) => {
  const id = Number(req.query.id || 1);
  const user = users.find((u) => u.id === id);
  if (!user) return res.status(404).send("User not found");
  res.send(`<!doctype html><html><head><title>User Profile - ${user.username}</title></head>
  <body style="font-family:sans-serif;padding:24px;background:#fff;">
    <h1>Profile: ${user.username} (Role: ${user.role})</h1>
    <p><strong>Email:</strong> ${user.email}</p>
    <p><strong>SSN:</strong> ${user.ssn}</p>
    <p><strong>Balance:</strong> $${user.balance}</p>
    <p><strong>Secret Note:</strong> ${user.secretNote}</p>
    <p><strong>MD5 Hash:</strong> ${user.passwordHash}</p>
  </body></html>`);
});

// A02:2021 - Cryptographic Failures (Exposes weak MD5 hashes & sensitive PII)
app.get("/api/users", (req, res) => {
  res.json({
    hashAlgorithm: "MD5",
    jwtSecret: JWT_SECRET,
    users,
  });
});

// A03:2021 - SQL Injection (String-concatenated SQL query)
app.get("/users/search", (req, res) => {
  const q = req.query.q || "";
  const sql = `SELECT id, username, email, role FROM users WHERE username = '${q}' OR email = '${q}'`;
  const results = dbQuery(sql);
  if (req.headers.accept && req.headers.accept.includes("application/json")) {
    return res.json({ query: sql, count: results.length, results });
  }
  const rows = results
    .map((u) => `<tr><td>${u.id}</td><td>${u.username}</td><td>${u.email}</td><td>${u.role}</td><td>${u.ssn}</td></tr>`)
    .join("");
  res.send(`<!doctype html><html><head><title>User Search</title></head>
  <body style="font-family:sans-serif;padding:24px;">
    <h2>SQL Search Results</h2>
    <p><strong>Executed SQL:</strong> <code>${sql}</code></p>
    <table border="1" cellpadding="6" cellspacing="0">
      <tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>SSN</th></tr>
      ${rows}
    </table>
  </body></html>`);
});

// A04:2021 - Insecure Design (No verification on password reset, negative transfer allowed)
app.post("/api/reset-password", (req, res) => {
  const { username, newPassword } = req.body || {};
  const user = users.find((u) => u.username === username);
  if (!user) return res.status(404).json({ error: "User not found" });
  user.passwordHash = weakHash(newPassword || "reset123");
  // A09: No security audit logging of password reset
  res.json({ reset: true, username: user.username, newHash: user.passwordHash });
});

app.post("/api/transfer", (req, res) => {
  const { fromId = 2, toId = 3, amount = 0 } = req.body || {};
  const sender = users.find((u) => u.id === Number(fromId));
  const receiver = users.find((u) => u.id === Number(toId));
  if (!sender || !receiver) return res.status(404).json({ error: "Account not found" });
  // Flaw: negative amounts are not rejected!
  sender.balance -= Number(amount);
  receiver.balance += Number(amount);
  res.json({ transferred: Number(amount), senderBalance: sender.balance, receiverBalance: receiver.balance });
});

// A05:2021 - Security Misconfiguration (Verbose stack trace & env disclosure)
app.get("/debug/error", (req, res, next) => {
  const err = new Error("Simulated internal database connection failure (secret=" + ADMIN_API_KEY + ")");
  next(err);
});

// A07:2021 & A09:2021 - Auth Failure & Security Logging Failure
app.post("/login", (req, res) => {
  const { username, password } = req.body || {};
  const user = users.find((u) => u.username === username && u.passwordHash === weakHash(password || ""));
  if (!user) {
    // A09: Failed login not logged to security audit trail
    return res.status(401).json({ authenticated: false, error: "Invalid credentials" });
  }
  // Predictable unsigned base64 token
  const token = Buffer.from(`${user.id}:${user.username}:${user.role}`).toString("base64");
  res.json({ authenticated: true, token, role: user.role });
});

// A10:2021 - Server-Side Request Forgery (SSRF)
app.get("/fetch", (req, res) => {
  const targetUrl = req.query.url;
  if (!targetUrl) return res.status(400).json({ error: "Missing url parameter" });
  const client = targetUrl.startsWith("https") ? https : http;
  client
    .get(targetUrl, (upstream) => {
      let body = "";
      upstream.on("data", (chunk) => (body += chunk));
      upstream.on("end", () => {
        res.status(upstream.statusCode || 200).type("text/plain").send(body);
      });
    })
    .on("error", (err) => {
      res.status(502).json({ error: err.message });
    });
});

// A05: Global error handler leaking stack traces
app.use((err, req, res, next) => {
  res.status(500).send(`<!doctype html><html><head><title>500 Internal Error</title></head>
  <body style="font-family:monospace;padding:24px;background:#fef2f2;color:#991b1b;">
    <h1>500 Internal Server Error</h1>
    <p><strong>Message:</strong> ${err.message}</p>
    <pre>${err.stack}</pre>
    <p><strong>Node Version:</strong> ${process.version} | <strong>Platform:</strong> ${process.platform}</p>
  </body></html>`);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Demo app listening on ${PORT}`));

// demo PR change
