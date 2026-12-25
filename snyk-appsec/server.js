const express = require("express");
const { exec } = require("child_process");
const serialize = require("node-serialize");
const marked = require("marked");
const _ = require("lodash");


const app = express();
app.use(express.json());

// Hardcoded credential (SAST / Secrets finding)
const ADMIN_API_KEY = "demo-hardcoded-secret-do-not-use";

// 1. Command Injection (CWE-78)
app.get("/ping", (req, res) => {
  const host = req.query.host || "127.0.0.1";
  exec(`ping -n 1 ${host}`, (err, stdout, stderr) => {
    if (err) return res.status(500).send(stderr);
    res.type("text/plain").send(stdout);
  });
});

// 2. Reflected XSS / Unsafe Markdown rendering (CWE-79)
app.get("/preview", (req, res) => {
  const md = req.query.md || "# Hello";
  const html = marked(md);
  res.send(`<div>${html}</div>`);
});

// 3. Insecure Deserialization (CWE-502)
app.post("/session/load", (req, res) => {
  const payload = req.body && req.body.blob ? req.body.blob : "{}";
  const obj = serialize.unserialize(payload);
  res.json({ loaded: true, user: obj.user || null });
});

// 4. Prototype Pollution / Object Merge (CWE-1321)
app.post("/config/merge", (req, res) => {
  const base = { role: "guest" };
  const merged = _.merge(base, req.body || {});
  res.json(merged);
});

// 5. Naive Auth Check
app.get("/admin/status", (req, res) => {
  if (req.headers["x-api-key"] === ADMIN_API_KEY) {
    return res.json({ status: "ok", env: process.env.NODE_ENV || "dev" });
  }
  return res.status(401).json({ error: "unauthorized" });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Demo app listening on ${PORT}`));

// demo PR change
