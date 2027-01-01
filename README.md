# NullOwaspMeet — OWASP Top 10 AppSec Lab (SAST + SCA + DAST + Ollama LLM Scanner)

An intentionally vulnerable Express.js application and full DevSecOps security testing suite demonstrating:

1. **Vulnerable Web App (`server.js`)** — All **OWASP Top 10 (2021)** categories plus supply-chain vulnerabilities.
2. **Snyk SCA & SAST + Custom DAST Pipeline (`.github/workflows/snyk-appsec.yml`)** — Runs Snyk Open Source (SCA), Snyk Code (SAST), and a custom Playwright-based DAST scanner (`dast/dast-scanner.js`) with live browser screenshots, then combines everything into a single polished HTML report (`scripts/generate-report.js`) and emails it via Gmail SMTP.
3. **Ollama Code Scanner (`ollama-code-scanner/`)** — A standalone local LLM-based static security scanner that walks a target path (ignoring itself), auto-sizes chunks to the configured Ollama model's context length, checks code against OWASP Top 10 examples, generates HTML/JSON reports, and emails results via Gmail SMTP.

---

## 1. Vulnerable Web App (`server.js`)

Start locally:
```bash
npm install
npm start
# Visits http://localhost:3000
```

### OWASP Top 10 (2021) Endpoints

| Category | Endpoint / Location | Vulnerability |
|---|---|---|
| **A01: Broken Access Control** | `GET /profile?id=1`, `GET /api/users/:id` | IDOR — returns admin SSN, balance, and secret note without auth |
| **A02: Cryptographic Failures** | `GET /api/users`, `weakHash()` | Weak MD5 password hashing + hardcoded `ADMIN_API_KEY` & `JWT_SECRET` |
| **A03: Injection (Command)** | `GET /ping?host=...` | OS Command Injection (CWE-78) via `child_process.exec` |
| **A03: Injection (XSS)** | `GET /preview?md=...` | Reflected XSS (CWE-79) via unsanitized `marked()` HTML output |
| **A03: Injection (SQLi)** | `GET /users/search?q=...` | SQL Injection via string-concatenated SQL query |
| **A04: Insecure Design** | `POST /api/transfer`, `POST /api/reset-password` | Negative transfer amounts accepted; password reset without verification |
| **A05: Security Misconfiguration** | `GET /debug/error`, global headers | Permissive CORS (`*`), missing security headers, stack trace + secret leak |
| **A06: Vulnerable Components** | `package.json` | Outdated `express@4.17.1`, `lodash@4.17.15`, `marked@0.3.6`, `node-serialize@0.0.4` |
| **A07: Auth Failures** | `POST /login`, `GET /admin/status` | Weak default creds (`admin`/`admin123`), unsigned Base64 token, naive API key check |
| **A08: Data Integrity Failures** | `POST /session/load`, `POST /config/merge` | Insecure deserialization (`node-serialize`) & prototype pollution (`lodash.merge`) |
| **A09: Logging Failures** | `POST /login`, `POST /api/reset-password` | No security audit logging or rate limiting on failed logins |
| **A10: SSRF** | `GET /fetch?url=...` | Fetches arbitrary internal/external URLs without allowlist |

---

## 2. Custom DAST Scanner (`dast/dast-scanner.js`)

The DAST scanner tests all 11 live checks against `TARGET_URL` (default `http://localhost:3000`) and uses Playwright Chromium to capture screenshots of compromised endpoints into `reports/screenshots/`:

- `a01-idor-admin-profile.png`
- `a02-crypto-exposed-hashes.png`
- `a03-sqli-user-dump.png`
- `a03-xss-markdown-preview.png`
- `a03-command-injection.png`
- `a05-security-misconfig-stacktrace.png`
- `a10-ssrf-internal-fetch.png`

Run locally (with `server.js` running):
```bash
npx playwright install chromium
npm run dast
```

---

## 3. Combined SAST + SCA + DAST Report & GitHub Actions

[`.github/workflows/snyk-appsec.yml`](.github/workflows/snyk-appsec.yml) runs on `workflow_dispatch`:
1. Runs `snyk test --json` (SCA) and `snyk code test --json` (SAST).
2. Starts `server.js`, waits for `/health`, and runs `node dast/dast-scanner.js`.
3. Runs `node scripts/generate-report.js` to produce `reports/combined-appsec-report.html`.
4. Uploads `reports/` as a workflow artifact (`appsec-combined-report`).
5. Emails `reports/combined-appsec-report.html` as the HTML body with all `reports/screenshots/*.png` attached via Gmail SMTP (`SNYK_TOKEN` and `GMAIL_APP_PASSWORD` repository secrets required).

---

## 4. Ollama LLM Code Scanner (`ollama-code-scanner/`)

Includes an **Electron Desktop UI** (`npm start` in `ollama-code-scanner/` or **Launch LLM Scanner** in `.vscode/launch.json`) where you pick the target folder/file to scan, monitor live progress, view findings, and email reports via Gmail SMTP.

See [`ollama-code-scanner/README.md`](ollama-code-scanner/README.md) for full setup, `.env` configuration, chunking details, Gmail App Password setup, and VS Code `launch.json` usage.
