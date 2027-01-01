# Ollama Code Scanner (Electron UI + CLI)

A local LLM-based static security scanner powered by **Ollama** with an **Electron desktop UI**. It lets you pick a target folder or file in the UI, **automatically ignores its own folder (`ollama-code-scanner/`)**, splits files into chunks sized to the selected model's context window, prompts the model with OWASP Top 10 examples, generates HTML + JSON reports, and emails the report via Gmail SMTP.

---

## Features

- **Electron Desktop UI**: Browse for a target folder or file directly in the UI (no hardcoded target path in `.env`), adjust model/context/email settings, monitor live progress and logs, view findings in real time, and open the HTML report with one click.
- **Any Ollama Model**: Set `OLLAMA_MODEL` in `.env` (e.g., `qwen2.5-coder:7b`, `llama3.1:8b`, `codellama:7b`, `deepseek-coder-v2`).
- **Context-Aware Chunking**: Queries `POST /api/show` on Ollama to detect the model's `context_length` / `num_ctx` (or uses `OLLAMA_CONTEXT_LENGTH` / `OLLAMA_MAX_REQUEST_CHARS` overrides) and splits large files cleanly by line boundaries.
- **Self-Exclusion**: Always ignores `ollama-code-scanner/` (its own code, `.env`, `node_modules`, and `reports`) as well as `.git`, `node_modules`, `reports`, and binary/lock files.
- **OWASP Top 10 Prompting**: Evaluates each chunk against A01–A10 examples and outputs structured JSON findings with severity, line range, evidence, and remediation.
- **Gmail SMTP Reporting**: Sends the HTML report inline with `.html` and `.json` attachments using a Gmail App Password from `.env`.
- **VS Code Debugging**: Pre-configured in [`.vscode/launch.json`](../.vscode/launch.json).

---

## Setup

1. **Install Ollama** and pull a model:
   ```bash
   ollama pull qwen2.5-coder:7b
   ```

2. **Install scanner & Electron dependencies**:
   ```bash
   cd ollama-code-scanner
   npm install
   ```

3. **Create `.env` from `.env.example`**:
   ```bash
   cp .env.example .env
   ```
   Edit `.env`:
   ```env
   OLLAMA_BASE_URL=http://localhost:11434
   OLLAMA_MODEL=qwen2.5-coder:7b
   OLLAMA_CONTEXT_LENGTH=0
   OLLAMA_MAX_REQUEST_CHARS=0
   SCAN_IGNORE_DIRS=node_modules,.git,reports,dist,build,coverage,.vscode
   SEND_EMAIL=true
   EMAIL_FROM=your-email@gmail.com
   EMAIL_TO=recipient-email@gmail.com
   GMAIL_APP_PASSWORD=xxxx-xxxx-xxxx-xxxx
   EMAIL_SUBJECT=Ollama LLM Code Security Scan Report
   ```
   > **Note:** Target path is **not** set in `.env` — you select the folder or file directly in the Electron UI (or pass it as a CLI argument).

### Getting a Gmail App Password
1. Enable **2-Step Verification** on your Google Account.
2. Go to **Google Account -> Security -> App passwords**.
3. Generate a 16-character App Password and paste it into `GMAIL_APP_PASSWORD` in `.env`.

---

## Running the Scanner

### Electron UI (Recommended)
```bash
cd ollama-code-scanner
npm start
```
In the UI:
1. Click **Browse Folder** or **Browse File** to choose what to scan.
2. Review/adjust Ollama model, context length, or Gmail settings (pre-loaded from `.env`).
3. Click **Start Scan** and watch live progress, logs, and findings.
4. Click **Open HTML Report** when finished.

### CLI
```bash
# Pass a target directory or file as an argument
node scanner.js ../server.js
```

### VS Code (`launch.json`)
Open the **Run and Debug** panel in VS Code and choose:
- **Launch LLM Scanner** — Launches the Electron desktop app with `.env` loaded
- **Ollama Code Scanner (CLI - Scan server.js)** — Runs CLI scan on `server.js`

---

## Output

Reports are saved in `ollama-code-scanner/reports/`:
- `ollama-scan-report.json` — Machine-readable findings + scan metadata
- `ollama-scan-report.html` — Formatted HTML report (also emailed if `SEND_EMAIL=true`)
