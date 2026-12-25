# Ollama Code Scanner

A local LLM-based static security scanner powered by **Ollama**. It recursively walks a target path, **automatically ignores its own folder (`ollama-code-scanner/`)**, splits files into chunks sized to the selected model's context window, prompts the model with OWASP Top 10 examples, generates HTML + JSON reports, and emails the report via Gmail SMTP.

---

## Features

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

2. **Install scanner dependencies**:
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
   SCAN_TARGET_PATH=..
   SCAN_IGNORE_DIRS=node_modules,.git,reports,dist,build,coverage,.vscode
   SEND_EMAIL=true
   EMAIL_FROM=your-email@gmail.com
   EMAIL_TO=recipient-email@gmail.com
   GMAIL_APP_PASSWORD=xxxx-xxxx-xxxx-xxxx
   EMAIL_SUBJECT=Ollama LLM Code Security Scan Report
   ```

### Getting a Gmail App Password
1. Enable **2-Step Verification** on your Google Account.
2. Go to **Google Account -> Security -> App passwords**.
3. Generate a 16-character App Password and paste it into `GMAIL_APP_PASSWORD` in `.env`.

---

## Running the Scanner

### CLI
```bash
# Scan the path configured in .env (SCAN_TARGET_PATH)
npm run scan

# Or pass a specific file or directory as an argument
node scanner.js ../server.js
```

### VS Code (`launch.json`)
Open the **Run and Debug** panel in VS Code and choose:
- **Ollama Code Scanner (Run .env Target)** — Scans `SCAN_TARGET_PATH` from `.env`
- **Ollama Code Scanner (Scan server.js)** — Scans only `server.js`

---

## Output

Reports are saved in `ollama-code-scanner/reports/`:
- `ollama-scan-report.json` — Machine-readable findings + scan metadata
- `ollama-scan-report.html` — Formatted HTML report (also emailed if `SEND_EMAIL=true`)
