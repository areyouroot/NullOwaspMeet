# Snyk AppSec Demo - Setup & Runbook

## Prerequisites & Secrets
- **Snyk Account & Token**: Generate an API token in Snyk Account Settings; enable Snyk Code for SAST.
- **Gmail App Password**: Enable 2-Step Verification on `abdulfaheemasd@gmail.com`, create a 16-character App Password.

### GitHub Repository Secrets (Settings -> Secrets and variables -> Actions)
- `SNYK_TOKEN`: Your Snyk API token.
- `GMAIL_APP_PASSWORD`: Your 16-character Gmail App Password.

## How to Run the Live Demo
1. Push the initial scaffold to `main`.
2. Create a feature branch: `git checkout -b demo/vuln-pr`, make a small edit, push, open a PR to `main`.
3. Actions checks out `main`, runs `snyk test` (SCA) and `snyk code test` (SAST), comments on the PR, attaches `reports/snyk-combined-report.html`, and emails it.

## Caveats
- **Fork PRs**: Secrets are not passed to fork PRs; run demo PRs from branches in the same repo.
- **Email rendering**: Many clients strip `<iframe srcdoc>`; open the downloaded artifact in a browser for live Q&A.
- **Remediation narrative**: SCA flags `node-serialize`/`lodash` supply-chain risk; SAST pinpoints `exec()` command injection and hardcoded secrets.
