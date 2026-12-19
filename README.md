# Fusen Community

[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-green.svg)](https://www.python.org/)
[![Status: Alpha](https://img.shields.io/badge/status-alpha-orange.svg)](#status)

**Open-source SAST + DAST + SCA + secrets scanning in one self-hosted install — findings correlated, with proof attached.**

Fusen Community is the free, single-tenant, open-source edition of the Fusen
application security platform. Run it as a CLI or as a self-hosted web service
(FastAPI + React + Postgres/Redis/MinIO). Your code and scan targets stay on
your infrastructure.

> [!WARNING]
> **Authorised use only.** Only scan systems you own or have explicit written
> permission to test. You are responsible for how you use this tool.
>
> **Alpha software (0.1.0).** Expect rough edges. Do not expose the web UI
> signup to the public internet; run it on a trusted network or behind your
> own access controls.

## Why Fusen

Most open-source setups mean gluing Semgrep + Trivy + Gitleaks + ZAP +
DefectDojo together and correlating results by hand. Fusen ships those engines
behind one CLI, one dashboard, and one report — and matches SAST and DAST
findings on CWE, route, and parameter so you can see which code issues are
actually exploitable.

- **SAST** — Semgrep (OSS by default; Pro optional with your own token)
- **DAST** — built-in in-band checks: injection, XSS, auth, headers/cookies,
  clickjacking, default credentials, dangerous methods, TLS/crypto; `quick`
  and `normal` profiles; authenticated scanning with recorded login steps
- **SCA** — dependency CVEs (Trivy) plus client-side library checks
  (jQuery/Dojo/etc. via Trivy → Retire.js → OSV → NVD cascade)
- **Secrets** — Gitleaks + Trivy secret rules
- **Container images** — image CVE/secret scanning (IaC/Checkov is Enterprise-only)
- **Correlation & proof** — SAST↔DAST matching, PoC screenshots,
  request/response evidence
- **Reports** — PDF, JSON, SARIF, CycloneDX SBOM; baselines, suppressions,
  CI failure thresholds
- **Web dashboard** — findings triage (resolve/accept with expiry), risk
  score, scheduled scans, API keys for CI, TOTP MFA
- **Optional LLM triage** — Ollama or any OpenAI-compatible endpoint;
  scans work fully without it (evidence-only)

## Quick start (Docker, recommended)

Requirements: Docker Engine 24+, Docker Compose v2, 4 vCPU / 8 GB RAM,
30 GB disk.

```bash
git clone https://github.com/fusensec/fusen-community.git
cd fusen-community/cloud/deploy/cloud
cp .env.example .env
# edit .env: set SCANNER_SECRET_KEY, DB and MinIO passwords
# generate secrets: python3 -c "import secrets; print(secrets.token_urlsafe(48))"
chmod 600 .env
docker compose up -d
```

Open `http://localhost:3000`, register, and run your first scan
(**New scan** → Upload archive / Scan URL / Combined).

For production: set `SCANNER_ENVIRONMENT=prod`, real SMTP, and terminate TLS
at a reverse proxy (Caddy/nginx) — see `docs/HTTPS.md`. Only the web port
should be reachable; keep API/Postgres/Redis/MinIO internal.

## Quick start (CLI)

```bash
git clone https://github.com/fusensec/fusen-community.git
cd fusen-community
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
fusen setup                        # Semgrep + Trivy + Gitleaks + Chromium
fusen doctor                       # check engines/data before first scan
fusen sast /path/to/source --format sarif -o sast.pdf   # SAST + SCA + secrets
fusen sca /path/to/source --fail-on high
fusen secrets /path/to/source --fail-on high
fusen dast https://app.example.com --profile normal -o dast.pdf
fusen all /path/to/source --dast-url https://app.example.com --profile normal
```

`fusen setup` installs Playwright Chromium (`playwright install chromium`)
for DAST/record-login. On a fresh Linux host missing browser system
libraries, also run `sudo playwright install-deps chromium` (or install the
distro packages) — setup does not use sudo.

Use `--profile normal` for client-side library (vulnerable JS/CSS) findings;
`quick` disables that check. If a report shows `pages_scanned: 0`, the start
URL likely returned an error/WAF page — scan the real app/login path instead.
That is not evidence the target is clean.

CI: use exit codes with `--fail-on high` (or the per-scanner
`--fail-sast-on` / `--fail-dast-on`), `--format json,sarif`, `--quiet`, or
API mode (`--server` + `FUSEN_API_KEY` env var) to store scans in the web UI.
`--checks xss,sqli` limits DAST injector check types (`--scan-type` is kept
as a deprecated alias); it does not disable the other DAST checks.

Full documentation: [docs/](docs/README.md) — CLI reference, configuration,
DAST, scheduling (5-field cron, UTC), data refresh, Docker deployment, API,
reports and troubleshooting.

## Community vs Enterprise

| | Community (this repo) | Enterprise (early access) |
|---|---|---|
| Licence | AGPL-3.0-or-later, free | Commercial |
| SAST (Semgrep) / SCA / secrets / image | ✅ | ✅ |
| Bandit, gosec, Brakeman, Checkov (IaC) | — | ✅ |
| DAST profiles | quick, normal | + comprehensive, custom |
| Blind/OOB confirmation | — | ✅ |
| LLM Top 10 / PQC TLS checks | — | ✅ |
| Organisations, RBAC, SSO/OIDC | Single tenant | ✅ |
| Compliance reports (SOC 2, ISO 27001, PCI DSS…) | — | ✅ |
| Integrations (Jira, ServiceNow, Slack, SIEM…) | — | ✅ |
| IDE plugins | — | ✅ |
| Support | Community (GitHub issues) | Vendor support / POC |

Enterprise is in early access while additional features complete testing.
An interactive demo is opening soon at
[demo.fusensec.dev](https://demo.fusensec.dev); for early access or a
private POC licence, contact **hello@fusensec.dev**.
Marketing and comparison: [fusensec.dev](https://fusensec.dev).

## Configuration

Key settings live in `.env` (web stack) and `config/*.yaml` (engines).
Common ones:

- `SCANNER_MODE=community` — must match this build
- `SCANNER_SECRET_KEY`, `SCANNER_DB_PASSWORD`, MinIO credentials — required
- `SEMGREP_APP_TOKEN` — optional; enables Semgrep Pro, otherwise OSS
- `SCANNER_LLM_ENABLED` / `SCANNER_OLLAMA_HOST` — optional LLM triage
- `SCANNER_AIRGAP=true` — no runtime data downloads (see `docs/AIRGAP.md`)

Never commit `.env`, tokens, auth configs with real credentials, or scan
reports. Use `${env:NAME}` references in auth YAML.

## Development

```bash
pip install -e ".[dev]"
python3 -m pytest tests/ -q
cd web && npm install && npx tsc --noEmit
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports:
[SECURITY.md](SECURITY.md) — please do not open public issues for
vulnerabilities.

## Status

0.1.0 Alpha. APIs, config, and DB schema may change between releases.
Known limitations are tracked in GitHub issues; detection benchmarks are
planned. Feedback and false-positive reports with a minimal reproducer are
especially welcome.

## Licence

AGPL-3.0-or-later — see [LICENSE](LICENSE). Third-party tools and data
(Semgrep, Trivy, Gitleaks, Wappalyzer, Playwright, …) retain their
own licences; see [NOTICE.md](NOTICE.md).
