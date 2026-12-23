<p align="center">
  <img src="assets/logo.png" alt="Fusen" width="180">
</p>

<h1 align="center">Fusen Community</h1>

<p align="center">
  <strong>SAST + DAST + SCA + secrets. Correlated, with proof.</strong><br>
  Open-source application security scanner — CLI and self-hosted GUI.
  Your code and scan data never leave your infrastructure.
</p>

<p align="center">
  <a href="https://github.com/fusensec/fusen-community/actions"><img src="https://github.com/fusensec/fusen-community/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-green.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/status-0.1.0%20Alpha-orange.svg" alt="Alpha">
  <a href="https://fusensec.dev"><img src="https://img.shields.io/badge/website-fusensec.dev-blue.svg" alt="Website"></a>
</p>

<p align="center">
  <a href="#fast-installation">Install</a> ·
  <a href="docs/">Docs</a> ·
  <a href="https://fusensec.dev">Website</a> ·
  <a href="https://demo.fusensec.dev">Enterprise demo</a> ·
  <a href="mailto:hello@fusensec.dev">Enterprise Early Access</a>
</p>

```bash
pip install "fusen-community==0.1.0a4"
fusen setup
fusen doctor
fusen sast ./your-project
fusen dast https://your-app.example.com
```

> ⭐ **Testing the alpha?** A GitHub star helps other AppSec engineers find Fusen, and an issue with any error you hit helps more than a like. Honest bug reports shape the roadmap.

---

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-green.svg)](https://www.python.org/)
[![Docker Compose](https://img.shields.io/badge/docker-compose-blue.svg)](https://docs.docker.com/compose/)
[![CLI: fusen](https://img.shields.io/badge/CLI-fusen-purple.svg)](#fast-installation)
[![Docs](https://img.shields.io/badge/docs-in--app-orange.svg)](#documentation-examples-and-screenshots)

Fusen Community is the open-source, **single-tenant** edition of the Fusen
application security platform. It scans source code and live web applications,
correlates the results, and produces reports with proof attached to findings.

It runs as a CLI tool or as a self-hosted web service (FastAPI + React).
Community includes a single default organisation for dashboard grouping;
multi-organisation RBAC, SSO, licence enforcement, the integration catalog
and compliance reporting are Enterprise-only and are not in this repository.

---

> [!NOTE]
> **Edition guide.** This repository is the Community edition unless stated otherwise. Features marked Enterprise are only in `fusen-enterprise`; Trial is a separate time-limited build.
>
> [!TIP]
> Start with **Fast installation** or **Setup from source**, then follow **Step-by-step** in the in-app Docs page at `/docs` for a guided first scan.
>
> [!IMPORTANT]
> Never commit `.env`, tokens, keys, or customer data. Rotate any credential that appears in chat, tickets, or shell history.

## Complete feature index (what is included)

This index points to every major capability and its guide:

| Area | What is included | Where |
| --- | --- | --- |
| Scanning | SAST (Semgrep-only in Community), DAST, SCA, secrets, container image, API fuzzing, correlation (IaC/Checkov is Enterprise-only) | `README.md` → Features / Advanced capabilities; in-app Docs → engines sections |
| Dashboard | Findings, repositories, risk score, severity/status/source charts, resolve/reopen/accept with expiry, scheduled scans | In-app Docs → Dashboard / Advanced capabilities; `/api/v1/dashboard/*` |
| Login automation | Auth config (`basic`, `form`, `bearer`, `cookie`, `header`), auto-detected username/password fields, recorded steps (JSON), CLI recorder (`fusen record-login`), Chrome/Edge + Firefox recorder extensions | `extensions/chrome-login-recorder/`, `extensions/firefox-login-recorder/`, `config/auth/recorded-login.example.yaml` |
| CI/CD | CLI in pipelines, API keys from GUI, REST examples in curl/Python/JS/PowerShell | In-app Docs → CI/CD + REST API reference |
| Workers | Per-queue concurrency, app-managed balancing, fixed 8 workers in Community/Trial, changeable only in Enterprise | README → Worker concurrency; Admin → Worker pool |
| Deployment | Source-mounted stack, source-free `docker-only/` deployment (public GHCR images: `latest`, `alpha`, `v0.1.0-alpha.4`), TLS with own/Let's Encrypt/self-signed certs, air-gap, unlimited uploads + extraction limits | `cloud/deploy/cloud/`, `cloud/deploy/docker-only/`, `docs/HTTPS.md`, `docs/AIRGAP.md` |
| Enterprise-only | Organisations/RBAC/SSO, licences, compliance, integrations (Jira/ServiceNow/Linear/GitHub Issues/GitLab Issues/Azure Boards), IDE plugins, OOB server, runtime worker scaling | `README.md` → edition table; in-app Docs → OOB section; `cloud/deploy/oob-server/` |
| Future scaling | Distributed CLI agents (planned, not implemented) | `docs/REMOTE_AGENTS.md` |

### Quick env reference

- `SCANNER_MODE` — edition identity (`community` / `enterprise` / `trial`), enforced at startup.
- `SCANNER_RESULT_POLICY` — `honest` (default) or `conservative`.
- `SCANNER_LLM_ENABLED` / `SCANNER_LLM_PROVIDER` / `SCANNER_OLLAMA_HOST` — optional AI triage.
- `SEMGREP_APP_TOKEN` — enables Pro; without it, OSS fallback.
- `SCANNER_MAX_SOURCE_UPLOAD_MB=0`, `SCANNER_MAX_EXTRACT_FILES=0`, `SCANNER_MAX_EXTRACT_MB=0` — unlimited uploads/extraction.
- `SCANNER_AIRGAP=true` — no runtime data downloads.
- `SCANNER_PLAYWRIGHT_AUTO_INSTALL=false` — disable automatic browser download (air-gapped).
- `SCANNER_DAST_LLM_BUDGET_SECONDS=180` — hard cap on AI triage time per DAST scan; remaining findings are kept unenriched.
- `SCANNER_DNS_RESOLVER` — DNS for containers.
- `FUSEN_*_IMAGE` — image tags for `docker-only/` only.

`pyproject.toml` is the only dependency definition; install with `pip install -e .` or `pip install -e ".[enhancements]"`.

## Session expiry

When an API call returns `401` (expired or invalid login cookie), the web UI
now forces a clean redirect to `/login?reason=expired` instead of rendering
pages with empty data. The login page shows "Your session expired. Please sign
in again." and returns you to the page you were on after a successful login.
There is no need to refresh manually or clear the browser.

## DAST reliability and speed

- JavaScript `alert`/`confirm`/`prompt` dialogs are now handled safely. An
  unhandled dialog used to crash Playwright's Node driver mid-scan
  (`Page.handleJavaScriptDialog: Not attached to an active page`), which
  killed the RQ work-horse and left the scan showing no findings.
- AI triage is time-bounded (`SCANNER_DAST_LLM_BUDGET_SECONDS`, default 180 s
  per scan). A slow local model can no longer stall a scan; unprocessed
  findings are kept with their original verdict instead of being dropped.
- The normal DAST profile now uses lighter defaults
  (`field_budget_ms: 20000`, `max_payloads_per_input: 15`,
  `inter_request_delay_ms: 250`, `requests_per_second: 8`) so scans finish
  substantially faster. Use `--profile quick` for the fastest option.

## Client-side library SCA (vulnerable libraries)

DAST checks the JavaScript/CSS libraries a page loads (jQuery, jQuery UI,
Dojo, Font Awesome, Lightbox, …) against known CVEs, using the cascade
Trivy → Retire.js → OSV → NVD (`client_libraries` in the DAST YAML; OSV/NVD
are off by default). Library names/versions come from script filenames,
content banners, the network capture, raw HTML, and the Wappalyzer
fingerprint from tech-stack detection.

> [!IMPORTANT]
> **Use the `normal` profile for library findings.** The `quick` profile
> disables this check twice over: `client_libraries.enabled: false` in
> `config/dastconfig_quick.yaml`, and `client-library-check` requires
> `min_profile="normal"` in the attack taxonomy.
>
> ```bash
> fusen dast https://target.example --profile normal
> ```

### Troubleshooting: libraries detected, but no findings

If the report's tech-stack summary lists libraries (for example
`wapp=5 (Dojo,Font Awesome,Lightbox,jQuery,jQuery UI)`) but there are no
vulnerable-library findings, check `pages_scanned` first:

- **`pages_scanned: 0` means the crawler yielded no page** — typically the
  start URL returned an error page (HTTP 4xx/5xx), a WAF block page, or a
  redirect off-scope. The crawler skips error pages, so per-page checks
  never ran. Fingerprinting still fires on that single error template,
  which is why libraries are *detected* without being *assessed*. This is
  not evidence the libraries are patched. Fix the target URL (scan the
  real application/login path, not an erroring root), allowlist the
  scanner at the WAF, or supply an auth config, then re-scan. The report
  now carries an explicit warning in this case, and landing-page library
  SCA still runs from the fingerprinted versions even when the crawl
  yields zero pages.
- **No version, no CVE match.** A finding needs an exact version from a
  filename (`jquery-1.12.4.min.js`), a banner (`/*! jQuery v1.12.4 */`),
  or fingerprinting. Unversioned bundles cannot be matched.
- **Source/CLI runs need the data files.** Trivy and the Retire.js DB are
  baked into the worker image (`/app/data/retire_db.json`). Running from
  source without Trivy installed and with an empty `.dast_sca_cache/`
  leaves only the online tiers — enable `osv_enabled`/`nvd_enabled`, or
  run the Docker stack, if library findings are missing locally.

## Table of contents

- [Features](#features)
- [Screenshots & example](#screenshots--example)
- [Fast installation](#fast-installation)
- [Minimum system requirements](#minimum-system-requirements)
- [Setup from source](#setup-from-source)
- [CLI: API mode vs local mode](#cli-api-mode-vs-local-mode)
- [CLI vs Docker/GUI version](#cli-vs-dockergui-version)
- [Unified security dashboard](#unified-security-dashboard)
- [LLM analysis (optional)](#llm-analysis-optional)
- [LLM configuration (detailed)](#llm-configuration-detailed)
- [Email delivery](#email-delivery)
- [HTTPS / TLS](#https-tls)
- [Worker concurrency](#worker-concurrency-per-queue)
- [Required resources and scaling](#required-resources-and-scaling)
- [Air-gapped deployment](#air-gapped-deployment)
- [Container image scanning](#container-image-scanning)
- [CI/CD integration (Docker/web version)](#cicd-integration-dockerweb-version)
- [Code overview](#code-overview)
- [Advanced capabilities (all editions)](#advanced-capabilities-all-editions)
- [In-app documentation](#in-app-documentation)
- [Tests](#tests)
- [Repository hygiene](#repository-hygiene)
- [Licence](#licence)
- [Edition mode (`SCANNER_MODE`)](#edition-mode-scanner_mode)

## Screenshots & Example

A quick look at Fusen in action (CLI + web dashboard).

<p align="center">
  <img src="docs/images/cli-scan.svg" alt="Fusen CLI scan example" width="900">
</p>

<p align="center">
  <img src="docs/images/dashboard.svg" alt="Fusen dashboard example" width="900">
</p>

### Example: run your first scan (CLI)

```bash
# 1) Install
pipx install "git+https://github.com/fusensec/fusen-community.git"

# 2) Scan a live target (DAST quick profile)
fusen dast https://demo.example.com --profile quick

# 3) Scan local source code (SAST)
fusen sast /path/to/your/project

# 4) Full scan (SAST + DAST) and save a report
fusen combine /path/to/your/project https://demo.example.com --profile normal -o report.pdf
```

### Example: what a finding looks like

```text
[HIGH] SQL Injection (confirmed)
- Source: DAST  |  CWE-89  |  Endpoint: POST /api/login
- Evidence: payload `id=1' OR '1'='1` returned a valid authenticated response
- Proof: screenshot + request/response captured in the report
- Fix: use parameterized queries; validate and sanitize input
```

> [!TIP]
> Start with a `quick` profile to validate setup, then switch to `normal` for broader coverage. Use the web dashboard (`docker compose up -d`) when you want history, triage, and PDF/JSON/SARIF exports in one place.

## Features

### Scanning engines
- **SAST** — Semgrep only (universal + per-language packs). Community does not
  run Trivy, Gitleaks or language-specific SAST engines during a SAST scan;
  SCA and secrets are available as separate standalone scan types.
- **DAST** — built-in in-band checks for injection/XSS, authentication,
  headers/cookies, clickjacking, default credentials, dangerous methods and
  crypto/TLS configuration. Advanced checks belong to Enterprise.
- **SCA** — dependency CVEs from package manifests (Trivy in SAST; Retire.js /
  OSV / NVD for client-side libraries in DAST).
- **Secrets** — Gitleaks + Trivy secret rules, with review to avoid example values.
- **Correlation** — matches SAST and DAST findings on CWE, route and parameter
  overlap and records correlated findings in reports.

### Profiles and configuration
- Two DAST profiles: `quick` and `normal`. Deeper profiles belong to
  Enterprise. Config keys for removed features remain for compatibility but
  are disabled.
- YAML configuration under `config/` for SAST and each DAST profile, plus
  `-openai` variants for LLM-backed report enrichment.
- Baseline, suppressions, CI failure thresholds and SARIF export in the CLI.

### Reports
- PDF, JSON and SARIF from both engines.
- Split SAST/DAST reports and a correlated PDF in the cloud service.
- PoC screenshots captured for visual findings and attached to reports.

### Web service
- Signup with business-email/disposable-email checks, email verification,
  password reset, TOTP MFA (with backup codes), rate limiting.
- User-scoped API keys (read/scan/admin scopes) for CI and automation.
- Dashboard, scan submission (upload / URL / combined), scan list and detail,
  admin scans/feedback/support tickets, account page
  with JSON data export and account deletion.
- LLM triage via Ollama (default) or any OpenAI-compatible endpoint such as
  OpenRouter; can be disabled, in which case scans run evidence-only.

### Not included in this edition
Multi-organisation RBAC and invites, SSO/OIDC, licence enforcement, service
accounts, compliance reports (SOC 2 / ISO 27001 / PCI DSS / HIPAA / GDPR /
NIST CSF / CIS), and the full integration catalog.

---

### Upload size

Source archive uploads have no size limit in this edition
(`SCANNER_MAX_SOURCE_UPLOAD_MB=0`, nginx `client_max_body_size 0`). Exclude
`node_modules`, `.git`, virtualenvs and build output for faster scans.

## Fast installation

### CLI via pip (PyPI Alpha)

```bash
pip install "fusen-community==0.1.0a4"
fusen --help
# or: python main.py --help
```
Alpha is on PyPI; pin the exact version above (do not use `--pre`, which
can pull prerelease dependencies). Git/source install also works. To build a
wheel yourself from a checkout:
```bash
pip install build
python -m build --wheel --outdir dist
pip install dist/fusen_community-*.whl
```

### Whole product via Docker (public prebuilt GHCR images)

Copy only three files to the server — from `cloud/deploy/docker-only/`:
`docker-compose.yml`, `.env.example`, `deploy.sh`.

```bash
cd /opt/fusen
cp .env.example .env && nano .env && chmod 600 .env
bash deploy.sh
```

Prebuilt GHCR images are **published and public** (anonymous pull, no
login): `ghcr.io/fusensec/fusen-community-{api,web,worker}` with tags
`latest`, `alpha` and `v0.1.0-alpha.4`. The docker-only path above works
today; pin `v0.1.0-alpha.4` in `.env` (`FUSEN_*_IMAGE`) for reproducible
deploys, or use `latest`/`alpha` to track Alpha. Building from a source
checkout (`cloud/deploy/cloud/`) also works. Full details:
`cloud/deploy/docker-only/README.md`.

---

## Minimum system requirements

| Deployment | CPU | RAM | Disk | Required software |
| --- | --- | --- | --- | --- |
| CLI scanner | 4 vCPU | 8 GB (16 GB for large DAST) | 20 GB free | Python 3.10-3.13, Playwright Chromium |
| Docker / self-hosted | 4 vCPU | 8 GB | 30 GB free | Docker Engine 24+, Docker Compose v2 |

> **LLM/Ollama is not included in the specs above.** Those are the base
> Fusen requirements (scanner, API, web, database); scans work without an
> LLM, with evidence-only findings. If Ollama runs on the same host, add
> the model's RAM/VRAM on top (about 5 GB for an 8B model, 10-12 GB for
> 16B Q4). A small GPU (for example 2 GB VRAM) will make LLM triage slow
> and lengthen scans; a separate Ollama host is recommended for normal
> or comprehensive DAST.

Network requirements: outbound HTTPS for vulnerability databases (Trivy), Semgrep registry (Pro/registry packs), SMTP provider and any LLM endpoint. In air-gapped mode use `SCANNER_AIRGAP=true` and pre-load databases. Ports used by the stack: `3000` (web, public), `8000` (API, internal), `5432` (Postgres), `6379` (Redis), `9000` (MinIO) — only `3000` should be exposed publicly behind TLS.

## Setup from source

> **Semgrep OSS is the default engine; Pro is opt-in.** `config/sastconfig.yaml` ships with `use_pro: false`. With a Semgrep App token, the worker installs and uses Semgrep Pro. With no token, scans automatically fall back to the free OSS engine — nothing else to configure, and no error.

**To enable full Pro functionality, just add the token:**
1. Paste your token in `.env`: `SEMGREP_APP_TOKEN=<your-token>` (get one at semgrep.dev).
2. Restart/recreate the worker: `docker compose up -d --force-recreate worker`. The worker installs the Pro engine at runtime and subsequent scans use Pro.
3. To enable Pro at *image build* instead (optional), set `SKIP_SEMGREP_PRO=0` and rebuild the worker — the token is then required at build time too.

If the token is empty or invalid, `fallback_to_oss: true` retries the scan once with the OSS engine and logs a warning, so scans still complete.

**Where the mode is controlled:** the worker loads `config/sastconfig.yaml` at runtime; its `semgrep.use_pro` value overrides the built-in default. To force OSS always, set `use_pro: false` there. In the Compose (source) deployment `config/` is bind-mounted to `/app/config`, so edit the file on the host and restart the worker (no rebuild). In a docker-only/prebuilt-image deployment the config is baked in, so the worker image would need a rebuild after editing.

If you see `Failed to find semgrep-core-proprietary` / `semgrep scan --pro`, the config on that machine is stale or the token is missing — verify `config/sastconfig.yaml` and restart the worker; the fallback should then log a warning and complete with OSS.


> **Playwright / DAST in Docker:** the worker image installs Chromium from the resolved Playwright version at build time, so the base image tag and the pip version do not need to match. Browsers are installed automatically on first local use as well. Playwright 1.61+ is the supported floor; newer Operating Systems may need a newer Playwright, which a range permits. Local CLI installs use `playwright>=1.61.0` in `pyproject.toml`; the matching browser is installed automatically on the first DAST run; set `SCANNER_PLAYWRIGHT_AUTO_INSTALL=false` in air-gapped environments to disable this and pre-install the browser.

### Optional CLI enhancements

Core scanning works with the base install. Wappalyzer fingerprints (~1,400
technologies vs ~125 built-in) and the SQL tamper framework are optional
(Bandit, gosec, Brakeman and Checkov/IaC are Enterprise-only, not Community
enhancements):

```bash
python -m pip install -e ".[enhancements]"
```

`pyproject.toml` is the authoritative package definition used by
`pip install -e .` (or the pinned PyPI Alpha above).

### 1. Prerequisites
- Python 3.11+
- Node 18+ (only for building the web UI from source)
- Docker + Docker Compose v2 (for the hosted stack)
- 4 vCPU / 8 GB RAM recommended; add 2 GB swap for the worker.

### 2. Local CLI install

```bash
cd fusen-community
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
pip install -r cloud/deploy/cloud/requirements-cloud.txt
playwright install chromium          # optional — auto-installs on first DAST run
```

Check the CLI:

```bash
python main.py --help
```

Run a scan:

```bash
# SAST on a source directory
python main.py sast /path/to/source --profile normal --format pdf,sarif

# DAST against an authorised target
python main.py dast https://app.example.com --profile quick

# Both, correlated (single combined report)
python main.py combine /path/to/source https://app.example.com \
  --profile normal
```

Useful flags: `--format`, `-o/--output`, `--baseline`,
`--write-baseline`, `--suppressions`, `--fail-on`, `--fail-on`,
`--dast-config` overrides the profile with an explicit YAML file;
authenticated DAST configs live in `config/auth/` and reference secrets via
`${env:NAME}`.

### 3. Self-hosted stack with Docker

```bash
cd fusen-community/cloud/deploy/cloud
cp .env.example .env

python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # secret key
python3 -c "import secrets; print(secrets.token_urlsafe(16))"   # MinIO user
python3 -c "import secrets; print(secrets.token_urlsafe(32))"   # MinIO password

nano .env
chmod 600 .env
```

At minimum set:

```dotenv
# Edition — must match this Community build
SCANNER_MODE=community
SCANNER_ENVIRONMENT=dev
SCANNER_PUBLIC_URL=http://localhost:3000
SCANNER_SECRET_KEY=<the-48-char-value>

# Database / Redis
SCANNER_DB_USER=scanner
SCANNER_DB_NAME=scanner
SCANNER_DB_PASSWORD=<db-password>
SCANNER_DATABASE_URL=postgresql+asyncpg://scanner:<db-password>@postgres:5432/scanner
SCANNER_REDIS_URL=redis://redis:6379/0

# Object storage
SCANNER_S3_ENDPOINT=http://minio:9000
SCANNER_S3_ACCESS_KEY=<minio-user>
SCANNER_S3_SECRET_KEY=<minio-password>
SCANNER_S3_BUCKET_UPLOADS=scanner-uploads
SCANNER_S3_BUCKET_REPORTS=scanner-reports

# Email (empty SMTP host = console fallback for local dev)
SCANNER_SMTP_HOST=
SCANNER_EMAIL_CONSOLE_FALLBACK=true

# Scanner behaviour
SCANNER_RESULT_POLICY=honest
SCANNER_DAST_PROFILE=normal
SCANNER_AIRGAP=false
SCANNER_DNS_RESOLVER=1.1.1.1
```
The `FUSEN_*_IMAGE` variables in `.env.example` are only used by the
source-free `docker-only` deployment; this source-mounted stack builds its own
`fusen-cloud-*` images and ignores them.

Start and inspect (from the deploy directory):

```bash
cd cloud/deploy/cloud
docker compose up -d
docker compose ps
docker compose logs -f api worker
```

Expected services: `postgres`, `redis`, `minio`, `api`, `web`, `worker`,
`scheduler`, `data-refresh`. The API container runs Alembic migrations on
boot. The UI is served on `http://localhost:3000`; the API is internal on
port 8000.

### 4. First steps in the UI
1. Open `http://localhost:3000` and register. Community uses open
   self-registration; no first-admin env var is required.
2. In development the verification code is printed to the API log
   (`email_console_fallback=true`). With SMTP configured it arrives by email.
3. Enable MFA on the Account page (recommended).
4. Open **New scan**, choose Upload archive / Scan URL / Combined, pick a
   profile and submit.
5. Open the scan detail page to review findings, PoC screenshots, verdicts
   and report downloads.
6. Admin can review scans, feedback and support tickets; worker
   concurrency is set with SCANNER_WORKER_CONCURRENCY.

### 5. Production notes
- Set `SCANNER_ENVIRONMENT=prod`, `SCANNER_DEBUG=false`, a fresh secret key,
  real MinIO credentials, and SMTP settings. Leave
  `SCANNER_EMAIL_CONSOLE_FALLBACK=false`.
- Put Caddy/nginx in front with TLS and proxy to the `web` container. Set
  `SCANNER_PUBLIC_URL` and `SCANNER_CORS_ORIGINS` to the final HTTPS URL.
- Keep `.env` at mode `600` and never commit it.
- Persistent state lives in named volumes: `pg_data`, `redis_data`,
  `minio_data`, `trivy_cache` and `scanner_data`.
- `data-refresh` updates the Trivy DBs in online installs; images contain a
  baked copy for offline use.

### 6. Updating
```bash
git pull
cd cloud/deploy/cloud
docker compose build api worker web
docker compose up -d
```
Python files are copied into the images, so a rebuild is required after code
changes.

---

## Automatic login recorder
### Browser extension recorder (GUI)

For a fully point-and-click flow, install the bundled Chrome/Edge extension in
`extensions/chrome-login-recorder/` (Developer mode → Load unpacked), or the
Firefox add-on in `extensions/firefox-login-recorder/` (about:debugging →
Load Temporary Add-on). Click its
icon → Start recording, log in to the target, Stop, then **Copy steps JSON**.
In Fusen's New Scan → Scan Options → Authenticated scan → form, click **Record
with browser** / **Paste from clipboard** to load the steps. Passwords are
never recorded; add them via `${env:VAR}` placeholders if needed.


Instead of typing recorded steps manually, use the CLI on your own machine to
record them while you log in:

```bash
python -m pip install -e .
playwright install chromium
fusen record-login https://app.example.com/login -o fusen-recorded-auth.yaml
```

A Chromium window opens. Log in normally, then press Enter in the terminal.
Fusen records clicks, fills, selects, checks and Enter presses, skips password
values, and writes `fusen-recorded-auth.yaml` (chmod 600). The command also
prints the steps JSON — paste it into **New Scan → Scan Options → Authenticated
scan → form → Recorded steps**. Add passwords via `${env:VAR}` placeholders if
the flow needs them; never commit the generated file.

The web UI cannot open a browser on your local machine, so recording is a
local CLI action; the resulting steps are used by GUI/API scans.

## CLI: API mode vs local mode

`--repo-name` (or `FUSEN_REPO_NAME`) is **required only for SAST** (matching the
GUI, where SAST needs a repository name). For DAST, image, SCA, secrets, IaC and
combined scans, leaving it empty derives a name from the target URL host, image
reference or source filename. It groups scans and findings in the dashboard.

- **Local mode (default):** if `--server` / `--api-key` are omitted, the CLI
  scans locally, writes report files, and prints a notice that nothing is stored
  in the cloud database.
- **API mode:** pass both `--server` and `--api-key` to run the scan through the
  REST API. The scan is saved in Postgres/MinIO, appears in the web dashboard,
  and reports are downloaded locally. Generate the key in the GUI:
  Account → API keys (`read`/`scan` scope; `admin` only for admin endpoints).

```bash
# Local: files only, no DB storage
fusen sast ./src --repo-name my-api --format pdf,sarif -o sast.pdf

# API: stored in the DB and visible in the GUI
fusen sast ./src --repo-name my-api \
  --server http://localhost:3000 --api-key fusen_... --format pdf,sarif -o sast.pdf

# Enterprise/Trial org-scoped API scan
fusen dast https://staging.example.com --repo-name staging \
  --server http://localhost:3000 --api-key fusen_... \
  --org-id 0f1d... --profile normal -o dast.pdf

# Container image via the API
fusen image redis:7-alpine --repo-name infra-images \
  --server http://localhost:3000 --api-key fusen_... -o image.json
```

`--org-id` is optional; Enterprise/Trial require an organisation for GUI scans,
so set it there when automating. In Community the default org is assigned
automatically. The CLI polls the scan until completion, downloads PDF/JSON
(and SARIF with `--format sarif`), and honours `--fail-on` / `--fail-on`.

## CLI vs Docker/GUI version

| | CLI (`python main.py ...` / `fusen`) | Docker/GUI web stack |
|---|---|---|
| Best for | Local runs and CI/CD gating | Team/self-hosted platform, GUI triage, history |
| Data storage | No DB; writes report files to disk (`-o`) | Stores scans/findings/reports in Postgres/MinIO |
| CI/CD integration | Native: exit codes, `--fail-on` thresholds, SARIF/JSON/PDF output | API-driven: create scan, poll status, download JSON/SARIF via API key |
| Auth | None (local process) | User accounts + GUI-generated API keys with scopes |
| Reports/UI | Files only | Web GUI + downloadable PDF/JSON/SARIF reports |
| When to pick | Simple pipeline gate / local developer scan | Shared dashboard, audit trail, multi-user access, scheduled/managed scans |

> **Standalone SCA / secrets scans:** upload-based `sca` and `secrets` scans run only their own engine (Trivy `vuln` for SCA; Gitleaks for secrets), skipping Semgrep and the other engine. They produce a normal report and are much faster than a full SAST scan. If they appear queued for a long time, check the worker logs and `SCANNER_WORKER_CONCURRENCY` — the worker processes one job at a time by default.

## Unified security dashboard

All editions include a complete dashboard: a vulnerabilities view with filtering
by severity, status, source, repository/URL and free-text search; resolve or
reopen findings with notes; a repositories view grouping scans by repo/URL with
risk scores; and a main dashboard with risk score, severity breakdown and
per-organisation rollup. Organisations are available in all editions (Community
includes a lightweight version). Admins see all scans and findings; regular users
see their own plus findings from organisations they belong to.

API: `/api/v1/dashboard/summary`, `/dashboard/findings`,
`/dashboard/findings/{id}/status`, `/dashboard/repositories`,
`/dashboard/organizations`. A finding status is OPEN, RESOLVED or FALSE_POSITIVE.
Risk score is computed from open findings (CRITICAL=10, HIGH=7, MEDIUM=4, LOW=1,
capped at 100).

**Container image references:** use an OCI image reference or a mounted tar
path, not a web URL. Valid examples: `redis:7-alpine`,
`docker.io/library/nginx:latest`, `ghcr.io/org/image:tag`,
`/app/data/image.tar` (a `.tar` saved with `docker save` and mounted into the
worker). A Docker Hub profile page such as `https://hub.docker.com/u/<name>` is
not an image reference and is rejected with a clear error.

### Private registry images

Public images work with a plain ref. For a **private GHCR** image, either scan
a saved tar (see local images) or give Trivy credentials through the worker
environment:

```env
TRIVY_USERNAME=<github-username>
TRIVY_PASSWORD=<github-pat-with-read:packages>
```

Recreate the worker after changing `.env`, then use
`ghcr.io/your-org/your-image:tag` as the image reference. Keep `.env` chmod 600.

## LLM analysis (optional)

Scans work without an LLM. To enable report analysis, run an Ollama (or
OpenAI-compatible) server reachable **from the worker container** and set:

```env
SCANNER_LLM_ENABLED=true
SCANNER_LLM_PROVIDER=ollama
SCANNER_OLLAMA_HOST=http://localhost:11434
SCANNER_LLM_MODEL=deepseek-coder-v2:16b
```

`SCANNER_LLM_BASE_URL` is also accepted as an alias for `SCANNER_OLLAMA_HOST`
when the provider is `ollama`. Note that `localhost` inside the worker is the
container itself — use a LAN IP, `host.docker.internal`, or a compose service
name.

**Models:** by default the model names come from `config/sastconfig.yaml`
(`llm.model`, `llm.model_triage/patch/summary`) and `config/dastconfig.yaml`
(`llm.model`, `llm.model_dast`, etc.). The cloud worker loads the matching file
for each scan type. You can override any of them explicitly in `.env` —
the override wins only when you set the variable:

```env
SCANNER_LLM_MODEL=llama3.1:8b                  # optional override
SCANNER_LLM_MODEL_DAST=qwen2.5:14b             # optional DAST override
SCANNER_LLM_MODEL_TRIAGE=                      # empty -> config file value
SCANNER_LLM_MODEL_PATCH=
SCANNER_LLM_MODEL_SUMMARY=
```

Leaving the variables unset uses the config-file values. The configured model
must exist on the Ollama server (health check probes it before each scan);
otherwise reports fall back to `none (evidence-only)`. For large local models (e.g. 16B on CPU), the first request can exceed the
default 120-second timeout. Set `SCANNER_LLM_TIMEOUT_MS=600000` in `.env` and
pre-warm the model on the Ollama host (`ollama run <model> hi`) before scanning.

Check with:

```bash
docker compose exec worker sh -c 'curl -s http://localhost:11434/api/tags'
docker compose logs worker | grep -i 'LLM\|health'
```

## LLM configuration (detailed)

Report analysis is optional. Scans work without an LLM and are marked `none (evidence-only)`.

**Environment variables** (`.env` in `cloud/deploy/cloud/`):

| Variable | Meaning | Example |
| --- | --- | --- |
| `SCANNER_LLM_ENABLED` | Master switch | `true` |
| `SCANNER_LLM_PROVIDER` | `ollama` or `openai` (OpenAI-compatible) | `ollama` |
| `SCANNER_OLLAMA_HOST` | Ollama endpoint reachable from the worker | `http://localhost:11434` |
| `SCANNER_LLM_BASE_URL` | OpenAI-compatible base URL; alias for Ollama host when provider=ollama | `https://openrouter.ai/api/v1` |
| `SCANNER_LLM_API_KEY` | Key for OpenAI-compatible providers | `sk-or-...` |
| `SCANNER_LLM_MODEL` | Default model (fallback for all purposes) | `deepseek-coder-v2:16b` |
| `SCANNER_LLM_MODEL_TRIAGE` / `_PATCH` / `_SUMMARY` / `_DAST` | Per-purpose overrides; empty = config-file/default | `qwen2.5:14b` |
| `SCANNER_LLM_TIMEOUT_MS` | Request timeout; large local models need more than 120s | `600000` |
| `SCANNER_LLM_MIN_SEVERITY_FOR_TRIAGE` | Lowest severity sent for LLM triage | `MEDIUM` |
| `SCANNER_LLM_CONTEXT_WINDOW` / `SCANNER_LLM_TEMPERATURE` / `SCANNER_LLM_MAX_RETRIES` | Generation tuning | `16384` / `0.1` / `3` |

**Model source:** model names are read from `config/sastconfig.yaml` (`llm:` block) for SAST/SCA/secrets and `config/dastconfig*.yaml` (`llm:` block) for DAST. An explicitly set `SCANNER_LLM_MODEL*` variable overrides the config file. Leaving the variable unset uses the config file. The health check probes the default model, so it must exist on the server (`ollama pull <model>`).

Examples:

```bash
# Ollama on another host on your LAN
SCANNER_LLM_ENABLED=true
SCANNER_LLM_PROVIDER=ollama
SCANNER_OLLAMA_HOST=http://localhost:11434
SCANNER_LLM_MODEL=deepseek-coder-v2:16b
SCANNER_LLM_TIMEOUT_MS=600000
```

```bash
# OpenRouter
SCANNER_LLM_ENABLED=true
SCANNER_LLM_PROVIDER=openai
SCANNER_LLM_BASE_URL=https://openrouter.ai/api/v1
SCANNER_LLM_API_KEY=<your-key>
SCANNER_LLM_MODEL=meta-llama/llama-3.3-70b-instruct
```

Verify from the worker container:

```bash
docker compose exec worker sh -c 'curl -s http://localhost:11434/api/tags'
docker compose logs worker | grep -i LLM
```

External references: Ollama (https://ollama.com/docs), OpenRouter (https://openrouter.ai/docs), OpenAI API (https://platform.openai.com/docs).

## Email delivery

Verification, password-reset and notification emails need outbound SMTP.

- **Local testing / no domain:** leave `SCANNER_SMTP_HOST=` empty with
  `SCANNER_EMAIL_CONSOLE_FALLBACK=true`; links are printed in `docker logs api-1`.
- **Real email (recommended):** use a working SMTP account (relay or your mail
  provider). Set `SCANNER_SMTP_HOST`, `SCANNER_SMTP_PORT` (`587` for STARTTLS,
  `465` for implicit TLS), `SCANNER_SMTP_USER`/`SCANNER_SMTP_PASSWORD`,
  `SCANNER_SMTP_FROM`, and `SCANNER_SMTP_USE_TLS=true`, then restart the API.
  Deliverability (SPF/DKIM/DMARC) is handled by the provider you use.

Set `SCANNER_DNS_RESOLVER` in `.env` if your organisation uses an internal DNS
server for SMTP hostname resolution.

## HTTPS / TLS

Fusen serves HTTP internally; terminate TLS at a reverse proxy. Full guide with
Caddy, your own certificate, self-signed generation, certbot, renewal and
troubleshooting: `docs/HTTPS.md`. Example configs:
`cloud/deploy/cloud/Caddyfile.example` and
`cloud/deploy/cloud/nginx-https.conf.example`.

Quick start (Caddy + Let's Encrypt):

```bash
# DNS: fusen.example.com -> VPS IP; open ports 80/443
sudo apt install -y caddy
sudo tee /etc/caddy/Caddyfile >/dev/null <<'EOF'
fusen.example.com {
  encode gzip
  reverse_proxy 127.0.0.1:3000
  header {
    Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
  }
}
EOF
sudo systemctl reload caddy
openssl s_client -connect fusen.example.com:443 -servername fusen.example.com </dev/null 2>&1 | grep 'Verify return code'
```

Set `SCANNER_PUBLIC_URL=https://fusen.example.com` in `.env` and keep the web
container bound to `127.0.0.1:3000:80` so HTTP is not publicly exposed. For a
self-signed lab certificate:

```bash
sudo openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
  -keyout /etc/ssl/fusen/privkey.pem -out /etc/ssl/fusen/fullchain.pem \
  -subj "/CN=fusen.internal" -addext "subjectAltName=DNS:fusen.internal"
```

Then point Caddy (`tls /path/fullchain.pem /path/privkey.pem`) or nginx at those
files. Import the certificate into client trust stores to remove browser warnings.

## Edition mode (`SCANNER_MODE`)

`SCANNER_MODE` tells the running stack which edition it is. Use the value that
matches the repository/image you deployed; do not copy it between editions.

| Edition | Value | Behavior |
| --- | --- | --- |
| Community | `community` | Open self-registration, fixed worker pool (1 per queue, 8 total), no quotas, no integrations/IDE plugins. |
| Enterprise | `enterprise` | Organisations, RBAC/SSO, integrations, IDE plugins; worker concurrency can be changed at runtime in Admin. |
| Trial | `trial` | Time-limited/quota-based evaluation build; fixed worker pool; advanced features enabled by the Trial licence/quota model. |

Other scanner settings that are commonly confused with edition mode:
- `SCANNER_RESULT_POLICY=honest` — reporting policy, not an edition flag.
- `SCANNER_DAST_PROFILE=normal` — default DAST preset.
- `SCANNER_RETENTION_ENABLED=true` — retention scheduler.

If `SCANNER_MODE` is wrong (for example `trial` in a Community deployment),
the product still scans, but edition-gated features such as runtime worker
concurrency will stay locked.

### Result policy values

`SCANNER_RESULT_POLICY` controls reporting only:

| Value | Behavior |
| --- | --- |
| `honest` (default, recommended) | Report every finding with its real severity; no silent downgrades or drops. |
| `conservative` | Legacy confidence caps and disclosures; opt-in only. |

Any other value falls back to `honest`.

Edition guard: each build has a fixed edition. `SCANNER_MODE` must match it;
the API, CLI and worker supervisor refuse to start on a mismatch (for example,
a Community build with `SCANNER_MODE=enterprise` exits with a clear error).

## Worker concurrency (per queue)

The default pool is **1 worker per queue** (8 queues → **8 worker processes**). In this edition `SCANNER_WORKER_CONCURRENCY` is ignored — the pool stays fixed at 1 worker per queue. **Only Enterprise honours this setting and allows runtime changes** via Admin → Worker pool; Community and Trial show the fixed default read-only. The supervisor spawns/stops worker subprocesses to match each queue within ~15 seconds; no container restart is required. Total parallel scans = sum of the per-queue counts across all running supervisors.

Future distributed CLI agents are documented in `docs/REMOTE_AGENTS.md` (planned, not yet implemented).


The worker pool size can be adjusted at runtime from **Admin console -> Worker pool**
(1-16 workers); the worker supervisor applies the change within ~15 seconds.
`SCANNER_WORKER_CONCURRENCY=1` in `.env` only sets the initial value on startup.
Admins can also use `PUT /api/v1/admin/worker-concurrency` with
`{"concurrency": 4}`.

## Required resources and scaling

| Component | Minimum | Recommended per active worker |
| --- | --- | --- |
| CLI scanner | 2 vCPU / 4 GB | 1 vCPU / 2 GB for SAST/SCA/secrets/IaC; 2 vCPU / 4 GB for DAST/image |
| API + web + DB/Redis/MinIO | 4 vCPU / 8 GB / 30 GB disk | Keep on its own VM for production |
| Worker host | 1 vCPU / 2 GB per worker slot | DAST workers need more CPU/RAM for Chromium |
| Ollama (if enabled) | 5 GB for 8B model, 10-12 GB for 16B Q4 | Dedicated host; see below |

Sizing examples (total parallel scans = sum of per-queue workers):

| VPS | Suggested total workers |
| --- | --- |
| 4 vCPU / 8 GB | 2-4 |
| 8 vCPU / 16 GB | 4-8 |
| 16 vCPU / 32 GB | 8-16 |

Worker counts are fixed in this edition at **1 per queue** (`scanner`, `sast`, `dast`, `sca`, `secrets`, `combined`, `image`, `iac`) = 8 processes. `SCANNER_WORKER_CONCURRENCY` is the startup value for each queue. Runtime changes require Enterprise; adding a second worker VM with the same Redis/DB/MinIO still doubles capacity.

### Ollama under concurrent load

Every worker that performs LLM triage creates its own client and makes its own health-check + chat requests. Ollama **queues** requests beyond its configured parallelism; it does not scale automatically with worker count. For many simultaneous scans:

- Run Ollama on a **dedicated host** with enough RAM for the loaded model(s).
- Set `OLLAMA_NUM_PARALLEL` (e.g. 2-4) and `OLLAMA_MAX_LOADED_MODELS` on the Ollama host.
- Prefer an 8B model for concurrent workers; a 16B Q4 model needs ~10-12 GB RAM and is slower. 70B needs 40 GB+ or an external provider.
- Raise `SCANNER_LLM_TIMEOUT_MS=600000` and keep `SCANNER_LLM_MIN_SEVERITY_FOR_TRIAGE=MEDIUM`.
- Alternatively use an OpenAI-compatible provider (OpenRouter, Groq, OpenAI) to offload capacity.

Scans still work without Ollama — findings are evidence-only.

### Archive limits

`SCANNER_MAX_SOURCE_UPLOAD_MB=0` means no upload cap. Extraction safety limits are separate: `SCANNER_MAX_EXTRACT_MB` and `SCANNER_MAX_EXTRACT_FILES`. Both default to `500 MB` and `10,000` files, and can be set to `0` for unlimited. If you hit `Archive contains too many files`, set:

```env
SCANNER_MAX_EXTRACT_MB=0
SCANNER_MAX_EXTRACT_FILES=0
```

Then restart the worker. Exclude `node_modules`, `.git`, `venv`, `build` and `dist` from archives for faster scans.

## Air-gapped deployment

`SCANNER_AIRGAP=true` disables all runtime scanner-data downloads. Preload the
`trivy_cache` (and `scanner_data` for Enterprise) volumes while online, then
switch the flag on. Full procedure, backup steps and troubleshooting:
`docs/AIRGAP.md`.

## Container image scanning

Scan a container image (reference or saved tar) for CVEs and secrets:

```bash
fusen image repo/name:tag --no-llm --format pdf,sarif
```

In the GUI, choose **New scan → Container image**. See `docs/IMAGE_SCANNING.md`.

## CI/CD integration (Docker/web version)

The Docker/self-hosted web stack can be used from CI/CD. Create an API key in the GUI: **Account -> API keys -> Create API key** (choose a scope; the key is shown once).

**Scopes (access customization):**
- `read` — read scans/reports/queue status.
- `scan` — create/cancel scans + read (recommended for CI).
- `admin` — admin endpoints (admin accounts only).

**Auth:** send the key as `Authorization: Bearer <fusen_...>`.

**Typical pipeline flow:**
```bash
# 1) Create a scan (source archive upload)
curl -sS -X POST "$FUSEN_URL/api/v1/scans/upload" \
  -H "Authorization: Bearer $FUSEN_API_KEY" \
  -F "file=@source.zip" \
  -F "scan_type=sast"

# 2) Poll scan status
curl -sS "$FUSEN_URL/api/v1/scans/$SCAN_ID" \
  -H "Authorization: Bearer $FUSEN_API_KEY"

# 3) Download machine-readable report (json/sarif/pdf)
curl -sS -L "$FUSEN_URL/api/v1/scans/$SCAN_ID/report?format=sarif" \
  -H "Authorization: Bearer $FUSEN_API_KEY" -o fusen.sarif
```

Use `format=json` or `format=sarif` for CI artifacts/gating. The web/API version stores scans, findings and reports in Postgres/MinIO and exposes them in the GUI; use API keys (not browser sessions) for automation.

## Code overview

```
main.py                  CLI entry point: sast | dast | all
config/                  SAST + 4 DAST profile YAMLs, auth examples, settings.py
core/                    Finding models, enums, exceptions, progress reporting
shared/                  LLM clients/prompts, severity/verdict policy,
                         suppression, reporting helpers, Trivy runner
sast/                    Orchestrator, runners, reachability, reporting
dast/                    Scanner + 56-check taxonomy, injectors, confirmer,
                         crawler/browser, SCA, auth and reporting
correlation/             Pairwise engine, scoring and models
cloud/
  api/                   FastAPI app, deps, 10 route modules, Pydantic schemas
  db/                    SQLAlchemy models, session, 14 Alembic migrations
  services/              Auth, scans, email, MFA, API keys,
                         reports, storage, notifications, retention, LLM
  worker/                RQ worker, scan runner, scheduler, data refresh
  deploy/cloud/          Dockerfile.api, Dockerfile.worker, compose, alembic.ini
web/                     React + Vite + TypeScript single-page app
tests/                   36 pytest modules + conftest (xfail registry)
```

Key entry points:
- CLI dispatch: `main.py:837+` (`sast`, `dast`, `all`).
- DAST pipeline: `dast/scanner.py` `_run_pipeline()`.
- SAST orchestration: `sast/orchestrator.py` `SastOrchestrator.run()`.
- API factory: `cloud/api/app.py` `create_app()`.
- Scan execution: `cloud/worker/runner.py` `execute_scan()`.

---

## Advanced capabilities (all editions)

- **Repeat-scan reconciliation:** rescanning the same repo/URL auto-resolves findings fixed since the previous scan (matched by rule + location/URL), keeps them in history, and records New/Fixed counts in the scan summary and scan detail page.

- **Schedules:** `GET/POST/PATCH/DELETE /api/v1/schedules` — recurring scans with a simple `M H * * *` cron; the worker scheduler enqueues due scans. Source scans may use a local path mounted into the worker.
- **SBOM export:** `GET /api/v1/scans/{id}/report?format=sbom` — CycloneDX JSON with full component inventory (name/version/purl/licenses) plus linked vulnerabilities; GUI Download SBOM button on scan detail; CLI --format sbom.
- **License scanning:** Trivy `license` scanner is enabled in `config/sastconfig.yaml`; findings use `LICENSE:` rule IDs with a deny/allow policy block.
- **Risk acceptance:** `PATCH /api/v1/dashboard/findings/{id}/status` accepts `ACCEPTED` with `accepted_until`, `accepted_by` and `accept_reason`.
- **IaC scanning (Enterprise only):** Checkov configuration scanning is not in Community; `fusen iac` in Community prints an Enterprise-feature message.
- **API fuzzing:** optional `fuzz.enabled: true` in `config/dastconfig.yaml`; `fuzz.max_requests` caps the request budget. Reports 5xx responses and reflected probe payloads.
- **Recorded login sequences:** `auth.login.steps` in an auth config (or `scan_config.auth`) replays `fill`, `click`, `select`, `check`, `press`, `navigate`, `wait`, `wait_for`, `expect_url` steps. Example: `config/auth/recorded-login.example.yaml`.

## In-app documentation

The web UI has a **Docs** page (header navigation) with the full product guide:
CLI commands and flags, GUI workflows, CI/CD integration (CLI and API-driven),
token generation and scopes, SAST/DAST/YAML and `.env` configuration, integrations,
extension points and troubleshooting. It opens with an edition-availability table
showing which capabilities exist in Community, Enterprise and Trial.

## Tests

```bash
python3 -m pytest tests/ -q
# 188 passed, 43 xfailed

cd web
npm install
npx tsc --noEmit
```

`tests/conftest.py` marks 43 legacy/removed-feature tests as `xfail`; they assert helper names
and severity rules from before the honest-policy refactor and are kept for
reference. See `tests/README.md`.

---

## Repository hygiene
- No `.env`, tokens, customer reports or deployment artifacts are included.
- Example auth configs use `${env:NAME}`; never put real credentials in YAML.
- The tree has no Git history — initialise a fresh repository when publishing.

<!-- fusen-cla-contributing -->
## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md)
first: every outside contribution must be covered by the
[Individual Contributor License Agreement](CLA.md) before merge, so the
project can remain AGPL while the Maintainer also offers Fusen
Enterprise under proprietary terms. Report security issues privately —
see CONTRIBUTING.md — not in public issues.

## Licence
AGPL-3.0-or-later; see `LICENSE`.
