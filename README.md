# Fusen Community

Fusen Community is the open-source, **single-tenant** edition of the Fusen
application security platform. It scans source code and live web applications,
correlates the results, and produces reports with proof attached to findings.

It runs as a CLI tool or as a self-hosted web service (FastAPI + React).
There is no organisation/tenant model, SSO, licence system, integration
marketplace or compliance-framework reporting in this repository.

---

## Features

### Scanning engines
- **SAST** — Semgrep (universal + per-language packs), Trivy (SCA + secrets)
  and Gitleaks. Community keeps this baseline only; extra language-specific
  engines belong to Enterprise/Trial.
- **DAST** — built-in in-band checks for injection/XSS, authentication,
  headers/cookies, clickjacking, default credentials, dangerous methods and
  crypto/TLS configuration. AI/LLM probes, quantum/PQC inventory and other
  advanced checks belong to Enterprise.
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
- User-scoped API keys (read/scan/admin scopes) for CI and IDE usage.
- Dashboard, scan submission (upload / URL / combined), scan list and detail,
  admin quotas/config/trials/feedback/surveys/support tickets, account page
  with JSON data export and account deletion.
- LLM triage via Ollama (default) or any OpenAI-compatible endpoint such as
  OpenRouter; can be disabled, in which case scans run evidence-only.

### Not included in this edition
Multi-organisation RBAC and invites, SSO/OIDC, licence enforcement, service
accounts, compliance reports (SOC 2 / ISO 27001 / PCI DSS / HIPAA / GDPR /
NIST CSF / CIS), and the full integration catalog.

---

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
  services/              Auth, trials, quotas, scans, email, MFA, API keys,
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

## Fast installation

### CLI via pip (no source checkout)

```bash
pip install fusen-community
fusen --help
# or: securityscanner --help
```
The wheel bundles the default YAML configs, so `fusen sast /path` works from
any directory. To build a wheel yourself from a checkout:
```bash
pip install build
python -m build --wheel --outdir dist
pip install dist/fusen_community-*.whl
```

### Whole product via Docker (no source on the server)

Copy only three files to the server — from `cloud/deploy/docker-only/`:
`docker-compose.yml`, `.env.example`, `deploy.sh`.

```bash
cd /opt/fusen
cp .env.example .env && nano .env && chmod 600 .env
bash deploy.sh
```

This pulls prebuilt images (`ghcr.io/hamed-farid/fusen-community-{api,web,worker}`)
and starts the stack. Nothing is built on the server and no source code is
copied. Full details: `cloud/deploy/docker-only/README.md`.

---

## Setup from source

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
```

Check the CLI:

```bash
python main.py --help
```

Run a scan:

```bash
# SAST on a source directory
python main.py sast /path/to/source --profile normal --sarif

# DAST against an authorised target
python main.py dast https://app.example.com --profile quick

# Both, correlated (source as target, URL via --dast-url)
python main.py all /path/to/source --dast-url https://app.example.com \
  --profile normal
```

Useful flags: `--report-format`, `-o/--output`, `--baseline`,
`--write-baseline`, `--suppressions`, `--fail-sast-on`, `--fail-dast-on`,
`--no-fail`, `--no-sca`, `--no-secrets`, `--scan-type`.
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
SCANNER_ENVIRONMENT=dev
SCANNER_PUBLIC_URL=http://localhost:3000
SCANNER_SECRET_KEY=<the-48-char-value>
SCANNER_FIRST_ADMIN_EMAIL=you@example.com
SCANNER_DB_USER=scanner
SCANNER_DB_NAME=scanner
SCANNER_DB_PASSWORD=<db-password>
SCANNER_DATABASE_URL=postgresql+asyncpg://scanner:<db-password>@postgres:5432/scanner
SCANNER_S3_ACCESS_KEY=<minio-user>
SCANNER_S3_SECRET_KEY=<minio-password>
SCANNER_EMAIL_CONSOLE_FALLBACK=true
```

Start and inspect:

```bash
docker compose up -d
docker compose ps
docker compose logs -f api worker
```

Expected services: `postgres`, `redis`, `minio`, `api`, `web`, `worker`,
`scheduler`, `data-refresh`. The API container runs Alembic migrations on
boot. The UI is served on `http://localhost:3000`; the API is internal on
port 8000.

### 4. First steps in the UI
1. Open `http://localhost:3000` and register with the address in
   `SCANNER_FIRST_ADMIN_EMAIL` — that user becomes admin.
2. In development the verification code is printed to the API log
   (`email_console_fallback=true`). With SMTP configured it arrives by email.
3. Enable MFA on the Account page (recommended).
4. Open **New scan**, choose Upload archive / Scan URL / Combined, pick a
   profile and submit.
5. Open the scan detail page to review findings, PoC screenshots, verdicts
   and report downloads.
6. Admin can edit quotas, worker concurrency, trials, feedback, surveys and
   support tickets.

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

## Licence
AGPL-3.0-or-later; see `LICENSE`. The vendored third-party payload corpus
and Nuclei template stage are not part of this edition.
