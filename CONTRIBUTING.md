# Contributing to Fusen Community

Thanks for helping. Fusen Community is the open-source (AGPL-3.0-or-later),
single-tenant edition of Fusen: SAST + DAST + SCA + secrets with
correlation, as a CLI and a self-hosted web service (FastAPI + React).

Repository: https://github.com/fusensec/fusen-community
Contact: hello@fusensec.dev

## Before you start

- For bugs and feature requests, open a GitHub issue first for anything
  non-trivial, so work isn't duplicated.
- For security vulnerabilities, **do not** open an issue — see
  [SECURITY.md](SECURITY.md).
- Enterprise-only features (multi-organisation RBAC, SSO/OIDC, compliance
  reporting, integration catalog, licence enforcement) are out of scope
  for this repository. PRs adding them will be declined; Community fixes
  and improvements are very welcome.

## Development setup

Requirements: Python 3.10+, Node 18+ (web UI), Docker + Compose v2
(full stack).

```bash
git clone https://github.com/fusensec/fusen-community.git
cd fusen-community
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

# CLI smoke test
fusen --help
fusen sast /path/to/source --repo-name my-api
fusen dast https://app.example.com --profile quick   # authorised targets only

# Tests
python -m pytest -q

# Web UI
cd web && npm install && npx tsc --noEmit && npm run dev

# Full self-hosted stack
cd cloud/deploy/cloud && cp .env.example .env   # edit secrets, chmod 600 .env
docker compose up -d
```

## Pull requests

- Keep PRs focused: one fix/feature per PR, with tests where practical.
- CI must pass: Python tests (3.11/3.12), web typecheck, secret scan.
- Never commit `.env`, tokens, keys, customer data, scan reports, or
  auth configs containing real credentials. Use `${env:NAME}` placeholders.
- Match existing code style; update README/docs when behaviour changes.
- Add a line to [CHANGELOG.md](CHANGELOG.md) under *Unreleased*.
- By contributing, you agree your contribution is licensed under
  AGPL-3.0-or-later.

## Reporting bugs

Use the bug-report template and include: version/commit, CLI vs Docker,
exact command or steps, expected vs actual behaviour, and redacted logs.
For scan-quality issues (false positives/negatives), a minimal
reproducible target or code sample helps enormously — never attach real
customer code or reports.
