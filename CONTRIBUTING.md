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

<!-- fusen-cla-contributing -->
## Contributor License Agreement (CLA) — required before merge

Fusen Community is licensed under AGPL-3.0-or-later, and the Maintainer
also offers Fusen Enterprise under proprietary terms. To keep both
possible, every outside contribution must be covered by the
[Individual Contributor License Agreement](CLA.md) **before it is
merged**. The CLA lets you keep your copyright while granting the
Maintainer the right to use and relicense your contribution under AGPL
and under proprietary/Enterprise terms.

How to sign:

1. Read [CLA.md](CLA.md).
2. In your pull request, tick the CLA acceptance checkbox in the pull
   request template. If a CLA bot is enabled on the repository, follow
   its signing link instead/as well — the bot record is authoritative
   when present.
3. If you are contributing on behalf of an employer, make sure you have
   your employer's permission first (see CLA section 3).

A DCO `Signed-off-by` line is welcome but is **not a substitute** for
the CLA: it does not grant relicensing rights. Pull requests without
CLA acceptance will not be merged.

## Edition boundary

- This repository is **Community only**. Do not submit Enterprise-only
  code, licence keys, customer material, or anything copied from a
  proprietary codebase.
- Never commit secrets: no `.env` files, API keys, tokens, passwords,
  private keys, real scan reports, or customer data. Use
  `${env:NAME}` placeholders in example configs.
- If a change affects behaviour shared with Enterprise, say so in the
  pull request; the Maintainer mirrors fixes into Enterprise.

## Security issues

Do **not** open a public issue or pull request for a vulnerability in
Fusen itself. Report it privately to the Maintainer (see
`SECURITY.md` if present, otherwise the contact address on
https://fusensec.dev) with reproduction steps and impact. Do not
include real credentials or customer data in the report.

## Before opening a pull request

- Run the full check script and make sure it passes:

  ```bash
  source ~/Documents/fusenenv/bin/activate   # or your venv
  bash scripts/check-all.sh
  ```

  It covers identity/secret greps, Python compile, `fusen doctor`,
  pytest, gitleaks, web build + production audit, and extension
  syntax checks. Paste the result summary in the pull request.
- Add or update tests for behaviour changes, and update docs
  (`docs/`, in-app Docs page, README) when behaviour or claims change.
- Keep pull requests focused: one change per PR, with a clear
  description of what changed and how you tested it.
- Only scan systems you own or are authorised to test, including in
  examples and test fixtures.
