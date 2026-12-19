# Changelog

All notable changes to Fusen Community are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/) once past Alpha.

## [Unreleased]

## [0.1.0-alpha] — 2026-12-19

First public open-source release of Fusen Community (AGPL-3.0-or-later).

### Added
- SAST (Semgrep — the only Community SAST engine), DAST (quick/normal
  profiles), SCA, secrets scanning and container-image scanning, with
  SAST↔DAST correlation and
  proof/evidence attached to findings.
- Client-side library SCA: vulnerable JS/CSS libraries (jQuery, Dojo,
  Font Awesome, …) checked via Trivy → Retire.js → OSV → NVD, including
  landing-page fingerprinting when the crawl yields zero pages, with an
  explicit warning instead of a silent clean report.
- CLI (`fusen setup|sast|sca|secrets|dast|all|image|doctor|init|update-data|record-login`);
  `fusen sast` runs SAST + SCA + secrets in one pass, `fusen setup`
  installs the external engines, and `fusen iac` reports that
  Checkov/IaC is Enterprise-only
  with PDF/JSON/SARIF reports, baselines, suppressions, `--checks`,
  `--fail-on`, `--format`, `--quiet` and CI exit codes.
- Documentation in `docs/` and in the web UI Docs page; SECURITY.md,
  CONTRIBUTING.md, NOTICE.md, issue/PR templates, CI workflow (Python
  tests, web typecheck, secret scan) and docs/PUBLISHING.md.
- Scheduled scans checked every minute with real 5-field cron (UTC);
  data-refresh runs on startup when data is stale/missing, then daily
  (Trivy + Retire.js), and is skipped in air-gap mode.
- Semgrep OSS is the Community default; Pro is opt-in with your own token.
- Self-hosted web service (FastAPI + React, Docker Compose): dashboard,
  scan history/triage, API keys, scheduled scans, TOTP MFA.
- Authenticated DAST: basic/form/bearer/cookie/header auth, recorded
  login sequences, browser login-recorder extensions.
- Optional LLM triage (Ollama or OpenAI-compatible); scans run
  evidence-only without it.

### Known limitations (Alpha)
- Single-tenant only; no SSO/RBAC/compliance/integrations (Enterprise).
- Bandit, gosec, Brakeman and Checkov (IaC) are Enterprise-only.
- APIs, config keys, and DB schema may change without migration support
  between Alpha releases.
- Do not expose self-registration to the public internet.
