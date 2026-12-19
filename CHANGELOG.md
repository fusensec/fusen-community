# Changelog

All notable changes to Fusen Community are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/) once past Alpha.

## [Unreleased]

### Added
- SECURITY.md, CONTRIBUTING.md, NOTICE.md, issue/PR templates, CI workflow
  (Python tests, web typecheck, secret scan).
- docs/PUBLISHING.md: clean-tree, PyPI, and GHCR Docker publishing guide.

### Changed
- README restructured for open-source release; hosted-trial references
  removed (Enterprise is demo / early access — see https://fusensec.dev).
- Semgrep OSS is the Community default; Pro is opt-in with your own token.

## [0.1.0-alpha] — 2026-12-19

First public open-source release of Fusen Community (AGPL-3.0-or-later).

### Added
- SAST (Semgrep), DAST (quick/normal profiles), SCA, secrets scanning,
  container-image and IaC scanning, with SAST↔DAST correlation and
  proof/evidence attached to findings.
- Client-side library SCA: vulnerable JS/CSS libraries (jQuery, Dojo,
  Font Awesome, …) checked via Trivy → Retire.js → OSV → NVD, including
  landing-page fingerprinting when the crawl yields zero pages, with an
  explicit warning instead of a silent clean report.
- CLI (`fusen sast|dast|all`) with PDF/JSON/SARIF reports, baselines,
  suppressions, and CI failure thresholds.
- Self-hosted web service (FastAPI + React, Docker Compose): dashboard,
  scan history/triage, API keys, scheduled scans, TOTP MFA.
- Authenticated DAST: basic/form/bearer/cookie/header auth, recorded
  login sequences, browser login-recorder extensions.
- Optional LLM triage (Ollama or OpenAI-compatible); scans run
  evidence-only without it.

### Known limitations (Alpha)
- Single-tenant only; no SSO/RBAC/compliance/integrations (Enterprise).
- APIs, config keys, and DB schema may change without migration support
  between Alpha releases.
- Do not expose self-registration to the public internet.
