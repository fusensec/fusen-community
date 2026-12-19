# Fusen Community documentation

Fusen Community 0.1.0 Alpha — open-source (AGPL-3.0-or-later) SAST + SCA +
secrets + DAST scanner. Repository: https://github.com/fusensec/fusen-community
Contact: hello@fusensec.dev

> **Alpha software.** Interfaces and report formats may change before 1.0.
> **Authorised scanning only** — see [security-and-authorised-use.md](security-and-authorised-use.md).

## Start here
- [Getting started](getting-started.md) — install, first scans
- [CLI reference](cli.md) — every mode and option, exit codes, CI examples
- [Configuration](configuration.md) — YAML configs, environment, LLM
- [Deployment (Docker)](deployment-docker.md) — web UI stack, volumes, backups

## Scanning
- [SAST, SCA and secrets](sast-sca-secrets.md)
- [DAST](dast.md) — profiles, authentication, check scope
- [Auth & login recording](auth-and-recording.md) — auth types, record-login CLI, browser extensions, credential safety
- [Reports](reports.md) — PDF/HTML/JSON/SARIF, baselines, suppressions
- [Scheduling](scheduling.md) — recurring scans, cron (UTC)
- [Data refresh](data-refresh.md) — Trivy/Retire updates, air-gap
- [REST API](api.md) — scan types, API keys, CLI API mode

## Reference
- [Editions](editions.md) — Community vs Enterprise
- [Troubleshooting](troubleshooting.md)
- [Security and authorised use](security-and-authorised-use.md)
- [Publishing](PUBLISHING.md) — clean-tree, PyPI and GHCR release guide
- Existing guides: [AIRGAP.md](AIRGAP.md), [HTTPS.md](HTTPS.md),
  [IMAGE_SCANNING.md](IMAGE_SCANNING.md), [REMOTE_AGENTS.md](REMOTE_AGENTS.md),
  [CLI_TECHNICAL_GUIDE.md](CLI_TECHNICAL_GUIDE.md)
