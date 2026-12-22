# Getting started

Requirements: Python ≥3.10 (3.12 recommended; very new Pythons may lack
dependency wheels) and Git. External tools (Semgrep, Trivy, Gitleaks,
Chromium) are installed by `fusen setup` — see [cli.md](cli.md).
`requirements-cloud.txt` is cloud-stack only, not needed for CLI. Docker is the easiest path for
the web UI — see [deployment-docker.md](deployment-docker.md).

> PyPI Alpha: `pip install "fusen-community==0.1.0a4"` (exact pin, no `--pre`).
> GHCR images are public: `ghcr.io/fusensec/fusen-community-{api,web,worker}` (`latest`, `alpha`, `v0.1.0-alpha.3`); Docker users can use the source-free `cloud/deploy/docker-only/` path or build from a Git clone.

```bash
git clone https://github.com/fusensec/fusen-community.git
cd fusen-community
python3.12 -m venv .venv && . .venv/bin/activate
pip install -e .      # Python deps only (no native binaries)
fusen setup           # auto-install Semgrep, Trivy, Gitleaks, Chromium
fusen doctor          # verify trivy / gitleaks / semgrep / git
fusen init .          # starter sast-suppressions.yaml (never overwrites)
fusen update-data     # refresh Trivy + Retire data once
```

## First scans (authorised targets only)
```bash
fusen sast .                                  # SAST + SCA + secrets
fusen sca .                                   # dependencies only (Trivy)
fusen secrets .                               # secrets only (Gitleaks)
fusen dast https://staging.example.com        # normal profile
fusen dast https://staging.example.com --profile quick
fusen combine . https://staging.example.com
fusen image nginx:1.27
```

Reports are written as files in local mode and are **not** stored in a
database. To store scans in the web UI, use API mode:
```bash
export FUSEN_API_KEY=fusen_...   # from the web UI: Account -> API keys
fusen sast . --server http://localhost:3000
```
See [cli.md](cli.md) for all options and [api.md](api.md) for API mode.
