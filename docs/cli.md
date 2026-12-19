# CLI reference

```
fusen <mode> [target] [options]
fusen --version
```

## Modes
| Mode | Target | What runs |
|---|---|---|
| `sast` | file/dir | **All phases:** Semgrep SAST + Trivy SCA + Gitleaks secrets (+ custom rules). Semgrep is Community's only SAST engine |
| `sca` | file/dir | Trivy dependency scan only |
| `secrets` | file/dir | Gitleaks secrets scan only |
| `dast` | URL (or `--targets-file`) | Dynamic scan of a running web app |
| `all` | dir + `--dast-url URL` | SAST/SCA/secrets + DAST, correlated |
| `image` | image ref or tar | Container image scan (Trivy) |
| `iac` | dir | **Enterprise only** (Checkov). In Community it prints an Enterprise-feature message and exits 2 |
| `record-login` | URL | Record a login flow to an auth YAML (`-o file.yaml`) |
| `setup` | — | Auto-install external tools (see below) |
| `doctor` | — | Check required/optional external tools + Python |
| `init` | dir (default `.`) | Write starter `sast-suppressions.yaml` |
| `update-data` | — | Refresh Trivy + Retire data once, then exit |

## Options
### General
- `-o, --output PATH` — output PDF path (YAML for `record-login`)
- `--format FMT` / `--report-format FMT` — comma list or `all`:
  `pdf,html,json,sarif` (default `pdf`; SAST always writes PDF + JSON)
- `--sarif` — also write SARIF 2.1.0 (SAST/all)
- `--quiet` — suppress banners/panels for CI logs (errors still print)
- `-v, --verbose`
- `--repo-name NAME` — grouping name; derived from target if omitted
  (or set `FUSEN_REPO_NAME`)

### CI gates (exit codes below)
- `--fail-on LEVEL` — unified gate for SAST and DAST
- `--fail-sast-on LEVEL`, `--fail-dast-on LEVEL` — per-scanner, override `--fail-on`
- `--no-fail` — report threshold but always exit 0
- LEVEL: `critical|high|medium|low`. Scans always run to completion and
  reports are always written before the gate is evaluated.

### SAST/SCA/secrets
- `--no-sast`, `--no-sca`, `--no-secrets` — skip a phase
- `--no-custom-rules` — skip built-in rules in `sast/rules/`
- `--include-fp` — include false positives in PDF
- `--baseline PATH` — suppress findings in a prior JSON/SARIF export
- `--write-baseline PATH` — write current findings as a baseline
- `--suppressions PATH` — suppression YAML (default: `sast-suppressions.yaml`
  in target dir, then working dir)
- `-cs, --sast-config PATH` — SAST YAML (default `config/sastconfig.yaml`)

### DAST
- `--profile quick|normal` (default `normal`; quick is faster and disables
  client-library SCA — see [dast.md](dast.md))
- `-cd, --dast-config PATH` — explicit DAST YAML, overrides `--profile`
- `--checks TYPE` (alias `--scan-type`) — `all|xss|sqli|rce|lfi|ssrf|xxe|open_redirect`.
  **Limitation:** this filters only the injector vulnerability types; crawl,
  headers, cookies, CSRF, CORS, JWT, IDOR, library SCA and other checks
  still run. It is not a single-check scan.
- `--auth-config PATH` — authenticated scanning YAML (see `record-login`)
- `--headless` / `--no-headless`
- `--dast-url URL` — DAST target in `all` mode
- Bulk: `--targets-file PATH` (one URL/line), `--targets-resume PATH`,
  `--targets-fail PATH`, `--skip-existing-reports`, `--skip-failed`,
  `--max-attempts N` (0 = retry forever; `--skip-failed` = 1)

### LLM (optional enrichment)
- `--llm-provider ollama|openai`, `--llm-host URL`, `--llm-model NAME`,
  `--no-llm` (evidence-only mode)

### API mode (store results in the web UI database)
- `--server URL` + API key via `FUSEN_API_KEY` env (preferred) or `--api-key`
- `--org-id UUID` — Enterprise organisation scoping

## External tools: `fusen setup` / `fusen doctor`
`pip install -e .` installs Python dependencies only — it cannot install
native binaries. Run once after installing:
```bash
fusen setup     # auto-install missing tools
fusen doctor    # verify
```
- **Community setup** installs: Semgrep (pip), pinned **Trivy 0.71.2** and
  **Gitleaks 8.21.2** binaries from official GitHub releases, SHA-256
  verified against the release checksums, into `~/.local/bin`, plus
  Playwright Chromium for DAST. Already-installed tools are skipped.
- **Enterprise setup** additionally pip-installs Bandit + Checkov.
- **Doctor** — Community checks trivy/gitleaks/semgrep/git (required).
  Enterprise also lists checkov/bandit/gosec/brakeman (optional).
- Bandit, gosec, Brakeman and Checkov/IaC are **Enterprise-only**; Community
  SAST is Semgrep only. Trivy (SCA) and Gitleaks (secrets) are in both.
- `requirements-cloud.txt` is for the cloud stack (API/worker) only — CLI
  users do not need it. Docker images bundle all tools.

## Exit codes
| Code | Meaning |
|---|---|
| 0 | Completed; no threshold hit (or `--no-fail`) |
| 1 | Threshold hit, target unreachable, or doctor found missing tools |
| 2 | Usage/configuration/authentication error |

## CI examples
```bash
# GitHub Actions / GitLab CI step
fusen sca . --fail-on high --format json,sarif --quiet
fusen secrets . --fail-on critical --quiet
fusen sast . --baseline baseline.json --fail-on high
fusen dast "$STAGING_URL" --profile quick --fail-on high --format json
```
Upload the SARIF file to your code-scanning dashboard if supported.
