# Fusen Community — CLI technical guide

Audience: developers extending the scanner and security engineers running it.
This describes the installed CLI (`pip install fusen-community`) and the
source tree; both behave identically.

---

## 1. Install and entry points

```bash
pip install fusen-community
fusen --help
```

Projects:
- `main.py` — CLI parser and dispatch (`build_parser()`, `main()`, `run_sast()`, `run_dast()`, `run_all()`, `run_dast_bulk()`).
- `config/` — YAML defaults and `config/settings.py` (`load_sast_config`, `load_dast_config`). The wheel bundles these files; `main.packaged_path()` resolves them from CWD or the installed package.
- `sast/`, `dast/`, `correlation/`, `shared/`, `core/` — engine packages.
- `docs/` — operational guides (`IMAGE_SCANNING.md`; enterprise-only guide is in the enterprise tree).

Modes:
```bash
fusen sast  /path/to/source        # static analysis
fusen dast  https://target.test    # dynamic testing
fusen all   /path/to/source --dast-url https://target.test
fusen image repo/name:tag --no-llm --sarif        # container image
```

## 2. Command reference

| Flag | Applies to | Meaning |
|---|---|---|
| `-cs/--sast-config` | sast, all | SAST YAML (default bundled `config/sastconfig.yaml`) |
| `-cd/--dast-config` | dast, all | Explicit DAST YAML; overrides `--profile` |
| `--profile {quick,normal}` | dast, all | Tier preset (normal = `config/dastconfig.yaml`) |
| `-o/--output` | both | Output PDF path |
| `--report-format FMT` | dast | Comma-separated `pdf,html,json` or `all`; default `pdf` |
| `--no-sast`, `--no-sca`, `--no-secrets` | sast | Skip individual SAST phases |
| `--no-custom-rules` | sast | Skip validated rules in `sast/rules/` |
| `--include-fp` | sast | Include `FALSE_POSITIVE` findings in PDF |
| `--baseline PATH`, `--write-baseline PATH` | sast | Suppress/write a JSON or SARIF baseline |
| `--suppressions PATH` | sast | Suppression YAML (auto-discovered in target/CWD) |
| `--sarif` | sast | Write SARIF 2.1.0 alongside PDF/JSON |
| `--fail-sast-on LEVEL`, `--fail-dast-on LEVEL` | both | Non-zero exit at/above threshold; report always written, FPs excluded |
| `--no-fail` | both | Disable threshold exits |
| `--scan-type` | dast | Restrict to `all,xss,sqli,rce,lfi,ssrf,xxe,open_redirect` |
| `--headless`, `--no-headless` | dast | Browser mode (default headless in CI) |
| `--auth-config PATH` | dast | YAML auth config; secrets via `${env:NAME}` |
| `--dast-url URL` | all | DAST target in `all` mode |
| `--targets-file`, `--targets-resume`, `--targets-fail`, `--skip-existing-reports`, `--skip-failed`, `--max-attempts` | dast | Bulk scanning over a URL list |
| `--llm-host`, `--llm-model`, `--llm-provider {ollama,openai}`, `--no-llm` | both | LLM triage (disable → evidence-only mode) |
| `-v/--verbose` | both | Debug logs |

Exit codes: `0` ok, `1` threshold hit / scan failure, `2` usage/config error.

## 3. Execution flow (what actually runs)

### SAST — `SastOrchestrator.run()`
1. **Semgrep** (`_run_semgrep`) — universal packs + per-language packs from detected languages + validated custom rules. Invalid rules are skipped with a warning.
2. **Trivy** — SCA + secrets in one pass (`--no-sca`).
3. **Gitleaks** — secrets (`--no-secrets`).
4. **Language extras** — `sast/language_tools.py` selects tools by detected language and `enable_*` config flags; each runner self-checks `is_available()`. **Community ships an empty registry** — extra engines belong to Enterprise/Trial.
5. Same-origin SRI filter, reachability analysis, LLM triage, deduplication, severity/CVSS reconciliation.
6. Reports: PDF always; JSON/SARIF/baseline optional.

### DAST — `DastScanner.scan()`
1. Tech-stack and WAF detection (`dast/browser/waf_probe.py`). WAF-aware evasion and SQLi/XSS tamper are enabled by default.
2. Crawler + page-scoped checks from `dast/checks/__init__.py`, gated by `dast/attack_taxonomy.py` (`quick` ⊂ `normal`; deeper tiers are enterprise-only).
3. API discovery (OpenAPI), GraphQL probes and captured XHR replay.
4. Injectors/confirmer attach payload-aware PoC screenshots to visual findings.
5. Deterministic verdict policy (`shared/verdict_policy.py`) — honest mode by default; LLM never lowers severity directly.
6. Reports: PDF/HTML/JSON/SARIF in `dast/reporting/`.

### Authentication
`dast/auth/` supports `form`, `cookie`, `bearer`, `basic`, `header` plus scripted steps (TOTP prompts, SSO redirects).

## 4. Configuration and precedence

- Defaults: `config/sastconfig.yaml`, `config/dastconfig.yaml`, `config/dastconfig_quick.yaml`.
- CLI flags override YAML; `--dast-config` overrides `--profile`.
- Secrets: never in YAML — use `${env:NAME}` (`config/_expand_env`, `dast/auth/config.py`).
- Key DAST settings: `waf_evasion`, `payloads`, `scan_options`, `auth`.
- Community: deep profiles/engines removed; config keys for them remain disabled for compatibility.

## 5. Extending the code

### Add a DAST check
1. Create `dast/checks/<name>_checks.py`, subclass `BaseCheck`, set `name`, implement
   `async def run(self, page, context, url, target_host) -> List[Finding]`.
2. `BaseCheck.__init_subclass__` wraps `run()` to attach PoC evidence automatically.
3. Register in `dast/checks/__init__.py` (import + `__all__`) and instantiate in `DastScanner._run_pipeline()`.
4. Add an `AttackSpec` in `dast/attack_taxonomy.py` with `min_profile`, category, optional predicate/flag.
5. Add a unit test under `tests/`; update docs.

### Add a SAST engine
1. Runner under `sast/runners/` subclassing `BaseRunner`, returning `Finding` objects, with `is_available()`.
2. Add a `ToolSpec` to `sast/language_tools.py` (language, runner module/class, enable flag).
3. Add `enable_<tool>` to `config/settings.py` and parse it from YAML.
4. Install the binary in `cloud/deploy/cloud/Dockerfile.worker`, add package data to `pyproject.toml`/`MANIFEST.in` if you ship data files.
5. Tests: runner mapping + registry membership.

### Add a scanning engine
Container image scanning is the reference: `sast/runners/image_runner.py` wraps
`shared/runners/trivy_runner.py` with `scan_mode="image"` and registers results
with an `IMAGE:` prefix. Add a new mode in `main.py`, a GUI button in
`ScanSubmit.tsx`, an API endpoint in `scans.py` and worker dispatch in
`runner.py`/`scanner_runner.py`.

### Add a report format / LLM provider
- Reports: `dast/reporting/` and `sast/reporting/`; expose through CLI `--report-format` / `--sarif`.
- LLM: `shared/llm_factory.py` (`ollama` / `openai`-compatible, including OpenRouter).

## 6. For security engineers

### Safe use
- Only scan systems you own or have written authorisation for. Bulk scans are your responsibility.
- Use `--auth-config` with `${env:NAME}`; never commit credentials. The saved session used for GUI demos is local-only and gitignored.
- Default-credential checks make **at most 2 attempts per username** and stop immediately on lockout/429 signals.
- Rate limiting (`dast/browser/rate_limiter.py`) protects targets; do not raise rates without approval.
- Image secrets are redacted in evidence; never publish scanned images that contain live credentials.

### Interpreting results
- `verdict`: `TRUE_POSITIVE` / `FALSE_POSITIVE` / `UNCERTAIN`; `FALSE_POSITIVE` is excluded from baseline/threshold accounting.
- `evidence_type`: `visual` findings carry PoC screenshots/response excerpts; static findings (headers, cookies) do not get misleading screenshots.
- `severity` is reconciled with CVSS in honest mode; CVSS may raise but not lower a declared severity.
- SARIF/JSON are machine-readable; use baselines and suppressions for triage creep.
- An INFO finding such as weak TLS configuration is an inventory observation, not an exploit.

### Verification workflow
1. Reproduce from the finding's URL + payload in the evidence.
2. Confirm the marker/proof actually executed.
3. Record verdict and mitigation; add a suppression only after human confirmation.
4. Re-scan with `--baseline` to verify the issue is closed.

## 7. Testing and release

```bash
python3 -m pytest tests/ -q        # see tests/conftest.py for xfail registry
cd web && npx tsc --noEmit
python -m build && python -m twine check dist/*
```
27 legacy `xfail` entries are documented in `tests/conftest.py`. Versioning and
Docker image publication: package version in `pyproject.toml`, image tags via
`cloud/deploy/docker-only/build-images.sh`. Pin image versions in production.

## 8. Troubleshooting

| Symptom | Fix |
|---|---|
| `config not found` after pip install | Reinstall the wheel; `packaged_path()` needs bundled YAML |
| `runner unavailable` | Install the binary or use Enterprise/Trial for extra engines |
| Image scan empty or fails | Check `trivy --version`, image ref/tar path, and network access for DB |
| Login fails | Secrets via `${env:NAME}`; success URL must be unique to authenticated pages |
| WAF block pages reported as findings | Check `verdict`/evidence — WAF 200 pages are rejected by the confirmer |
| MFA block on local GUI demo | `SCANNER_REQUIRE_MFA=false` in local `.env` |
