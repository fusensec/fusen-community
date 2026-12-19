# Configuration

## Scanner YAML
- `config/sastconfig.yaml` — SAST/SCA/secrets settings (`-cs` to override)
- `config/dastconfig.yaml` — DAST normal profile
- `config/dastconfig_quick.yaml` — DAST quick profile (`--profile quick`)
- `config/dastconfig_openai.yml`, `dastconfig_quick_openai.yml` — LLM variants
- `-cd PATH` selects an explicit DAST YAML and overrides `--profile`.

Notable DAST setting: `client_libraries.enabled` is `true` in the normal
profile and `false` in quick, so quick scans do not report vulnerable
client-side libraries. See [dast.md](dast.md).

## Environment variables
| Variable | Purpose |
|---|---|
| `FUSEN_API_KEY` | API key for CLI API mode (preferred over `--api-key`) |
| `FUSEN_REPO_NAME` | Default `--repo-name` |
| `SCANNER_MODE` | Edition guard; must match the build (`community`) |
| `SCANNER_AIRGAP` | `true` disables all data-refresh downloads |
| `SCANNER_RETENTION_ENABLED` | Retention pass on/off (scheduled scans unaffected) |
| `SCANNER_RETENTION_HOUR_UTC` | Retention hour, UTC (default 3) |
| `SCANNER_SCHEDULER_INTERVAL_SECONDS` | Due-schedule check interval (default 60) |
| `SCANNER_DATA_REFRESH_ON_STARTUP` | `false` opts out of startup refresh |

Server `.env` files contain secrets: never commit or share them, and rotate
anything that has been shared. See [deployment-docker.md](deployment-docker.md).

## LLM enrichment (optional)
Scanners run in evidence-only mode without an LLM. Configure an Ollama or
OpenAI-compatible endpoint in YAML, or override per run with
`--llm-provider/--llm-host/--llm-model`; `--no-llm` disables enrichment.
Only point Fusen at LLM endpoints you trust with finding data.
