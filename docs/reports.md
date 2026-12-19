# Reports

Formats: PDF, HTML, JSON, SARIF 2.1.0.

```bash
fusen dast https://staging.example.com --format pdf,html,json
fusen sast . --format json,sarif        # SAST always writes PDF + JSON too
fusen sast . -o reports/scan.pdf
```

- **JSON** is the machine-readable record (findings, warnings,
  `pages_scanned`, durations) — check warnings before trusting a clean scan.
- **SARIF** integrates with code-scanning dashboards.
- **Baseline**: `fusen sast . --write-baseline baseline.json`, then
  `--baseline baseline.json` suppresses known findings so CI gates on new ones.
- **Suppressions**: `sast-suppressions.yaml` in the target or working dir
  (`fusen init .` creates a starter; `--suppressions PATH` overrides).
  Record a reason/ticket per suppression; review them periodically.
- Zero-page DAST reports carry an explicit warning — see [dast.md](dast.md).
