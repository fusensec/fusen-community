# Fusen CLI

```
fusen sast <path>              # SAST + SCA + secrets (all phases)
fusen sca <path>               # dependencies only
fusen secrets <path>           # secrets only
fusen dast <url>               # single target
fusen dast bulk <targets.txt>  # bulk DAST
fusen combine <path> <url>         # SAST + DAST
fusen image <image>
fusen iac <path>               # Enterprise
fusen record-login <url>
fusen doctor | setup | update-data | init
```

Each command shows only its own flags: `fusen <command> --help`.
Bulk flags (`--resume`, `--skip-failed`, `--skip-existing`,
`--max-attempts`, `--targets-fail`) exist only on `fusen dast bulk`.

Common scan flags: `--format pdf,html,json,sarif`, `--fail-on LEVEL`
(critical|high|medium|low; omit to never fail), `--quiet`, `-o/--output`,
`--repo-name`, `--server` + `--api-key` (or `FUSEN_API_KEY` env), `--org-id`.
`--auth-config`, `--headed` (headless is default).

Removed flags: `--checks`/`--scan-type` (DAST always runs all checks),
`--sarif`/`--report-format` (use `--format`), `--fail-sast-on`/
`--fail-dast-on`/`--no-fail` (use `--fail-on`), `--headless`/
`--no-headless` (use `--headed`).
Aliases: `fusen update` = update-data, `fusen check` = doctor.

Community: `--org-id` defaults to the default org and is never required; `iac` is Enterprise-only.

Combine mode writes ONE combined report per requested format (default reports/combined_report.pdf) containing SAST findings, DAST findings and correlations with proof linking the code flaw to the exploiting request. In the GUI, correlations are on the Scan Detail Correlations tab. Bulk DAST is local-only and does not support --server/--api-key.


SBOM: full CycloneDX component inventory via GUI Download SBOM, `GET /api/v1/scans/{id}/report?format=sbom`, or CLI `--format sbom` (sast/sca/image).
