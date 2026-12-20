# Fusen CLI

```
fusen sast <path>              # SAST + SCA + secrets (all phases)
fusen sca <path>               # dependencies only
fusen secrets <path>           # secrets only
fusen dast <url>               # single target
fusen dast bulk <targets.txt>  # bulk DAST
fusen all <path> <url>         # SAST + DAST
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
DAST: `--profile`, `--checks all|xss|sqli|rce|lfi|ssrf|xxe|open_redirect`,
`--auth-config`, `--headed` (headless is default).

Removed flags: `--scan-type` (use `--checks`), `--sarif`/`--report-format`
(use `--format`), `--fail-sast-on`/`--fail-dast-on`/`--no-fail`
(use `--fail-on`), `--headless`/`--no-headless` (use `--headed`).
Aliases: `fusen update` = update-data, `fusen check` = doctor.

Community: `--org-id` defaults to the default org and is never required; `iac` is Enterprise-only.
