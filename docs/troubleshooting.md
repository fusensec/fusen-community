# Troubleshooting

## DAST: `pages_scanned: 0`, zero findings
The crawler reached no pages (root error page, WAF block, off-scope
redirect). Per-page checks did not run; only landing-page library SCA did.
This is **not** a clean result. Fixes: scan the real app/login path instead
of an error-page root, allowlist the scanner at the WAF, configure
`--auth-config`, use `--profile normal` (quick disables library SCA).

## `pip install -e .` fails: "License classifiers have been superseded"
New setuptools (PEP 639) rejects an AGPL licence classifier next to the SPDX
`license = "AGPL-3.0-or-later"` expression. Delete the
`License :: OSI Approved :: ...` classifier line from `pyproject.toml`,
keep the `license =` line, retry.

## Python version problems
Fusen requires Python ≥3.10; 3.12 is recommended. On very new Pythons some
dependencies may lack wheels — create the venv with 3.12:
`python3.12 -m venv .venv`.

## Data disappeared after renaming the Docker project
Compose project name determines volume names; a rename creates empty
volumes. Your data is in the old volumes. Restart with the original
project name (`docker compose -p <old-name> up -d`), never `down -v`.
See [deployment-docker.md](deployment-docker.md).

## Scheduled scans don't fire
Check the `scheduler` container is running and remember cron is **UTC**.
Schedules are checked every minute. See [scheduling.md](scheduling.md).

## Stale vulnerability data
Run `fusen update-data` or check `data-refresh` logs; startup refresh runs
when data is >26h old. Air-gapped installs must pre-load data
([AIRGAP.md](AIRGAP.md)).

## Missing external tools
`pip install -e .` does not install native binaries. Run `fusen setup`
(auto-installs Semgrep, pinned Trivy/Gitleaks with SHA-256 verification,
Playwright Chromium), then `fusen doctor` to verify. If `~/.local/bin`
is not on PATH, add it: `export PATH="$HOME/.local/bin:$PATH"`.
`fusen setup` installs Playwright Chromium (`playwright install chromium`)
for DAST/record-login. On a fresh Linux host missing browser system
libraries, also run `sudo playwright install-deps chromium` (or install the
distro packages) — setup does not use sudo.
Bandit/gosec/Brakeman/Checkov missing in Community is expected — they are
Enterprise-only; Community SAST is Semgrep only, and `fusen iac` prints an
Enterprise-feature message.
