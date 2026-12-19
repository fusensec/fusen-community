# Data refresh

Scanner data (Trivy vulnerability/Java DBs and the Retire.js library DB in
Community) is baked into the image and refreshed by the `data-refresh`
service onto shared volumes the worker reads.

- **Daily** at 04:00 UTC.
- **On startup** if data was never refreshed or the last success is more
  than 26 hours old (state file on the shared `scanner_data` volume), so a
  fresh install does not scan with weeks-old data. Opt out with
  `SCANNER_DATA_REFRESH_ON_STARTUP=false`.
- Refreshes are atomic: new data is validated and swapped in; a failed
  refresh keeps the previous snapshot and logs a warning.
- Manual refresh: `fusen update-data` (CLI) or restart the service.
- **Air-gap**: `SCANNER_AIRGAP=true` skips all downloads; scans use the
  pre-loaded data. See [AIRGAP.md](AIRGAP.md).

First-start log line to look for: `refreshing on startup`.
