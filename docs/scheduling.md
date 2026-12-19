# Scheduling

The Docker stack's `scheduler` service runs recurring scans created in the
web UI / API (`/api/v1/schedules`).

- Due schedules are checked **every 60 seconds**
  (`SCANNER_SCHEDULER_INTERVAL_SECONDS`), so start times are honoured to
  the minute.
- Schedules use real **5-field cron in UTC**:
  `minute hour day-of-month month day-of-week`, supporting `*`, `*/n`,
  ranges, steps and lists. Example: `0 9 * * 1-5` = weekdays 09:00 UTC
  (13:00 Asia/Dubai). Invalid expressions fall back to daily 03:00 UTC.
- Scan types: sast, dast, sca, secrets, combined, image (iac: Enterprise).
- A daily retention pass runs at `SCANNER_RETENTION_HOUR_UTC` (default
  03:00 UTC); in Community it currently deletes nothing (no subscription
  expiry). Disabling retention (`SCANNER_RETENTION_ENABLED=false`) does
  **not** stop scheduled scans.

The scheduler container must be running for schedules to fire; check
`docker compose ps` and `docker compose logs scheduler`.
