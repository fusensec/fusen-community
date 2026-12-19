# REST API

Base path: `/api/v1`. Authenticate with a user session or an API key
(`fusen_...`, created in the web UI under Account → API keys) sent as
`Authorization: Bearer <key>`. Treat keys like passwords; prefer the
`FUSEN_API_KEY` environment variable over command-line flags.

## Scan types
`sast`, `dast`, `sca`, `secrets`, `combined`, `image` (and `iac` in Enterprise).

- Upload scans (`sast|sca|secrets|iac`): `POST /api/v1/scans/upload`
  (multipart: file zip, `scan_type`, `repo_name`)
- URL scans (`dast|combined`): `POST /api/v1/scans/url`
  (JSON: `url`, `scan_type`, `repo_name`, `scan_config` e.g. `{"profile":"normal"}`)
- Image scans: `POST /api/v1/scans/image` (JSON: `image_ref`, `repo_name`)
- Combined upload + URL: `POST /api/v1/scans/combined`
- Schedules: `/api/v1/schedules` (cron in UTC — see [scheduling.md](scheduling.md))

## CLI API mode
```bash
export FUSEN_API_KEY=fusen_...
fusen sast . --server http://localhost:3000
fusen sca . --server http://localhost:3000
fusen dast https://staging.example.com --server http://localhost:3000
```
The CLI uploads/queues the scan, polls until completion, and applies the
same `--fail-on` exit-code gate. Without `--server`, scans are local and
results exist only as report files.
