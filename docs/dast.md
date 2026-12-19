# DAST

Dynamic scanning of a running web application. **Only scan systems you own
or are explicitly authorised to test** — DAST sends attack payloads.

```bash
fusen dast https://staging.example.com                 # normal profile
fusen dast https://staging.example.com --profile quick # faster, fewer checks
fusen dast --targets-file targets.txt                  # bulk, resumable
```

## Profiles
- **normal** (default): full crawl + checks, including client-side library
  SCA (vulnerable JS libraries via Trivy/Retire/OSV cascade).
- **quick**: reduced crawl/checks for CI smoke tests. Client-library SCA is
  **disabled** in quick (`client_libraries.enabled: false`), so a clean quick
  scan says nothing about vulnerable libraries.

## Authentication
```bash
fusen record-login https://staging.example.com -o auth.yaml
fusen dast https://staging.example.com --auth-config auth.yaml
```
Anonymous scans cannot reach login-protected pages; the report warns when a
scan ran anonymously. Protect auth YAML files like credentials.

## Check scope and `--checks`
Checks cover injection (XSS/SQLi/RCE/LFI/SSRF/XXE/open redirect), headers,
cookies, CSRF, CORS, clickjacking, directory listing, backup/info disclosure,
JWT, OAuth, GraphQL, IDOR, file upload, WebSocket and client-library SCA,
gated by profile and config.

`--checks TYPE` (alias `--scan-type`) filters **only injector vulnerability
types**. Crawl and all non-injector checks still run, so `--checks xss` is
not an XSS-only scan.

## Zero-page scans
If the crawler yields 0 pages (error page at the root, WAF block, off-scope
redirect), per-page checks did not run. The report carries an explicit
warning and `pages_scanned: 0`; landing-page library SCA still runs.
**Zero findings with zero pages is not a clean result.** Scan the real
application/login path, allowlist the scanner at the WAF, and use the normal
profile. See [troubleshooting.md](troubleshooting.md).
