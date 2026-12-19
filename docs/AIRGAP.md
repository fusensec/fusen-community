# Air-gapped deployment (Community)

Fusen supports air-gapped operation. Scans continue using **pre-loaded local
scanner data**; no vulnerability database or template downloads occur at scan
time.

## What `SCANNER_AIRGAP=true` does

- The `data-refresh` service becomes a no-op (no Trivy DB / Retire / Nuclei /
  payload-index downloads).
- Trivy runs with `--offline-scan` and uses the DB in the `trivy_cache` volume.

- LLM analysis works only with an LLM endpoint reachable on your internal
  network (e.g. Ollama inside the same infrastructure).
- Email delivery requires an internal SMTP relay; otherwise use the API
  console fallback (`SCANNER_SMTP_HOST=` + `SCANNER_EMAIL_CONSOLE_FALLBACK=true`).

## 1. Prepare while online

On a connected maintenance host / network, start the stack once and populate
the data volumes:

```bash
cd cloud/deploy/cloud          # or cloud/deploy/docker-only
docker compose up -d
docker compose run --rm data-refresh
docker compose exec worker trivy image --download-db-only
docker compose exec worker trivy image --download-java-db-only
```

Back up the volumes:
```bash
docker run --rm -v <project>_trivy_cache:/data -v $(pwd):/backup \
  alpine tar czf /backup/trivy_cache.tgz -C /data .

```

## 2. Switch to air-gap

```env
SCANNER_AIRGAP=true
SCANNER_S3_ENDPOINT=http://minio:9000
SCANNER_SMTP_HOST=
SCANNER_EMAIL_CONSOLE_FALLBACK=true
SCANNER_DNS_RESOLVER=<internal-dns-ip>
```
```bash
docker compose up -d --force-recreate api worker scheduler data-refresh
```

## 3. Scanning in air-gap

- SAST: Semgrep registry packs need network — use bundled/local rule files
  (`configs: [ "p/default" ]` is local; remove remote registry packs) or build
  an internal Semgrep registry mirror.
- SCA/secrets: Trivy uses the cached DB; package manifests are scanned locally.
- DAST: target URLs must be internal/reachable. Recorded login steps and auth
  configs work normally.
- Image scans: use an internal registry reference or a saved image tar mounted
  at `/app/data` (e.g. `/app/data/image.tar`).


## 4. Updates

To refresh vulnerability data, temporarily reconnect a maintenance machine,
restore/refresh the volumes, then set `SCANNER_AIRGAP=true` again. Version
upgrades follow the normal image-tag rollback procedure.

## Troubleshooting

- `unable to open database file` / Trivy "DB outdated": volumes were not copied
  or `SCANNER_AIRGAP=true` was set before preloading.
- Semgrep fails to fetch packs: remove remote registry packs or mirror them.
- Email link missing: with SMTP unset, check `docker logs api-1` for the
  verification link.

