# Deployment (Docker)

The web UI stack (`cloud/deploy/cloud/docker-compose.yml`, or
`cloud/deploy/docker-only/` for the source-free path using public GHCR images `ghcr.io/fusensec/fusen-community-{api,web,worker}` tagged `latest`/`alpha`/`v0.1.0-alpha.3`) runs: `web`, `api`,
`worker`, `scheduler`, `data-refresh`, `postgres`, `redis`, `minio`.

```bash
cd cloud/deploy/cloud
cp .env.example .env   # set strong secrets; never commit .env
docker compose up -d
docker compose ps
docker compose logs -f api worker scheduler data-refresh
```

## Volumes — the rename trap
Compose project name determines volume names. Renaming the project (or
starting the same Compose file from a differently named folder) creates
**new empty volumes**: the app starts with an empty database and your data
appears gone. It is still in the old volumes.

- Pin the project: `docker compose -p fusen up -d` (same name every time).
- **Never** `docker compose down -v` unless you intend to delete data.
- Back up before upgrades/migrations: database dump plus volume archives
  (postgres, minio, trivy_cache, scanner_data), stored off-server.
- To move stacks, reuse existing volumes by exact name (`external: true`)
  or dump/restore — do not just rename.

## Operations
- Scheduler: [scheduling.md](scheduling.md). Data: [data-refresh.md](data-refresh.md).
- HTTPS: [HTTPS.md](HTTPS.md). Air-gap: [AIRGAP.md](AIRGAP.md).
- Restrict who can register/scan: DAST can reach arbitrary targets, so do
  not expose an open instance to untrusted users. See
  [security-and-authorised-use.md](security-and-authorised-use.md).
