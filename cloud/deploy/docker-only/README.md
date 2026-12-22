# Fusen Community — source-free Docker deployment

> **Status: planned, not yet published.** Prebuilt GHCR images are not
> available yet, so `deploy.sh` cannot pull them today. Build/run from a
> source checkout (`cloud/deploy/cloud/`) until a release announces images.
>
> When published, this deploys the whole product from prebuilt images with
> no source tree on the server — only the Compose file, `.env`, and
> `deploy.sh`.

## Files in this folder

| File | Purpose |
| --- | --- |
| `docker-compose.yml` | Services: Postgres, Redis, MinIO, API, Web, Worker, Scheduler, Data-refresh |
| `.env.example` | Annotated template — copy to `.env` and edit |
| `deploy.sh` | Pulls images, starts the stack, waits for API health |
| `build-images.sh` | Maintainer-only: build the three Community images from source |
| `push-images.sh` | Maintainer-only: push images to the registry |

## Requirements

| Item | Minimum | Recommended |
| --- | --- | --- |
| CPU | 4 vCPU | 8 vCPU |
| RAM | 8 GB | 16 GB |
| Disk | 30 GB | 100 GB SSD |
| Docker | Engine 24+ with Compose v2 | Latest stable |
| Network | Outbound HTTPS for vulnerability DB + registry | Ports 80/443 open on the host |

Only port 3000 is published, bound to `127.0.0.1`. Terminate TLS with Caddy or
nginx in front — see [`docs/HTTPS.md`](../../../docs/HTTPS.md).

## Install

```bash
sudo mkdir -p /opt/fusen && sudo chown "$USER" /opt/fusen
cd /opt/fusen
# copy docker-compose.yml, .env.example and deploy.sh from this folder
cp .env.example .env
nano .env                     # secret key, DB/MinIO credentials, public URL, SMTP
chmod 600 .env

# if the registry is private:
echo "$GITHUB_TOKEN" | docker login ghcr.io -u fusensec --password-stdin

bash deploy.sh
```

Open `https://<your-domain>`. Community uses open self-registration — the
first registered account is an ordinary user; promote it to admin in the
database if you need an admin, or use the Enterprise edition for controlled
signup. Verify the email through SMTP or the API console fallback.

## What is in `.env`

- **Core:** `SCANNER_ENVIRONMENT=prod`, `SCANNER_PUBLIC_URL`, `SCANNER_SECRET_KEY`, `SCANNER_CORS_ORIGINS`.
- **Storage:** DB password/URL, Redis URL, MinIO keys and bucket names.
- **Email:** `SCANNER_SMTP_*`; leave `SCANNER_SMTP_HOST` empty to print verification links in `docker logs api-1`.
- **Engines:** `SEMGREP_APP_TOKEN` enables Semgrep Pro at runtime; without it, scans use OSS automatically. `SKIP_SEMGREP_PRO` is build-time only.
- **LLM:** optional; `SCANNER_LLM_ENABLED`, `SCANNER_LLM_PROVIDER`, `SCANNER_OLLAMA_HOST` / OpenAI-compatible settings.
- **Uploads:** `SCANNER_MAX_SOURCE_UPLOAD_MB=0` (unlimited) and `SCANNER_MAX_EXTRACT_FILES/MB=0` (unlimited; safety defaults are 10,000 files / 500 MB).
- **Image tags:** `FUSEN_TAG`, `FUSEN_API_IMAGE`, `FUSEN_WEB_IMAGE`, `FUSEN_WORKER_IMAGE`.

`SCANNER_WORKER_CONCURRENCY` is intentionally absent: Community runs a fixed
pool of **1 worker per queue** (8 queues → 8 workers). Only Enterprise allows
runtime changes in Admin → Worker pool.

## Operations

```bash
bash deploy.sh                  # start / upgrade to the tag in .env
docker compose logs -f api      # API + Alembic migrations
docker compose logs -f worker   # scan execution
docker compose ps
```

Rollback = set the previous `FUSEN_TAG` / image tags in `.env` and run
`bash deploy.sh` again.

Persistent state is in volumes `pg_data`, `redis_data`, `minio_data`,
`trivy_cache`, `scanner_data` — back these up.

Air-gapped: use `docker save` / `docker load` for the three images; the Compose
file works unchanged.

## Maintainer: build and publish

Run where the source exists:

```bash
export FUSEN_TAG=0.1.0
bash cloud/deploy/docker-only/build-images.sh
export GITHUB_TOKEN=<PAT-with-write:packages>
bash cloud/deploy/docker-only/push-images.sh
```

Pin a version tag for production; `latest` is convenient for evaluation but
not reproducible. Pro is the main runtime engine when a token is supplied;
OSS is the automatic fallback.
