# Source-free Docker deployment (Fusen Community)

Deploy the whole product from **prebuilt images**. The server never receives
the source tree — only these three files and the images:

```
docker-compose.yml
.env
deploy.sh
```

## On the server

```bash
sudo mkdir -p /opt/fusen && sudo chown "$USER" /opt/fusen
cd /opt/fusen
# copy docker-compose.yml, .env.example, deploy.sh from this folder
cp .env.example .env
nano .env                     # domain, secret key, DB + MinIO credentials
chmod 600 .env

# if the registry is private:
echo "$GITHUB_TOKEN" | docker login ghcr.io -u hamed-farid --password-stdin

bash deploy.sh
```

Open `https://<your-domain>`, register with the address in
`SCANNER_FIRST_ADMIN_EMAIL` (that user becomes admin), verify the email and
start scanning. Put Caddy/nginx in front with TLS; `web` listens on
`127.0.0.1:3000` and the API on the internal Docker network.

## Updating / rollback

```bash
# set FUSEN_TAG (and image tags) in .env to the desired version
bash deploy.sh
```
Rollback = set the previous tag and run `bash deploy.sh` again.

## Maintainer: build and publish images

Run where the source exists:

```bash
FUSEN_TAG=0.1.0 bash cloud/deploy/docker-only/build-images.sh
GITHUB_TOKEN=<pat> FUSEN_TAG=0.1.0 \
  bash cloud/deploy/docker-only/push-images.sh
```

Point `.env` at the exact printed tags. Pin a version tag for production;
`latest` is convenient for evaluation but not reproducible.

## Notes
- No `build:` sections and no bind mounts — nothing to compile on the server.
- The API container runs Alembic migrations automatically.
- Persistent state: `pg_data`, `redis_data`, `minio_data`, `trivy_cache`,
  `scanner_data`. Back up these volumes.
- Air-gapped: use `docker save` / `docker load` on the three images instead of
  a registry; the compose file works unchanged.
