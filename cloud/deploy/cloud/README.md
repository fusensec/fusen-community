# Cloud Trial — Local Deployment

## Prerequisites
- Docker + Docker Compose v2
- 4 vCPU, 8 GB RAM free

## First run

```bash
cd deploy/cloud
cp .env.example .env
# edit .env, at minimum set SCANNER_SECRET_KEY

docker compose up -d postgres redis minio
docker compose run --rm api alembic -c deploy/cloud/alembic.ini revision --autogenerate -m "init"
docker compose up -d api