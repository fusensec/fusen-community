#!/usr/bin/env bash
# Deploy Fusen Community on a server with NO source code.
# Requires: docker, docker compose, .env (copy from .env.example).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

if [[ ! -f .env ]]; then
  echo "ERROR: .env missing. Copy .env.example and fill in the values." >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker not installed" >&2
  exit 1
fi

echo "Pulling prebuilt images..."
docker compose pull

echo "Starting stack..."
docker compose up -d

echo "Waiting for API health..."
for i in $(seq 1 30); do
  if docker compose exec -T api python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/healthz')" >/dev/null 2>&1; then
    echo "API healthy"
    break
  fi
  sleep 2
done

docker compose ps
echo "Deploy complete. Open https://<your-domain> and register the first admin."
