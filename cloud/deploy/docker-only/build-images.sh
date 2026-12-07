#!/usr/bin/env bash
# MAINTAINER ONLY — run where the source exists.
# Builds and tags the three Community images for registry publication.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT"

TAG="${FUSEN_TAG:-latest}"
REGISTRY="${FUSEN_REGISTRY:-ghcr.io/hamed-farid}"

echo "Building Fusen Community images ($TAG)"
docker build -t "fusen-community-api:$TAG" \
  -f cloud/deploy/cloud/Dockerfile.api .
docker build -t "fusen-community-web:$TAG" \
  -f web/Dockerfile web
docker build -t "fusen-community-worker:$TAG" \
  --build-arg SKIP_SEMGREP_PRO=1 \
  -f cloud/deploy/cloud/Dockerfile.worker .

for name in api web worker; do
  docker tag "fusen-community-$name:$TAG" "$REGISTRY/fusen-community-$name:$TAG"
done
echo "Built: fusen-community-{api,web,worker}:$TAG"
