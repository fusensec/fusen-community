#!/usr/bin/env bash
# MAINTAINER ONLY — push built images to the registry.
set -euo pipefail
TAG="${FUSEN_TAG:-latest}"
REGISTRY="${FUSEN_REGISTRY:-ghcr.io/hamed-farid}"

echo "${GITHUB_TOKEN:?set GITHUB_TOKEN with write:packages}" \
  | docker login ghcr.io -u "${GITHUB_USER:-hamed-farid}" --password-stdin
for name in api web worker; do
  docker push "$REGISTRY/fusen-community-$name:$TAG"
done
echo "Pushed $REGISTRY/fusen-community-{api,web,worker}:$TAG"
