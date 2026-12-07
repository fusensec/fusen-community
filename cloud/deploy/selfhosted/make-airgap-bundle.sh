#!/usr/bin/env bash
# ---------------------------------------------------------------------
# Build the AIR-GAPPED self-hosted bundle.
#
# Produces a large tarball (~5 GB) that includes pre-saved Docker
# images for every service. No registry, no internet, no build step
# at install time.
#
# Usage:
#   ./make-airgap-bundle.sh 1.0.0
# ---------------------------------------------------------------------
set -euo pipefail

VERSION="${1:-}"
if [ -z "$VERSION" ]; then
    echo "Usage: $0 <version>"
    echo "Example: $0 1.0.0"
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
PKG_NAME="fusen-selfhosted-${VERSION}"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$DIST_DIR"

echo "==> Building images..."
docker build -t "fusen-api:${VERSION}" \
    -f "$REPO_ROOT/cloud/deploy/cloud/Dockerfile.api" "$REPO_ROOT"
docker build -t "fusen-worker:${VERSION}" \
    -f "$REPO_ROOT/cloud/deploy/cloud/Dockerfile.worker" "$REPO_ROOT"
docker build -t "fusen-web:${VERSION}" \
    -f "$REPO_ROOT/web/Dockerfile" "$REPO_ROOT/web"

echo "==> Pulling dependency images..."
docker pull postgres:15-alpine
docker pull redis:7-alpine
docker pull cgr.dev/chainguard/minio:latest
docker pull caddy:2-alpine
docker pull alpine:3.20

echo "==> Assembling package directory..."
mkdir -p "$WORK_DIR/$PKG_NAME/images"
cp -r "$REPO_ROOT/cloud/deploy/selfhosted/"* "$WORK_DIR/$PKG_NAME/"
echo "$VERSION" > "$WORK_DIR/$PKG_NAME/VERSION"

echo "==> Saving images (this takes several minutes)..."
declare -A IMAGES=(
    ["fusen-api-${VERSION}"]="fusen-api:${VERSION}"
    ["fusen-worker-${VERSION}"]="fusen-worker:${VERSION}"
    ["fusen-web-${VERSION}"]="fusen-web:${VERSION}"
    ["postgres-15-alpine"]="postgres:15-alpine"
    ["redis-7-alpine"]="redis:7-alpine"
    ["minio-latest"]="cgr.dev/chainguard/minio:latest"
    ["caddy-2-alpine"]="caddy:2-alpine"
    ["alpine-3.20"]="alpine:3.20"
)
for name in "${!IMAGES[@]}"; do
    img="${IMAGES[$name]}"
    printf '    saving %s ...\n' "$img"
    docker save "$img" | gzip -1 > "$WORK_DIR/$PKG_NAME/images/${name}.tar.gz"
done

echo "==> Writing air-gap defaults..."
cat > "$WORK_DIR/$PKG_NAME/.env.defaults" <<EOF
FUSEN_VERSION=$VERSION
FUSEN_IMAGE_REGISTRY=
EOF

echo "==> Creating tarball..."
tar czf "$DIST_DIR/${PKG_NAME}-airgap.tar.gz" -C "$WORK_DIR" "$PKG_NAME"

echo ""
echo "Air-gap bundle created: $DIST_DIR/${PKG_NAME}-airgap.tar.gz"
echo "Size: $(du -h "$DIST_DIR/${PKG_NAME}-airgap.tar.gz" | cut -f1)"