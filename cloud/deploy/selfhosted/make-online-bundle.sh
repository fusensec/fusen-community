#!/usr/bin/env bash
# ---------------------------------------------------------------------
# Build the ONLINE self-hosted bundle.
#
# This produces a small tarball (~1 MB) containing the installer
# scripts, compose file, and — for backup — the source tree. Images
# are NOT included; they are pulled from FUSEN_IMAGE_REGISTRY at
# install time.
#
# The user must first push images to a registry:
#   docker tag fusen-api:1.0.0 ghcr.io/<you>/fusen-api:1.0.0
#   docker push ghcr.io/<you>/fusen-api:1.0.0
# (Repeat for fusen-worker and fusen-web.)
#
# Usage:
#   ./make-online-bundle.sh ghcr.io/<you>/ 1.0.0
# ---------------------------------------------------------------------
set -euo pipefail

REGISTRY="${1:-}"
VERSION="${2:-}"

if [ -z "$REGISTRY" ] || [ -z "$VERSION" ]; then
    echo "Usage: $0 <registry-prefix> <version>"
    echo "Example: $0 ghcr.io/acme/ 1.0.0"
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

echo "==> Tagging for ${REGISTRY} ..."
for svc in api worker web; do
    docker tag "fusen-${svc}:${VERSION}" "${REGISTRY}fusen-${svc}:${VERSION}"
    echo "    ${REGISTRY}fusen-${svc}:${VERSION}"
done

echo "==> Pushing..."
for svc in api worker web; do
    docker push "${REGISTRY}fusen-${svc}:${VERSION}"
done

echo "==> Assembling bundle..."
mkdir -p "$WORK_DIR/$PKG_NAME"
cp -r "$REPO_ROOT/cloud/deploy/selfhosted/"* "$WORK_DIR/$PKG_NAME/"
echo "$VERSION" > "$WORK_DIR/$PKG_NAME/VERSION"

# Default registry in .env
cat > "$WORK_DIR/$PKG_NAME/.env.defaults" <<EOF
FUSEN_VERSION=$VERSION
FUSEN_IMAGE_REGISTRY=$REGISTRY
EOF

tar czf "$DIST_DIR/${PKG_NAME}-online.tar.gz" -C "$WORK_DIR" "$PKG_NAME"

echo ""
echo "Bundle created: $DIST_DIR/${PKG_NAME}-online.tar.gz"
echo "Size: $(du -h "$DIST_DIR/${PKG_NAME}-online.tar.gz" | cut -f1)"