#!/usr/bin/env bash
# ---------------------------------------------------------------------
# Fusen Self-Hosted Upgrade
# ---------------------------------------------------------------------
# Runs a backup first (unless --no-backup), then pulls the new images
# from the registry (or uses pre-loaded air-gap images), restarts the
# stack, and waits for health. Migrations run automatically when the
# new API container starts.
#
# Usage:
#   ./upgrade.sh                  # online pull
#   ./upgrade.sh --airgap         # load new images from ./images-new/
#   ./upgrade.sh --no-backup      # skip the pre-upgrade backup
#   ./upgrade.sh --version 1.2.0  # pin to a specific version
# ---------------------------------------------------------------------
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
source ./scripts/lib.sh

AIRGAP=false
SKIP_BACKUP=false
NEW_VERSION=""
NEW_IMAGES_DIR="images-new"

while [ $# -gt 0 ]; do
    case "$1" in
        --airgap)     AIRGAP=true; shift ;;
        --no-backup)  SKIP_BACKUP=true; shift ;;
        --version)    NEW_VERSION="$2"; shift 2 ;;
        --version=*)  NEW_VERSION="${1#*=}"; shift ;;
        --images)     NEW_IMAGES_DIR="$2"; shift 2 ;;
        -h|--help)
            sed -n '3,14p' "$0" | sed 's/^# //; s/^#$//'
            exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
done

[ -f .env ] || die "No .env found — this doesn't look like a Fusen install directory."

setup_sudo
preflight_docker

# ---------------------------------------------------------------------
# Pre-upgrade backup
# ---------------------------------------------------------------------
if [ "$SKIP_BACKUP" = "false" ]; then
    info "Running pre-upgrade backup..."
    ./backup.sh
    ok "Backup complete."
else
    warn "Skipping backup (--no-backup)."
fi

# ---------------------------------------------------------------------
# Update version if asked
# ---------------------------------------------------------------------
if [ -n "$NEW_VERSION" ]; then
    info "Updating FUSEN_VERSION to $NEW_VERSION in .env ..."
    if grep -q '^FUSEN_VERSION=' .env; then
        sed -i "s/^FUSEN_VERSION=.*/FUSEN_VERSION=${NEW_VERSION}/" .env
    else
        echo "FUSEN_VERSION=${NEW_VERSION}" >> .env
    fi
    ok "Pinned to $NEW_VERSION."
fi

# ---------------------------------------------------------------------
# Load air-gap images if asked
# ---------------------------------------------------------------------
if [ "$AIRGAP" = "true" ]; then
    [ -d "$NEW_IMAGES_DIR" ] || die "Air-gap directory not found: $NEW_IMAGES_DIR"
    shopt -s nullglob
    tars=("$NEW_IMAGES_DIR"/*.tar)
    [ ${#tars[@]} -gt 0 ] || die "No .tar files in $NEW_IMAGES_DIR"
    info "Loading ${#tars[@]} new image(s)..."
    for t in "${tars[@]}"; do
        printf '    loading %s ...\n' "$(basename "$t")"
        $SUDO docker load -i "$t"
    done
else
    info "Pulling updated images..."
    docker compose pull || die "docker compose pull failed"
fi

# ---------------------------------------------------------------------
# Recreate containers
# ---------------------------------------------------------------------
info "Recreating containers..."
docker compose up -d --remove-orphans

# Wait for the API to become healthy. It runs alembic on start.
if ! wait_for_healthy api 180; then
    err "API did not become healthy after upgrade."
    err "Check: docker compose logs api"
    err ""
    err "To roll back:"
    err "  1. Edit .env and set FUSEN_VERSION back to the prior version."
    err "  2. Run ./upgrade.sh --no-backup again."
    err "  3. If the DB schema changed, restore from the pre-upgrade"
    err "     backup in backups/."
    exit 1
fi

# ---------------------------------------------------------------------
# Wait for worker + web
# ---------------------------------------------------------------------
wait_for_healthy web 60 || warn "web did not report healthy (non-fatal)."

echo ""
_green "Upgrade complete."
echo ""
echo "  API, worker, web, scheduler restarted."
echo "  Migrations ran automatically on API startup."
echo ""