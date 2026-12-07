#!/usr/bin/env bash
# ---------------------------------------------------------------------
# Fusen Self-Hosted Restore
# ---------------------------------------------------------------------
# Restores a deployment from a tarball produced by backup.sh.
# Stops the stack, wipes existing data, restores Postgres + MinIO,
# then restarts the stack.
#
# Usage:
#   ./restore.sh backups/fusen-backup-20261021T030000Z.tar.gz
#
# WARNING: This DESTROYS current data. You will be asked to confirm.
# ---------------------------------------------------------------------
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
source ./scripts/lib.sh

if [ $# -ne 1 ]; then
    die "Usage: $0 <backup.tar.gz>"
fi

BACKUP="$1"
[ -f "$BACKUP" ] || die "Backup file not found: $BACKUP"

setup_sudo
preflight_docker

# ---------------------------------------------------------------------
# Confirm
# ---------------------------------------------------------------------
echo ""
_yellow "RESTORE WILL DESTROY EVERYTHING CURRENTLY IN THIS DEPLOYMENT:"
echo "  - Postgres database"
echo "  - MinIO object storage"
echo ""
echo "Backup source: $BACKUP"
echo ""
read -rp "Type 'RESTORE' to proceed: " CONFIRM
if [ "$CONFIRM" != "RESTORE" ]; then
    info "Cancelled."
    exit 0
fi

# ---------------------------------------------------------------------
# Extract
# ---------------------------------------------------------------------
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

info "Extracting backup..."
tar xzf "$BACKUP" -C "$WORK_DIR"
[ -f "$WORK_DIR/postgres.sql.gz" ] || die "postgres.sql.gz missing from backup."
[ -f "$WORK_DIR/minio-data.tar.gz" ] || die "minio-data.tar.gz missing from backup."

# ---------------------------------------------------------------------
# Restore .env
# ---------------------------------------------------------------------
if [ -f "$WORK_DIR/.env.backup" ]; then
    info "Restoring .env from backup (old one kept as .env.pre-restore)..."
    [ -f .env ] && mv .env ".env.pre-restore-$(date +%s)" || true
    cp "$WORK_DIR/.env.backup" .env
    chmod 600 .env
fi
if [ -f "$WORK_DIR/Caddyfile.backup" ]; then
    cp "$WORK_DIR/Caddyfile.backup" Caddyfile
fi

# ---------------------------------------------------------------------
# Stop everything and wipe volumes
# ---------------------------------------------------------------------
info "Stopping Fusen stack..."
docker compose down

info "Removing existing volumes..."
$SUDO docker volume rm fusen_pg_data fusen_minio_data 2>/dev/null || true
# redis_data doesn't hold source-of-truth data; safe to keep.

# ---------------------------------------------------------------------
# Start just the data services
# ---------------------------------------------------------------------
info "Starting Postgres and MinIO..."
docker compose up -d postgres minio

# Wait for Postgres
for i in $(seq 1 30); do
    if docker compose exec -T postgres pg_isready -U scanner -d scanner >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
ok "Postgres is ready."

# ---------------------------------------------------------------------
# Restore Postgres
# ---------------------------------------------------------------------
info "Restoring Postgres database (this can take a minute)..."
gunzip -c "$WORK_DIR/postgres.sql.gz" | \
    docker compose exec -T postgres psql -U scanner -d scanner -q
ok "Postgres restored."

# ---------------------------------------------------------------------
# Restore MinIO
# ---------------------------------------------------------------------
info "Restoring MinIO volume..."
docker run --rm \
    -v "fusen_minio_data:/data" \
    -v "$WORK_DIR:/backup:ro" \
    alpine:3.20 \
    sh -c "cd /data && tar xzf /backup/minio-data.tar.gz"
ok "MinIO restored."

# ---------------------------------------------------------------------
# Bring everything up
# ---------------------------------------------------------------------
info "Starting full stack..."
docker compose up -d
wait_for_healthy api 180 || die "API did not become healthy. Check logs."

echo ""
_green "Restore complete."
echo ""
echo "  URL: https://$(grep '^SCANNER_PUBLIC_URL=' .env | cut -d= -f2 | sed 's|https://||')"
echo ""