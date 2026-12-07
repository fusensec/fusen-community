#!/usr/bin/env bash
# ---------------------------------------------------------------------
# Fusen Self-Hosted Backup
# ---------------------------------------------------------------------
# Produces a timestamped tarball in ./backups/ containing:
#
#   - postgres.sql.gz      full Postgres dump
#   - minio-data.tar.gz    MinIO volume contents
#   - .env.backup          the deployment's .env (chmod 600)
#   - Caddyfile.backup     the deployment's Caddyfile
#   - MANIFEST             version, date, sha256 of each file
#
# Usage:
#   ./backup.sh                  # writes backups/fusen-backup-<ts>.tar.gz
#   ./backup.sh --keep 30        # prune backups older than 30 days
# ---------------------------------------------------------------------
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
source ./scripts/lib.sh

KEEP_DAYS=14
while [ $# -gt 0 ]; do
    case "$1" in
        --keep) KEEP_DAYS="$2"; shift 2 ;;
        -h|--help) sed -n '3,17p' "$0" | sed 's/^# //; s/^#$//'; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
done

[ -f .env ] || die "No .env found. Is this a Fusen install directory?"
setup_sudo

# Compose project name (from compose file: name: fusen)
PROJECT="fusen"
VERSION="$(grep '^FUSEN_VERSION=' .env 2>/dev/null | cut -d= -f2 || echo "unknown")"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="$SCRIPT_DIR/backups"
WORK_DIR="$(mktemp -d)"
FINAL="$BACKUP_DIR/fusen-backup-${TS}.tar.gz"

mkdir -p "$BACKUP_DIR"

cleanup() { rm -rf "$WORK_DIR"; }
trap cleanup EXIT

# ---------------------------------------------------------------------
# 1. Postgres dump
# ---------------------------------------------------------------------
info "Dumping Postgres..."
docker compose exec -T postgres \
    pg_dump -U scanner -d scanner --no-owner --no-acl \
    | gzip -9 > "$WORK_DIR/postgres.sql.gz"
ok "Postgres dump: $(du -h "$WORK_DIR/postgres.sql.gz" | cut -f1)"

# ---------------------------------------------------------------------
# 2. MinIO data
# ---------------------------------------------------------------------
info "Archiving MinIO volume..."
docker run --rm \
    -v "${PROJECT}_minio_data:/data:ro" \
    -v "$WORK_DIR:/backup" \
    alpine:3.20 \
    tar czf /backup/minio-data.tar.gz -C /data .
ok "MinIO archive: $(du -h "$WORK_DIR/minio-data.tar.gz" | cut -f1)"

# ---------------------------------------------------------------------
# 3. Config files
# ---------------------------------------------------------------------
info "Copying config files..."
cp .env "$WORK_DIR/.env.backup"
[ -f Caddyfile ] && cp Caddyfile "$WORK_DIR/Caddyfile.backup" || true

# ---------------------------------------------------------------------
# 4. Manifest
# ---------------------------------------------------------------------
cat > "$WORK_DIR/MANIFEST" <<EOF
Fusen backup
============
Created:       $(date -u +%Y-%m-%dT%H:%M:%SZ)
Fusen version: ${VERSION}
Host:          $(hostname)
Compose:       ${PROJECT}

Files in this archive:
  postgres.sql.gz     Full database dump (pg_dump --no-owner --no-acl)
  minio-data.tar.gz   Contents of the minio_data volume
  .env.backup         Deployment environment file
  Caddyfile.backup    Caddy configuration (if present)

Checksums:
$(cd "$WORK_DIR" && sha256sum postgres.sql.gz minio-data.tar.gz .env.backup 2>/dev/null || true)
EOF

# ---------------------------------------------------------------------
# 5. Bundle
# ---------------------------------------------------------------------
info "Writing $FINAL ..."
tar czf "$FINAL" -C "$WORK_DIR" .
chmod 600 "$FINAL"
ok "Backup complete: $FINAL"
ok "Size: $(du -h "$FINAL" | cut -f1)"

# ---------------------------------------------------------------------
# 6. Prune old backups
# ---------------------------------------------------------------------
if [ "$KEEP_DAYS" -gt 0 ] && [ -d "$BACKUP_DIR" ]; then
    DELETED=$(find "$BACKUP_DIR" -name 'fusen-backup-*.tar.gz' \
        -type f -mtime +"$KEEP_DAYS" -print -delete | wc -l)
    if [ "$DELETED" -gt 0 ]; then
        ok "Pruned $DELETED backup(s) older than $KEEP_DAYS days."
    fi
fi