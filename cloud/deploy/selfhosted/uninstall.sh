#!/usr/bin/env bash
# ---------------------------------------------------------------------
# Fusen Self-Hosted Uninstall
# ---------------------------------------------------------------------
# Stops the stack. Does NOT delete data unless --wipe is passed.
#
# Usage:
#   ./uninstall.sh          # stop containers, keep volumes and .env
#   ./uninstall.sh --wipe   # also delete every volume, .env, Caddyfile,
#                           # backups/ — irrecoverable
# ---------------------------------------------------------------------
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
source ./scripts/lib.sh

WIPE=false
[ "${1:-}" = "--wipe" ] && WIPE=true

[ -f docker-compose.yml ] || die "No docker-compose.yml here. Run from the install directory."

setup_sudo

info "Stopping Fusen stack..."
docker compose down

if [ "$WIPE" = "true" ]; then
    echo ""
    _red "WIPE MODE: this will delete every volume, .env, Caddyfile, and backups/."
    read -rp "Type 'WIPE' to confirm: " CONFIRM
    if [ "$CONFIRM" != "WIPE" ]; then
        info "Cancelled. Containers were stopped but data is preserved."
        exit 0
    fi

    info "Removing volumes..."
    $SUDO docker volume rm \
        fusen_pg_data \
        fusen_redis_data \
        fusen_minio_data \
        fusen_caddy_data \
        fusen_caddy_config 2>/dev/null || true

    info "Removing config files..."
    rm -f .env Caddyfile INITIAL_CREDENTIALS.txt

    info "Removing backups..."
    rm -rf backups/

    _green "Fusen removed. All data and configuration deleted."
else
    _green "Fusen stopped. Data and configuration are preserved."
    echo ""
    echo "  To restart:  docker compose up -d"
    echo "  To wipe:     ./uninstall.sh --wipe"
fi