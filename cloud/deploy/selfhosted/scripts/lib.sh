#!/usr/bin/env bash
# Shared helpers for the Fusen install/upgrade/backup scripts.
# Sourced by install.sh, upgrade.sh, backup.sh, restore.sh.

set -euo pipefail

# ---------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------
_red()    { printf '\033[0;31m%s\033[0m\n' "$*"; }
_green()  { printf '\033[0;32m%s\033[0m\n' "$*"; }
_yellow() { printf '\033[0;33m%s\033[0m\n' "$*"; }
_blue()   { printf '\033[0;34m%s\033[0m\n' "$*"; }

info()  { _blue  "==> $*"; }
ok()    { _green "    $*"; }
warn()  { _yellow "    WARN: $*"; }
err()   { _red   "    ERROR: $*" >&2; }
die()   { err "$*"; exit 1; }

# ---------------------------------------------------------------------
# Detect sudo requirement
# ---------------------------------------------------------------------
setup_sudo() {
    if [ "$(id -u)" -eq 0 ]; then
        SUDO=""
    elif sudo -n true 2>/dev/null; then
        SUDO="sudo"
    else
        die "Please run as root, or configure passwordless sudo for this user."
    fi
    export SUDO
}

# ---------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------
preflight_docker() {
    command -v docker >/dev/null 2>&1 || \
        die "Docker is not installed. Install it first: https://docs.docker.com/engine/install/"
    docker info >/dev/null 2>&1 || \
        die "The Docker daemon is not running, or this user cannot reach it."
    docker compose version >/dev/null 2>&1 || \
        die "Docker Compose v2 is required. Install the compose plugin."
}

preflight_curl() {
    command -v curl >/dev/null 2>&1 || \
        die "curl is required. Install it with your package manager."
}

preflight_openssl() {
    command -v openssl >/dev/null 2>&1 || \
        die "openssl is required to generate secrets."
}

# ---------------------------------------------------------------------
# Random generator
# ---------------------------------------------------------------------
rand_hex() {
    local n="${1:-32}"
    openssl rand -hex "$n"
}

rand_url_safe() {
    local n="${1:-48}"
    # openssl rand -base64 produces / and + which need stripping
    openssl rand -base64 "$n" | tr -d '\n=+/' | head -c "$n"
}

# ---------------------------------------------------------------------
# Health waiter
# ---------------------------------------------------------------------
wait_for_healthy() {
    local service="${1:-api}" timeout="${2:-120}" elapsed=0
    info "Waiting for $service to become healthy (max ${timeout}s)..."
    while [ "$elapsed" -lt "$timeout" ]; do
        local status
        status=$(docker compose ps --format json "$service" 2>/dev/null \
            | python3 -c 'import sys,json
for line in sys.stdin:
    try:
        d = json.loads(line)
        print(d.get("Health", ""))
    except Exception:
        pass' 2>/dev/null || echo "")

        if [ "$status" = "healthy" ]; then
            ok "$service is healthy."
            return 0
        fi

        sleep 2
        elapsed=$((elapsed + 2))
        if [ $((elapsed % 10)) -eq 0 ]; then
            printf '    still waiting (%ds)...\n' "$elapsed"
        fi
    done
    err "$service did not become healthy within ${timeout}s."
    docker compose logs --tail 50 "$service" >&2 || true
    return 1
}

# ---------------------------------------------------------------------
# Fail-fast check on docker compose up
# ---------------------------------------------------------------------
compose_up() {
    if ! docker compose up -d --remove-orphans; then
        err "docker compose up failed."
        docker compose logs --tail 50 >&2 || true
        return 1
    fi
}