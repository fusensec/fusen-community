#!/usr/bin/env bash
set -euo pipefail

GREEN='\033[0;32m'; BLUE='\033[0;34m'; RED='\033[0;31m'; NC='\033[0m'
info() { echo -e "${BLUE}==>${NC} $1"; }
ok()   { echo -e "${GREEN}    ✔${NC} $1"; }
die()  { echo -e "${RED}ERROR:${NC} $1" >&2; exit 1; }

if [ "$EUID" -ne 0 ]; then die "Please run as root (sudo ./install-airgap.sh)"; fi

info "Updating system and installing dependencies..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y && apt-get upgrade -y
apt-get install -y curl wget git ufw fail2ban dnsutils htop openssl apt-transport-https ca-certificates

info "Configuring firewall (UFW)..."
ufw default deny incoming
ufw default allow outgoing
ufw allow OpenSSH
ufw allow 80/tcp
ufw allow 443/tcp
ufw --force enable

info "Configuring swap (2GB)..."
if [ ! -f /swapfile ]; then
  fallocate -l 2G /swapfile && chmod 600 /swapfile
  mkswap /swapfile && swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

info "Enabling Fail2ban..."
systemctl enable fail2ban && systemctl start fail2ban

if ! command -v docker >/dev/null; then
  # Note: For air-gap, Docker must be pre-installed or the .deb must be in the bundle.
  die "Docker is not installed. Please install Docker offline before running this script."
fi

echo ""
info "Configuration"
read -rp "Domain name (e.g., fusen.customer.internal): " DOMAIN
read -rp "Admin email: " ADMIN_EMAIL

info "Generating secrets and writing .env..."
SECRET_KEY=$(openssl rand -hex 32)
POSTGRES_PASSWORD=$(openssl rand -hex 24)
REDIS_PASSWORD=$(openssl rand -hex 24)
MINIO_USER="fusen-$(openssl rand -hex 4)"
MINIO_PASSWORD=$(openssl rand -hex 24)

cat > .env <<EOF
SCANNER_MODE=enterprise
SCANNER_ENVIRONMENT=prod
SCANNER_DEBUG=false
SCANNER_PUBLIC_URL=https://${DOMAIN}
SCANNER_CORS_ORIGINS=https://${DOMAIN}
SCANNER_SECRET_KEY=${SECRET_KEY}
SCANNER_FIRST_ADMIN_EMAIL=${ADMIN_EMAIL}
SCANNER_ENTERPRISE_SELF_SIGNUP=false
SCANNER_LICENSE_ENFORCEMENT=false
POSTGRES_PASSWORD=${POSTGRES_PASSWORD}
REDIS_PASSWORD=${REDIS_PASSWORD}
MINIO_ROOT_USER=${MINIO_USER}
MINIO_ROOT_PASSWORD=${MINIO_PASSWORD}
FUSEN_VERSION=1.0.0
FUSEN_IMAGE_REGISTRY=
EOF
chmod 600 .env

info "Configuring Caddy with Internal CA..."
cat > Caddyfile <<EOF
${DOMAIN} {
    tls internal
    encode gzip zstd
    reverse_proxy web:80 { header_up X-Forwarded-For {remote_host} }
    header { Strict-Transport-Security "max-age=31536000; includeSubDomains"; X-Content-Type-Options "nosniff"; X-Frame-Options "DENY"; Referrer-Policy "strict-origin-when-cross-origin" }
}
www.${DOMAIN} { redir https://${DOMAIN}{uri} permanent }
EOF

info "Loading images from ./images/ ..."
if [ ! -d "images" ]; then die "./images/ directory not found. Ensure the air-gap bundle is complete."; fi
for img in images/*.tar images/*.tar.gz; do
    if [ -f "$img" ]; then
        echo "    Loading $img..."
        docker load -i "$img"
    fi
done

info "Starting stack..."
docker compose up -d

info "Waiting for API..."
until [ "$(docker inspect -f '{{.State.Health.Status}}' fusen-api-1 2>/dev/null)" == "healthy" ]; do sleep 5; echo -n "."; done
echo ""
echo -e "${GREEN}Installation Complete!${NC}"
echo -e "Export the CA certificate and distribute to users:"
echo -e "docker compose exec caddy cat /data/caddy/pki/authorities/local/root.crt > fusen-ca.crt"