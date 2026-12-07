# Fusen — Self-Hosted

The complete application security platform, running inside your own
infrastructure. SAST, DAST, SCA, secrets scanning, correlation, and AI
triage — no cloud dependency, no data egress.

## Requirements

| Item    | Minimum                     | Recommended              |
|---------|-----------------------------|--------------------------|
| CPU     | 4 vCPU                      | 8 vCPU                   |
| RAM     | 8 GB                        | 16 GB                    |
| Disk    | 100 GB SSD                  | 250 GB SSD               |
| OS      | Ubuntu 22.04 / Debian 12    | Ubuntu 24.04 LTS         |
| Docker  | 24.0+ (with Compose v2)     | Latest stable            |

Two extra points:

- **Domain:** a public DNS name pointing at this server. Caddy uses it to
  obtain a Let's Encrypt certificate. For air-gapped deployments, a
  DNS name that resolves internally is fine; Caddy falls back to its own
  internal CA.
- **Open ports:** 22 (SSH), 80, 443.

## Install

```bash
tar xzf fusen-selfhosted-1.0.0-*.tar.gz
cd fusen-selfhosted-1.0.0
sudo ./install.sh