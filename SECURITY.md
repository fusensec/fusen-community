# Security Policy

Fusen Community is an application-security scanner (SAST + DAST + SCA +
secrets, correlated). Because it handles source code, scan targets, and
credentials for authenticated scanning, we take vulnerabilities in Fusen
itself seriously.

## Reporting a vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Email **hello@fusensec.dev** with:

- A description of the issue and its impact
- Steps to reproduce (version/commit, deployment type: CLI or Docker Compose)
- Any proof-of-concept, logs, or screenshots (redact real credentials/targets)

We aim to acknowledge reports within 3 business days and to agree a
disclosure timeline with you. Please give us a reasonable window to fix
before public disclosure. We credit reporters in the changelog unless you
ask not to be named.

## Supported versions

Fusen Community is currently **0.1.0 Alpha**. Only the latest release /
`main` receives security fixes. There is no long-term support branch yet.

| Version | Supported |
| --- | --- |
| 0.1.x (Alpha) | ✅ latest only |
| Older | ❌ |

## Authorised use

Only scan systems you own or are explicitly authorised to test.
Unauthorised scanning may be illegal. You are responsible for how you use
this tool; see the licence (AGPL-3.0-or-later) for warranty terms.

## Deployment hardening

- Do not expose Community self-registration to the public internet.
  Community is single-tenant and intended for private/self-hosted use.
- Terminate TLS at a reverse proxy; keep Postgres, Redis, and MinIO off
  public interfaces — only the web port should be reachable.
- Keep `.env` at mode `600`, use fresh secrets, and never commit `.env`,
  tokens, auth configs with real credentials, or scan reports.
- Authenticated-scan credentials should be passed via environment
  variables, not stored in YAML committed to a repository.
- Keep the stack updated: scanner data (Trivy/Retire.js) and dependencies
  change frequently.
