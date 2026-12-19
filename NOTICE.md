# Notice

Fusen Community is licensed under the GNU Affero General Public License,
version 3 or later (AGPL-3.0-or-later). See [LICENSE](LICENSE) for the
full text.

Copyright © 2026 Fusen contributors.

## Third-party components

Fusen Community builds on open-source tools and data. They remain under
their own licences; this project does not relicense them. In particular:

| Component | Used for | Licence (upstream) |
| --- | --- | --- |
| Semgrep (OSS engine + rules) | SAST | LGPL-2.1 (engine); rules under their own terms |
| Trivy | SCA / image / licence / secrets rules | Apache-2.0 |
| Gitleaks | Secrets scanning | MIT |
| Checkov | IaC scanning | Apache-2.0 |
| Retire.js database | Client-library CVE data | Apache-2.0 (data under upstream terms) |
| Wappalyzer (optional) | Technology fingerprinting | GPL-3.0 / upstream terms |
| Playwright + Chromium | DAST browser automation | Apache-2.0 / BSD-style (Chromium) |
| FastAPI, SQLAlchemy, Pydantic | Web service | MIT / BSD |
| React, Vite, Tailwind CSS | Web UI | MIT |
| PostgreSQL, Redis, MinIO | Stack services (separate containers) | PostgreSQL / BSD-3 / AGPL-3.0 respectively |

Notes:

- Semgrep Pro is **not** included and is not open source. Community
  defaults to the OSS engine; Pro is enabled only if you supply your own
  Semgrep App token under Semgrep's terms.
- Vulnerability data (Trivy DB, Retire.js, OSV, NVD) is downloaded at
  build/runtime or pre-loaded for air-gapped use, and remains subject to
  each source's terms.
- Container images for Postgres/Redis/MinIO are pulled from their
  upstream registries and are not redistributed as part of this codebase.

If you redistribute Fusen Community (including as a hosted service),
AGPL-3.0-or-later obligations apply to this codebase; third-party
components above keep their respective licences.
