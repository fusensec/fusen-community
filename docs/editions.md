# Editions: Community vs Enterprise

Fusen Community is the open-source edition (AGPL-3.0-or-later, 0.1.0 Alpha,
single-tenant, self-hosted). Enterprise is a separate commercial edition.
Contact: hello@fusensec.dev.

| Capability | Community | Enterprise |
|---|---|---|
| SAST (Semgrep) + SCA (Trivy) + secrets (Gitleaks) + image | Yes | Yes |
| Extra SAST engines (Bandit, gosec, Brakeman) + IaC (Checkov) | No | Yes |
| DAST profiles | quick, normal | + comprehensive, custom |
| Client-library SCA, scheduling, data refresh | Yes | Yes |
| Reports PDF/HTML/JSON/SARIF, baselines | Yes | Yes |
| Blind/OOB (out-of-band) checks | No | Yes |
| LLM Top 10 / PQC TLS checks | No | Yes |
| Postman collection scanning | No | Yes |
| Organisations, RBAC, SSO/OIDC, audit log | No | Yes |
| Compliance reports (SOC 2, ISO 27001, PCI DSS, …) | No | Yes |
| Ticketing/SIEM integrations, IDE plugins | No | Yes |
| Licensing | AGPL-3.0-or-later | Commercial licence |

Community is a complete scanner for individuals and small teams, not a
crippled demo: Semgrep SAST + Trivy SCA + Gitleaks secrets + DAST,
scheduling and reporting. Enterprise
adds depth (blind/OOB, comprehensive DAST), governance (SSO/RBAC/compliance)
and integrations for larger organisations.
