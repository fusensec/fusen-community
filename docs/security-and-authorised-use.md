# Security and authorised use

**Only scan systems you own or are explicitly authorised in writing to
test.** DAST sends attack payloads (injection, SSRF, upload probes, …) and
can disrupt fragile applications or trigger WAF/IDS responses. Unauthorised
scanning may be illegal in your jurisdiction.

## Operating Fusen safely
- Do not expose an open Fusen instance to untrusted users: anyone who can
  submit a DAST scan can aim it at arbitrary targets, and uploads are
  extracted and analysed. Restrict registration and network access.
- Protect secrets: server `.env`, auth-config YAML, API keys
  (`FUSEN_API_KEY`) and LLM credentials. Never commit or share them; rotate
  anything that has been shared.
- Treat reports as sensitive: they contain vulnerability detail and
  sometimes secret locations. Store and share accordingly.
- Keep scanner data fresh ([data-refresh.md](data-refresh.md)) and Fusen
  itself updated; Alpha releases may change interfaces.
- Run DAST against staging where possible, with WAF allowlisting and a
  test account, before scanning production.

## Reporting vulnerabilities in Fusen
Email hello@fusensec.dev with details and reproduction steps. Please do
not open public issues for unpatched security vulnerabilities.
