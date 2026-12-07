# DAST authentication configs

These are templates for `python main.py dast <url> --auth-config <file>`
(or `SCANNER_AUTH_CONFIG_PATH=/path/to/file` for cloud workers).

**Never put real secrets in these files.** Every value supports
`${env:NAME}` substitution; the loader fails loudly if a referenced
variable is unset, so a scan can never silently run unauthenticated.

## Available templates

| File | `auth.type` | Use case |
|---|---|---|
| `form.yaml` | `form` | Username/password form login |
| `crapi.yaml` | `form` | OWASP crAPI quick start |
| `cookie.yaml` | `cookie` | Paste an already-obtained session cookie |
| `bearer.yaml` | `bearer` | `Authorization: Bearer <token>` |
| `basic.yaml` | `basic` | HTTP Basic authentication |
| `header.yaml` | `header` | Arbitrary headers (API keys, custom auth) |

## Form login

```bash
export APP_USERNAME='user@example.com'
export APP_PASSWORD='...'
python main.py dast https://app.example.com \
  --profile custom --auth-config config/auth/form.yaml
```

`auth.login.success.url_contains` and/or `selector` are **required in
practice**: without a success signal the scanner cannot tell a logged-in
session from a failed login, and the whole crawl may be done anonymously.

`auth.login.steps` replays arbitrary browser actions after the initial
submit — use it for MFA, SSO redirects and OAuth consent screens. Supported
step types: `fill`, `click`, `select`, `check`, `press`, `navigate`, `wait`,
`wait_for`, `expect_url`.

## Cloud workers

For a deployment-wide default, set in `.env`:

```dotenv
SCANNER_AUTH_CONFIG_PATH=/etc/fusen/auth.yaml
```

Per-scan auth submitted through the website takes priority over this
default and works in every deployment mode.
