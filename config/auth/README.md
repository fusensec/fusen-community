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
| `recorded-login.example.yaml` | `recorded` | Extension/CLI recorded steps; password via GUI field or `FUSEN_PASS` |

## Form login

```bash
export APP_USERNAME='user@example.com'
export APP_PASSWORD='...'
python main.py dast https://app.example.com \
  --profile custom --auth-config config/auth/form.yaml
```

`auth.login.success.url_contains` and/or `selector` are **mandatory**
for `form` and `recorded` auth (a trailing `expect_url` step also
satisfies it): without a success signal the scanner cannot tell a
logged-in session from a failed login, so the config fails to load.

## Recorded login

`fusen record-login <login-url>` and the browser extensions record the
start URL (`navigate`), coalesced fills, a `${env:FUSEN_PASS}` password
placeholder (the value is never recorded) and the landing path as a
trailing `expect_url`. In the GUI choose auth type **recorded**, paste
the steps and fill the required **Password** field; on the CLI export
`FUSEN_PASS` before scanning.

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
