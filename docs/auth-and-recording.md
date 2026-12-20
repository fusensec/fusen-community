# Authenticated scanning & login recording

Only scan applications you own or are authorised to test. Use a dedicated
**least-privilege test account** — never a personal or admin account.

## Auth types
`form` (login URL + fields + optional recorded steps; covers MFA/SSO via steps),
`recorded` (recorded steps are the login itself; password field + success URL),
`cookie` (pre-obtained session cookie), `bearer` (Authorization: Bearer),
`basic` (HTTP Basic), `header` (custom headers). GUI: New Scan → Scan Options →
Authenticated scan. CLI: `--auth-config auth.yaml`.

## Credential safety
- Put secrets in environment variables: any string can use `${env:VAR}`;
  loading fails loudly if the variable is unset.
- **Passwords are never recorded** by the CLI recorder or extensions.
  Non-password values (username, codes typed in text fields) **are** recorded
  in plaintext — review steps before sharing, clear extension storage and
  clipboard after use, never commit auth YAML/JSON.
- GUI-submitted auth is encrypted at rest (Fernet) and unsealed only in worker
  memory. Serve the GUI over HTTPS.

## CLI recorder
```bash
export APP_PASSWORD='...'   # referenced, not recorded
fusen record-login https://app.example.com/login -o auth.yaml
fusen dast https://app.example.com --auth-config auth.yaml
```
A browser opens; log in, press Enter in terminal. Output YAML is `chmod 600`;
the password is never recorded — set it via the `${env:APP_PASSWORD}`
field/step placeholder before scanning. Steps JSON is
also printed for pasting into the GUI Recorded steps field.

## Browser extensions
Chrome/Edge: `chrome://extensions` → Developer mode → Load unpacked →
`extensions/chrome-login-recorder/`. Firefox: `about:debugging` → This Firefox
→ Load Temporary Add-on → `extensions/firefox-login-recorder/manifest.json`
(temporary; removed on restart unless signed).

Record: open the start page → Start recording (the start URL is recorded
automatically as a `navigate` step) → navigate to the login page and log
in → Stop → Copy steps JSON. Every page navigation during recording is
recorded as a deduplicated `navigate` step (link clicks record the target
URL, not a fragile selector; clicks on plain containers are ignored), so
starting on a home page and clicking through to the login form replays
correctly. On Stop, the final landing `navigate` is replaced by the
trailing `expect_url` success check.
Password fields are recorded only as a `${env:FUSEN_PASS}` placeholder fill —
the value itself is never recorded. Then **Clear** in the extension.
Recording is global across tabs while on — stop it immediately after login.

**GUI recorded (recommended for extension recordings):** New Scan →
Authenticated scan → Auth type `recorded` → paste steps JSON → fill
**Password (required)** → Success URL auto-fills from the recording's
trailing `expect_url` step (mandatory; edit if needed). No login URL or
username fields: the steps carry them. The password is substituted for
the `${env:FUSEN_PASS}` placeholder at scan time and encrypted at rest.

**GUI form:** New Scan → Authenticated scan → Auth type `form` → enter Login URL,
Username (value) and **Password (value) — you must fill the password in this
field**; Fusen auto-detects the username/password inputs on the page and
encrypts the credentials at rest. Paste recorded steps into Recorded steps
only for extra flows (OTP, SSO, post-login clicks); steps replay after the
form login, so the password does not go in the steps JSON.

**Success URL is mandatory** for `form` and `recorded` auth
(`success.url_contains` or `success.selector`; a trailing `expect_url`
step satisfies it). Configs without one now fail to load — a failed login
must never be reported as authenticated. **Breaking change:** add
`success:` to existing form/recorded auth YAML.

**CLI recorded:** `type: recorded` with `login.steps` + `login.success`;
export the placeholder variable before scanning:
`FUSEN_PASS='...' fusen dast <url> --auth-config auth.yaml` — loading fails
loudly if it is unset; the literal placeholder is never typed.

## Recorded steps
Types: `fill click select check press navigate wait wait_for expect_url`.
Extension records navigate (start URL + each navigation), click/fill/select/check/press,
with per-keystroke fills coalesced; add wait_for manually for SSO/MFA redirects. Selectors prefer id/data-testid/name/aria-label.
