# Fusen Login Recorder (Chrome / Edge)

Records login interactions in your browser and copies them as JSON for the
Fusen GUI.

## Install

1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select this folder.

## Record

1. Click the Fusen Login Recorder icon → **Start recording**.
2. Log in to your target application normally.
3. Click **Stop recording**, then **Copy steps JSON**.
4. In Fusen: New Scan → Scan Options → Authenticated scan → `form` →
   **Recorded steps** → paste the JSON.

Password fields are ignored. Add password steps manually with
`${env:VAR}` placeholders if needed. Do not commit recorded files.

Recording auto-captures the start URL and every page navigation during recording (`navigate`, deduplicated; link clicks become `navigate` to the href, junk container clicks are ignored), a `${env:FUSEN_PASS}` password placeholder (value never recorded), and on Stop the landing path as a trailing `expect_url` success check. Use GUI auth type **recorded**, paste steps, and fill the Password field (required); Success URL auto-fills from `expect_url`.
