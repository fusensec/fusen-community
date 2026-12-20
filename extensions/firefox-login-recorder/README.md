# Fusen Login Recorder (Firefox)

Records login interactions in Firefox and copies them as JSON for Fusen scans.

## Install (temporary)

1. Open `about:debugging` → **This Firefox** → **Load Temporary Add-on**.
2. Select `manifest.json` in this folder.

For a persistent install, package the folder as an XPI or sign it through
Mozilla. Temporary add-ons are removed when Firefox restarts.

## Record

1. Click the Fusen Login Recorder icon → **Start recording**.
2. Log in to the target application normally.
3. Click **Stop recording**, then **Copy steps JSON**.
4. In Fusen: New Scan → Scan Options → Authenticated scan → form →
   **Recorded steps** → paste, or use **Paste from clipboard**.

Password fields are ignored. Add password steps manually with
`${env:VAR}` placeholders if needed. Do not commit recorded files.

Recording auto-captures the start URL and every page navigation during recording (`navigate`, deduplicated; link clicks become `navigate` to the href, junk container clicks are ignored), a `${env:FUSEN_PASS}` password placeholder (value never recorded), and on Stop the landing path as a trailing `expect_url` success check. Use GUI auth type **recorded**, paste steps, and fill the Password field (required); Success URL auto-fills from `expect_url`.
