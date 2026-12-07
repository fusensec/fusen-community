"""Platform-level notifications sent to the operator.

Currently used to alert the admin when a scan fails. Every send is
best-effort: a failure here must never break the scan lifecycle.

The failure email is rendered as an HTML card that matches the
support notification styling (dark background, sky-blue accents,
metadata grid, monospaced error block). A plain-text alternative is
always included so text-only mail clients and spam filters see a
proper message.

Admin link sanitisation
-----------------------
When ``SCANNER_PUBLIC_URL`` is unset, points at ``localhost``, or
uses a private IP, the "View in admin" link would lead nowhere for
the recipient. In that case the link is omitted entirely rather
than printing a URL that resolves to the operator's own laptop.
"""
from __future__ import annotations

import html as html_mod
import logging

from cloud.services.email_service import send_email
from cloud.settings import get_settings

logger = logging.getLogger(__name__)


# ====================================================================
# Admin URL helper
# ====================================================================
def _usable_public_url() -> str:
    """Return the configured public URL, or empty string if unusable.

    A URL is unusable when it is missing, points at loopback, or
    uses a private IP range. Those values come from the default
    settings and from dev `.env` files; sending them to an operator
    produces a broken link and looks unpolished.
    """
    raw = (get_settings().public_url or "").strip().rstrip("/")
    if not raw:
        return ""

    lowered = raw.lower()
    if (
        "localhost" in lowered
        or "127.0.0.1" in lowered
        or "://0.0.0.0" in lowered
        or "://[::1]" in lowered
    ):
        return ""

    # RFC1918 ranges: 10/8, 172.16/12, 192.168/16
    for marker in ("://10.", "://192.168.", "://172.16.",
                   "://172.17.", "://172.18.", "://172.19.",
                   "://172.20.", "://172.21.", "://172.22.",
                   "://172.23.", "://172.24.", "://172.25.",
                   "://172.26.", "://172.27.", "://172.28.",
                   "://172.29.", "://172.30.", "://172.31."):
        if marker in lowered:
            return ""

    return raw


# ====================================================================
# Email body builders
# ====================================================================
def _build_scan_failure_email(
    scan_id: str,
    scan_type: str,
    user_email: str,
    error_message: str,
) -> tuple[str, str]:
    """Return ``(plain_text, html)`` for the scan-failure email."""
    esc = html_mod.escape
    tid_short = (scan_id or "")[:8]
    scan_type_upper = (scan_type or "unknown").upper()
    user_email_esc = esc(user_email or "unknown")
    error_full = (error_message or "").strip() or "No error message recorded."
    error_esc = esc(error_full[:2000])

    public_url = _usable_public_url()
    admin_url = f"{public_url}/admin" if public_url else ""

    # --- Plain text -------------------------------------------------
    text_lines = [
        f"A {scan_type_upper} scan failed.",
        "",
        f"Scan ID:  {scan_id}",
        f"Type:     {scan_type_upper}",
        f"User:     {user_email or 'unknown'}",
        "",
        "Error:",
        error_full[:2000],
    ]
    if admin_url:
        text_lines.extend(["", f"View in admin: {admin_url}"])
    text = "\n".join(text_lines)

    # --- HTML -------------------------------------------------------
    admin_block = ""
    if admin_url:
        admin_block = f"""
              <table cellpadding="0" cellspacing="0" style="margin-top:24px;">
                <tr>
                  <td>
                    <a href="{esc(admin_url)}" style="display:inline-block;background:#0ea5e9;color:#ffffff;text-decoration:none;font-weight:600;font-size:13px;padding:10px 18px;border-radius:6px;">
                      Open in admin
                    </a>
                  </td>
                </tr>
              </table>"""

    html = f"""\
<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#020617;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#020617;padding:32px 16px;">
    <tr>
      <td align="center">
        <table width="620" cellpadding="0" cellspacing="0" style="background:#0f172a;border-radius:12px;border:1px solid #1e293b;">
          <tr>
            <td style="padding:32px;">

              <!-- Header -->
              <table cellpadding="0" cellspacing="0" style="margin-bottom:20px;">
                <tr>
                  <td style="vertical-align:middle;padding-right:10px;">
                    <span style="display:inline-block;background:#dc2626;color:#ffffff;font-size:11px;font-weight:700;letter-spacing:0.5px;padding:3px 8px;border-radius:4px;text-transform:uppercase;">
                      Scan Failed
                    </span>
                  </td>
                  <td style="vertical-align:middle;">
                    <span style="color:#475569;font-size:13px;font-family:ui-monospace,Menlo,monospace;">
                      {esc(scan_type_upper)} · {esc(tid_short)}
                    </span>
                  </td>
                </tr>
              </table>

              <!-- Title -->
              <h1 style="color:#ffffff;font-size:20px;margin:0 0 20px;font-weight:700;line-height:1.3;">
                A {esc(scan_type_upper)} scan failed
              </h1>

              <!-- Metadata grid -->
              <table width="100%" cellpadding="0" cellspacing="0" style="background:#0a0e17;border:1px solid #1e293b;border-radius:8px;padding:0;margin-bottom:20px;">
                <tr>
                  <td style="padding:12px 16px;border-bottom:1px solid #1e293b;width:90px;">
                    <span style="color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.5px;">Scan ID</span>
                  </td>
                  <td style="padding:12px 16px;border-bottom:1px solid #1e293b;">
                    <span style="color:#e2e8f0;font-size:12.5px;font-family:ui-monospace,Menlo,monospace;word-break:break-all;">{esc(scan_id)}</span>
                  </td>
                </tr>
                <tr>
                  <td style="padding:12px 16px;border-bottom:1px solid #1e293b;">
                    <span style="color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.5px;">Type</span>
                  </td>
                  <td style="padding:12px 16px;border-bottom:1px solid #1e293b;">
                    <span style="color:#e2e8f0;font-size:13px;">{esc(scan_type_upper)}</span>
                  </td>
                </tr>
                <tr>
                  <td style="padding:12px 16px;">
                    <span style="color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.5px;">User</span>
                  </td>
                  <td style="padding:12px 16px;">
                    <span style="color:#e2e8f0;font-size:13px;">{user_email_esc}</span>
                  </td>
                </tr>
              </table>

              <!-- Error message -->
              <p style="color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.5px;margin:0 0 8px;">
                Error
              </p>
              <table width="100%" cellpadding="0" cellspacing="0" style="background:#0a0e17;border-left:3px solid #dc2626;border-radius:4px;margin-bottom:8px;">
                <tr>
                  <td style="padding:14px 16px;">
                    <pre style="color:#fca5a5;font-family:ui-monospace,Menlo,monospace;font-size:12.5px;line-height:1.6;margin:0;white-space:pre-wrap;word-break:break-word;">{error_esc}</pre>
                  </td>
                </tr>
              </table>
{admin_block}
            </td>
          </tr>
          <tr>
            <td style="padding:16px 32px;background:#0a0e17;border-top:1px solid #1e293b;border-radius:0 0 12px 12px;">
              <p style="color:#475569;font-size:11px;margin:0;">
                Sent by Fusen. This is an automated notification from the scan worker.
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""

    return text, html


# ====================================================================
# Public API
# ====================================================================
async def notify_scan_failed(
    scan_id: str,
    scan_type: str,
    user_email: str,
    error_message: str,
) -> None:
    """Email the admin that a scan failed.

    No-op if ``SCANNER_ADMIN_NOTIFY_EMAIL`` is unset. The admin link
    is omitted when ``SCANNER_PUBLIC_URL`` points at localhost or a
    private address, so the operator never sees a URL they cannot
    reach.
    """
    settings = get_settings()
    to = settings.admin_notify_email
    if not to:
        return

    body_text, body_html = _build_scan_failure_email(
        scan_id, scan_type, user_email, error_message,
    )

    try:
        await send_email(
            to=to,
            subject=(
                f"[Fusen] Scan failed: {scan_type} "
                f"({(scan_id or '')[:8]})"
            ),
            body_text=body_text,
            body_html=body_html,
        )
    except Exception as e:
        logger.warning("Admin failure notification failed: %s", e)