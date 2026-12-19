"""Email delivery with SMTP and HTML templates.

Templates use ``string.Template`` syntax (``$name`` or ``${name}``),
not ``str.format``. This is deliberate: the HTML templates contain
CSS blocks (``body { ... }``) and JavaScript literals that break
``.format()`` because the braces are interpreted as field markers.

A missing variable in ``Template.substitute`` raises ``KeyError``,
which the caller converts to a clear error. ``safe_substitute``
would silently leave the placeholder in the output, which is worse.
"""
from __future__ import annotations

import asyncio
import logging
import smtplib
from email.message import EmailMessage
from pathlib import Path
from string import Template

from cloud.settings import get_settings

logger = logging.getLogger(__name__)

_TEMPLATES_DIR = Path(__file__).parent.parent / "templates" / "emails"


def _load_template(name: str) -> Template:
    """Load a template file as a ``string.Template``.

    Returns an empty template if the file is missing. The caller
    falls back to a plain-text default in that case.
    """
    p = _TEMPLATES_DIR / name
    if not p.exists():
        logger.warning("Email template missing: %s", p)
        return Template("")
    return Template(p.read_text(encoding="utf-8"))


def _send_sync(
    to: str,
    subject: str,
    body_text: str,
    body_html: str | None = None,
    reply_to: str | None = None,
) -> None:
    settings = get_settings()
    msg = EmailMessage()
    msg["From"] = settings.smtp_from
    msg["To"] = to
    msg["Subject"] = subject
    if reply_to:
        msg["Reply-To"] = reply_to
    msg.set_content(body_text)
    if body_html:
        msg.add_alternative(body_html, subtype="html")

    if settings.smtp_port == 465:
        # Implicit TLS (SMTPS). Stalwart and most relays listen on 465.
        with smtplib.SMTP_SSL(
            settings.smtp_host, settings.smtp_port, timeout=20,
        ) as smtp:
            if settings.smtp_user:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(msg)
        return

    with smtplib.SMTP(
        settings.smtp_host, settings.smtp_port, timeout=20,
    ) as smtp:
        if settings.smtp_use_tls:
            smtp.starttls()
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.send_message(msg)

async def send_email(
    to: str,
    subject: str,
    body_text: str,
    body_html: str | None = None,
    reply_to: str | None = None,
) -> None:
    settings = get_settings()

    if not settings.smtp_host:
        if settings.email_console_fallback:
            logger.info(
                "\n=== EMAIL (console fallback) ===\n"
                "To:       %s\n"
                "Reply-To: %s\n"
                "Subject:  %s\n"
                "Body:\n%s\n"
                "==================================",
                to, reply_to or "(none)", subject, body_text,
            )
            return
        logger.warning(
            "SMTP not configured and console fallback disabled. "
            "Dropping email to %s", to,
        )
        return

    try:
        await asyncio.to_thread(
            _send_sync, to, subject, body_text, body_html, reply_to,
        )
        logger.info("Email sent: to=%s subject=%r", to, subject)
    except Exception as e:
        logger.error("Email send failed to=%s: %s", to, e)


# ----------------------------------------------------------------
# High-level helpers
# ----------------------------------------------------------------
async def send_verification_email(to: str, token: str) -> None:
    settings = get_settings()
    verify_url = (
        f"{settings.public_url}/verify-email?token={token}"
    )
    expires_hours = settings.email_token_expire_minutes // 60

    html_tpl = _load_template("verify_email.html")
    text_tpl = _load_template("verify_email.txt")

    try:
        html = html_tpl.substitute(
            verify_url=verify_url,
            expires_hours=expires_hours,
        )
    except KeyError as e:
        logger.error("verify_email.html missing placeholder: %s", e)
        html = ""

    try:
        text = text_tpl.substitute(
            verify_url=verify_url,
            expires_hours=expires_hours,
        )
    except KeyError as e:
        logger.error("verify_email.txt missing placeholder: %s", e)
        text = ""

    await send_email(
        to=to,
        subject="Verify your Fusen email",
        body_text=text or f"Verify your email: {verify_url}",
        body_html=html or None,
    )


async def send_password_reset_email(to: str, token: str) -> None:
    settings = get_settings()
    reset_url = (
        f"{settings.public_url}/reset-password?token={token}"
    )
    expires_minutes = settings.password_reset_expire_minutes

    html_tpl = _load_template("reset_password.html")
    text_tpl = _load_template("reset_password.txt")

    try:
        html = html_tpl.substitute(
            reset_url=reset_url,
            expires_minutes=expires_minutes,
        )
    except KeyError as e:
        logger.error("reset_password.html missing placeholder: %s", e)
        html = ""

    try:
        text = text_tpl.substitute(
            reset_url=reset_url,
            expires_minutes=expires_minutes,
        )
    except KeyError as e:
        logger.error("reset_password.txt missing placeholder: %s", e)
        text = ""

    await send_email(
        to=to,
        subject="Reset your Fusen password",
        body_text=text or f"Reset your password: {reset_url}",
        body_html=html or None,
    )