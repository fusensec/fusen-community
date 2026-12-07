"""TOTP-based MFA.

Uses ``pyotp`` for code generation/verification and ``segno`` for
QR code rendering. No server-side session state — the setup flow
stores the secret on the User row with ``totp_enabled=False``
until the user confirms a code.
"""
from __future__ import annotations

import hashlib
import io
import logging
import secrets

import pyotp
import segno

logger = logging.getLogger(__name__)

_ISSUER = "Fusen"
_BACKUP_CODE_COUNT = 10


# ---------------------------------------------------------------------
# Secret + QR
# ---------------------------------------------------------------------
def generate_secret() -> str:
    """Return a fresh base32 secret."""
    return pyotp.random_base32()


def otpauth_url(secret: str, email: str) -> str:
    """Return the otpauth:// URL that authenticator apps consume."""
    return pyotp.TOTP(secret).provisioning_uri(
        name=email,
        issuer_name=_ISSUER,
    )


def qr_data_url(otpauth: str) -> str:
    """Render the otpauth URL as a PNG data URI (base64)."""
    qr = segno.make(otpauth, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="png", scale=6, border=2)
    import base64
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{b64}"


# ---------------------------------------------------------------------
# Code verification
# ---------------------------------------------------------------------
def verify_totp(secret: str, code: str) -> bool:
    """Verify a 6-digit code against the secret.

    ``valid_window=1`` accepts codes from the previous and next
    30-second window, which tolerates a few seconds of clock skew
    between the phone and the server.
    """
    if not secret or not code:
        return False
    code = code.strip().replace(" ", "")
    try:
        return pyotp.TOTP(secret).verify(code, valid_window=1)
    except Exception as e:
        logger.debug("TOTP verify failed: %s", e)
        return False


# ---------------------------------------------------------------------
# Backup codes
# ---------------------------------------------------------------------
def generate_backup_codes(
    n: int = _BACKUP_CODE_COUNT,
) -> tuple[list[str], list[str]]:
    """Return ``(plain, hashed)`` for ``n`` backup codes.

    Plain is shown to the user once. Hashed is what gets stored on
    the User row. Codes are 10 hex chars formatted as XXXXX-XXXXX.
    """
    plain: list[str] = []
    hashed: list[str] = []
    for _ in range(n):
        raw = secrets.token_hex(5).upper()
        code = f"{raw[:5]}-{raw[5:]}"
        plain.append(code)
        hashed.append(_hash_code(code))
    return plain, hashed


def consume_backup_code(
    hashed_list: list[str], code: str,
) -> tuple[bool, list[str]]:
    """Check a backup code against the hashed list.

    Returns ``(matched, remaining_hashes)``. If matched, the code is
    removed so it can't be reused.
    """
    if not hashed_list or not code:
        return False, list(hashed_list or [])
    h = _hash_code(code.strip().upper())
    if h in hashed_list:
        remaining = [x for x in hashed_list if x != h]
        return True, remaining
    return False, list(hashed_list)


def _hash_code(code: str) -> str:
    """SHA-256 of the uppercase code.

    Backup codes are single-use and high-entropy, so SHA-256 is
    sufficient. bcrypt would be overkill and slower for no security
    gain — the code is never reused, so brute force is a non-issue.
    """
    return hashlib.sha256(code.encode("utf-8")).hexdigest()