"""Checks passwords against the Have I Been Pwned Pwned Passwords API.

Uses the k-Anonymity model: only the first 5 characters of the
password's SHA-1 hash are sent over the network. The full hash match
is resolved locally.
"""
from __future__ import annotations

import hashlib
import logging

import httpx

logger = logging.getLogger(__name__)

_HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"
_REQUEST_TIMEOUT = 5.0


async def is_password_breached(password: str) -> tuple[bool, int]:
    """Return (is_breached, breach_count).

    Sends only the SHA-1 hash prefix (5 chars) to HIBP.
    Returns (False, 0) on any error — the check fails open so a
    network problem never blocks signup.
    """
    if not password:
        return False, 0

    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]

    try:
        async with httpx.AsyncClient(timeout=_REQUEST_TIMEOUT) as client:
            resp = await client.get(
                f"{_HIBP_RANGE_URL}{prefix}",
                headers={
                    "User-Agent": "Fusen-Security-Scanner",
                    "Add-Padding": "true",  # Prevents traffic-analysis attacks
                },
            )
            if resp.status_code != 200:
                logger.warning("HIBP range query returned %d", resp.status_code)
                return False, 0

            for line in resp.text.splitlines():
                hash_suffix, _, count = line.partition(":")
                if hash_suffix == suffix:
                    return True, int(count)
    except Exception as e:
        logger.warning("HIBP check failed (fail-open): %s", e)

    return False, 0