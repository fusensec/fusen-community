"""Per-scan configuration: validation and encrypted auth storage.

The browser sends a small ``scan_config`` object with each scan. Non-secret
settings (profile, selected checks) stay readable; the auth block contains
credentials and is sealed with Fernet before being written to the scan
record. The worker unseals it in memory only — secrets are never stored or
logged in plaintext.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
from typing import Any, Dict, List, Optional

from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger(__name__)

PROFILES = ("quick", "normal")
_MAX_CHECKS = 50
_MAX_NAME = 64
_AUTH_TYPES = ("form", "recorded", "cookie", "bearer", "basic", "header")


def _fernet() -> Fernet:
    from cloud.settings import get_settings

    key = base64.urlsafe_b64encode(
        hashlib.sha256(
            str(get_settings().secret_key).encode("utf-8"),
        ).digest()
    )
    return Fernet(key)


def _clean_names(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    out: List[str] = []
    for item in value:
        name = str(item).strip()
        if name and len(name) <= _MAX_NAME and name not in out:
            out.append(name)
        if len(out) >= _MAX_CHECKS:
            break
    return out


def normalize_scan_config(raw: Optional[dict]) -> Dict[str, Any]:
    """Return only supported, validated per-scan settings."""
    data = raw if isinstance(raw, dict) else {}
    out: Dict[str, Any] = {}

    profile = str(data.get("profile", "")).strip().lower()
    if profile in PROFILES:
        out["profile"] = profile

    enabled = _clean_names(data.get("enabled_checks"))
    if enabled:
        out["enabled_checks"] = enabled
    disabled = _clean_names(data.get("disabled_checks"))
    if disabled:
        out["disabled_checks"] = disabled

    auth = data.get("auth")
    if isinstance(auth, dict) and str(
        auth.get("type", ""),
    ).strip().lower() in _AUTH_TYPES:
        out["auth"] = auth
    return out


def seal_scan_config(raw: Optional[dict]) -> Dict[str, Any]:
    """Normalize and encrypt the auth block before persistence."""
    cfg = normalize_scan_config(raw)
    auth = cfg.pop("auth", None)
    if auth:
        try:
            token = _fernet().encrypt(
                json.dumps(auth).encode("utf-8"),
            ).decode("ascii")
            cfg["auth_encrypted"] = token
        except Exception as e:  # pragma: no cover - config error
            logger.warning("Could not seal auth config: %s", e)
    return cfg


def unseal_auth(config: Optional[dict]) -> Optional[Dict[str, Any]]:
    """Decrypt the auth block from a stored scan config."""
    token = (config or {}).get("auth_encrypted")
    if not token:
        return None
    try:
        plain = _fernet().decrypt(str(token).encode("ascii"))
        data = json.loads(plain)
        return data if isinstance(data, dict) else None
    except (InvalidToken, ValueError, TypeError, json.JSONDecodeError) as e:
        logger.warning("Could not unseal scan auth config: %s", e)
        return None
