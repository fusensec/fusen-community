"""Create, verify, list, and revoke API keys.

Key format: ``fusen_<43 url-safe chars>``. 256 bits of entropy,
prefix chosen so a user who pastes the key into a chat or log
sees an obvious "this is a secret" marker.
"""
from __future__ import annotations

import hashlib
import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import List, Optional
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.db.models.api_key import ApiKey
from cloud.db.models.user import User

logger = logging.getLogger(__name__)

_KEY_PREFIX = "fusen_"
_VALID_SCOPES = frozenset({"read", "scan", "admin"})
_SCOPE_RANK = {"read": 0, "scan": 1, "admin": 2}

# Throttle for the last_used_at write. Without this, every
# authenticated request triggers a row update. With it, one
# write per 5 minutes per key.
_LAST_USED_THROTTLE = timedelta(minutes=5)


class ApiKeyError(Exception):
    """User-facing API key error."""


def _hash_key(plaintext: str) -> str:
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def _generate(prefix: str = _KEY_PREFIX) -> tuple[str, str]:
    """Return ``(plaintext, sha256_hex)`` for a fresh key."""
    raw = secrets.token_urlsafe(32)
    plaintext = f"{prefix}{raw}"
    return plaintext, _hash_key(plaintext)


async def create_key(
    db: AsyncSession,
    *,
    user: User,
    name: str,
    scope: str = "scan",
    expires_at: Optional[datetime] = None,
) -> tuple[ApiKey, str]:
    """Create a new API key. Returns ``(model, plaintext)``.

    The plaintext is returned exactly once, to the caller. It is
    never persisted.
    """
    name = (name or "").strip()
    if not name:
        raise ApiKeyError("Name is required.")
    if len(name) > 200:
        raise ApiKeyError("Name is too long (max 200 characters).")

    scope = (scope or "scan").strip().lower()
    if scope not in _VALID_SCOPES:
        raise ApiKeyError(
            f"Invalid scope. Must be one of: "
            f"{', '.join(sorted(_VALID_SCOPES))}."
        )

    # A non-admin user cannot mint an admin-scope key. This
    # prevents privilege escalation via a workaround that would
    # otherwise pass at the API layer but fail at require_admin
    # downstream — better to reject loudly here.
    if scope == "admin" and not user.is_admin:
        raise ApiKeyError(
            "Admin scope requires an admin account."
        )

    now = datetime.now(timezone.utc)
    if expires_at is not None and expires_at <= now:
        raise ApiKeyError("Expiry must be in the future.")

    plaintext, hashed = _generate()
    key = ApiKey(
        user_id=user.id,
        name=name,
        key_hash=hashed,
        last_four=plaintext[-4:],
        scope=scope,
        expires_at=expires_at,
    )
    db.add(key)
    await db.commit()
    await db.refresh(key)

    logger.info(
        "API key created: user=%s name=%r scope=%s last_four=%s",
        user.email, name, scope, key.last_four,
    )
    return key, plaintext


async def list_keys(
    db: AsyncSession, user_id: UUID,
) -> List[ApiKey]:
    """Return all keys for a user, newest first (revoked included)."""
    result = await db.execute(
        select(ApiKey)
        .where(ApiKey.user_id == user_id)
        .order_by(ApiKey.created_at.desc())
    )
    return list(result.scalars().all())


async def revoke_key(
    db: AsyncSession, *, user: User, key_id: UUID,
) -> bool:
    """Revoke a key. Returns True if the key belonged to ``user``.

    Idempotent: revoking an already-revoked key returns True
    without modifying ``revoked_at`` again.
    """
    result = await db.execute(
        select(ApiKey).where(
            ApiKey.id == key_id,
            ApiKey.user_id == user.id,
        )
    )
    key = result.scalar_one_or_none()
    if key is None:
        return False
    if key.revoked_at is None:
        key.revoked_at = datetime.now(timezone.utc)
        await db.commit()
        logger.info(
            "API key revoked: user=%s name=%r last_four=%s",
            user.email, key.name, key.last_four,
        )
    return True


async def verify_key(
    db: AsyncSession, plaintext: str,
) -> Optional[ApiKey]:
    """Resolve a plaintext key to an active ApiKey row, or None.

    Also updates ``last_used_at`` if the key is valid, throttled
    to once per 5 minutes so CI polling does not hammer the DB.
    """
    if not plaintext or not plaintext.startswith(_KEY_PREFIX):
        return None

    hashed = _hash_key(plaintext)
    result = await db.execute(
        select(ApiKey).where(ApiKey.key_hash == hashed)
    )
    key = result.scalar_one_or_none()
    if key is None:
        return None
    if not key.is_active():
        return None

    now = datetime.now(timezone.utc)
    if (
        key.last_used_at is None
        or (now - key.last_used_at) > _LAST_USED_THROTTLE
    ):
        try:
            key.last_used_at = now
            await db.commit()
        except Exception as e:
            logger.debug("last_used_at update failed: %s", e)
            await db.rollback()

    return key


def scope_satisfies(key_scope: str, required: str) -> bool:
    """True if ``key_scope`` grants at least ``required``."""
    return _SCOPE_RANK.get(key_scope, -1) >= _SCOPE_RANK.get(
        required, 99,
    )