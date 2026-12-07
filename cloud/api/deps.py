"""FastAPI dependencies."""
from __future__ import annotations

from typing import AsyncIterator, Optional
from uuid import UUID

from fastapi import Cookie, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from cloud.db.enums import UserStatus
from cloud.db.models.user import User
from cloud.db.session import get_session
from cloud.services import api_key_service
from cloud.settings import Settings, get_settings
from cloud.utils.security import decode_access_token


async def db_session() -> AsyncIterator[AsyncSession]:
    async for session in get_session():
        yield session


def settings() -> Settings:
    return get_settings()


def redis_client(request: Request):
    return request.app.state.redis


def s3_client(request: Request):
    return request.app.state.s3


# ----------------------------------------------------------------
# Auth
# ----------------------------------------------------------------
async def current_user_optional(
    request: Request,
    db: AsyncSession = Depends(db_session),
    access_token: Optional[str] = Cookie(default=None),
) -> Optional[User]:
    """Resolve the caller to a User, or None.

    Two paths, tried in order:

      1. ``Authorization: Bearer fusen_...`` — API key auth. Sets
         ``request.state.api_key_scope`` and ``request.state.api_key_id``
         so scope and role dependencies can inspect them downstream.

      2. Cookie ``access_token`` — JWT from /auth/login.

    A Bearer header with a non-``fusen_`` prefix fails closed. This
    prevents a typo'd key from silently falling through to cookie
    auth when the user is also signed in via the browser.
    """
    # --- API key path -------------------------------------------
    auth_header = request.headers.get("authorization") or ""
    if auth_header.lower().startswith("bearer "):
        plaintext = auth_header[7:].strip()
        if not plaintext.startswith("fusen_"):
            return None
        key = await api_key_service.verify_key(db, plaintext)
        if key is None:
            return None
        result = await db.execute(
            select(User)
            .options(selectinload(User.trial))
            .where(User.id == key.user_id)
        )
        user = result.scalar_one_or_none()
        if user is None or user.status != UserStatus.ACTIVE:
            return None
        request.state.api_key_scope = key.scope
        request.state.api_key_id = str(key.id)
        return user

    # --- Cookie path --------------------------------------------
    if not access_token:
        return None
    try:
        payload = decode_access_token(access_token)
    except Exception:
        return None
    sub = payload.get("sub")
    if not sub:
        return None
    try:
        uid = UUID(str(sub))
    except Exception:
        return None
    result = await db.execute(
        select(User)
        .options(selectinload(User.trial))
        .where(User.id == uid)
    )
    user = result.scalar_one_or_none()
    if user is None or user.status != UserStatus.ACTIVE:
        return None
    return user


async def current_user(
    user: Optional[User] = Depends(current_user_optional),
) -> User:
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )
    return user


async def require_verified(
    user: User = Depends(current_user),
) -> User:
    if not user.email_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email verification required.",
        )
    return user


async def require_admin(
    request: Request,
    user: User = Depends(current_user),
) -> User:
    """Require an admin user AND (if an API key is in use) an
    admin-scoped key.

    Two separate signals:

      * ``user.is_admin`` — the account role. A cookie-authenticated
        admin session always satisfies this.

      * ``request.state.api_key_scope`` — set by
        ``current_user_optional`` when the request authenticated via
        an API key. Absent for cookie auth.

    When an API key is being used, its scope is a CEILING on what
    that request can do. An admin user who mints a "read" key for a
    contractor must not be able to escalate that key to admin by
    calling an admin endpoint — otherwise the scope has no meaning.

    Before this check was added, an admin user's "read"-scoped key
    passed ``require_admin`` because only ``user.is_admin`` was
    checked. That was a real privilege-escalation vector: any key
    minted by an admin, regardless of scope, granted admin access.
    """
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required.",
        )
    key_scope = getattr(request.state, "api_key_scope", None)
    if key_scope is not None and key_scope != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"This API key has '{key_scope}' scope. "
                f"'admin' is required for this endpoint."
            ),
        )
    return user


# ----------------------------------------------------------------
# API key scope dependencies
# ----------------------------------------------------------------
def require_scope(required: str, *, require_verified_email: bool = False):
    """Return a FastAPI dependency that enforces API key scope.

    Cookie-authenticated requests skip the scope check — the JWT
    already proves identity and role, and ``require_admin`` /
    ``require_verified`` handle their own checks.

    API-key-authenticated requests must have a scope at least as
    permissive as ``required``.

    ``require_verified_email`` replicates the check that
    ``require_verified`` performs, for routes that were previously
    guarded by it. An API key belonging to a user whose email later
    became unverified must stop working.
    """
    async def _check(
        request: Request,
        user: User = Depends(current_user),
    ) -> User:
        if require_verified_email and not user.email_verified:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Email verification required.",
            )
        key_scope = getattr(request.state, "api_key_scope", None)
        if key_scope is None:
            # Cookie auth — no scope restriction.
            return user
        if not api_key_service.scope_satisfies(key_scope, required):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"This API key has '{key_scope}' scope. "
                    f"'{required}' is required for this endpoint."
                ),
            )
        return user
    return _check


require_scope_read = require_scope("read")
require_scope_scan = require_scope("scan", require_verified_email=True)


# ----------------------------------------------------------------
# Request helpers
# ----------------------------------------------------------------
def client_ip(request: Request) -> str:
    """Best-effort client IP. Honors X-Forwarded-For from a proxy."""
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    if request.client:
        return request.client.host or ""
    return ""


async def require_mfa_if_enforced(
    user: User = Depends(current_user),
) -> User:
    """Block API access for users without MFA when enforcement is on.

    Public paths like /auth/me, /auth/mfa/*, and /user/* stay
    accessible so the user can enable MFA and export their data.
    """
    from cloud.settings import get_settings
    settings = get_settings()
    if settings.require_mfa and not user.totp_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Two-factor authentication is required. "
                "Enable it at /account."
            ),
        )
    return user