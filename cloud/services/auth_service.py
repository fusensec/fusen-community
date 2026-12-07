"""Signup, login, verification, password reset."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from cloud.db.enums import UserStatus
from cloud.db.models.user import User
from cloud.services.disposable_emails import (
    is_disposable,
    is_free_email,
)
from cloud.settings import get_settings
from cloud.utils.ids import new_token
from cloud.utils.security import hash_password, verify_password
from cloud.services.password_breach_service import is_password_breached
logger = logging.getLogger(__name__)


class AuthError(Exception):
    """Raised for expected auth failures with a safe user message."""


async def get_user_by_email(
    db: AsyncSession, email: str,
) -> Optional[User]:
    result = await db.execute(
        select(User)
        .options(selectinload(User.trial))
        .where(User.email == email.lower().strip())
    )
    return result.scalar_one_or_none()


async def signup(
    db: AsyncSession,
    *,
    email: str,
    password: str,
    full_name: str = "",
    company: str = "",
    accept_terms: bool = False,
) -> User:
    """Create a user. Trial is created by the caller (needs the
    snapshot from the global config)."""
    settings = get_settings()
    email = email.lower().strip()

    if len(password) < settings.password_min_length:
        raise AuthError(
            f"Password must be at least "
            f"{settings.password_min_length} characters."
        )
# --- Breached-password policy ---
    breached, count = await is_password_breached(password)
    if breached:
        raise AuthError(
            "This password has appeared in a known data breach "
            f"({count:,} times) and cannot be used. Please choose "
            "a different password."
        )
    # --- End breached-password policy ---
    # --- Business-email policy ----------------------------------
    # Trial accounts require a business email. Free consumer
    # providers (gmail, yahoo, outlook, icloud, ...) are rejected
    # when ``business_email_only`` is enabled.
    if settings.business_email_only and is_free_email(email):
        raise AuthError(
            "Please sign up with your business email. Free email "
            "providers such as Gmail, Yahoo, Outlook, and iCloud "
            "are not accepted for trial accounts."
        )

    # --- Disposable-email policy --------------------------------
    if settings.disposable_email_check and is_disposable(email):
        raise AuthError(
            "Disposable email addresses are not accepted."
        )

    if await get_user_by_email(db, email) is not None:
        raise AuthError("An account with this email already exists.")

    is_admin = bool(
        settings.first_admin_email
        and email == settings.first_admin_email.lower().strip()
    )
    # --- GDPR consent ------------------------------------------
    if settings.require_gdpr_consent:
        if not accept_terms:
            raise AuthError(
                "You must accept the Terms of Service and Privacy "
                "Policy to create an account."
            )
    user = User(
        email=email,
        password_hash=hash_password(password),
        full_name=full_name.strip(),
        company=company.strip() or None,
        email_verified=False,
        email_verify_token=new_token(),
        email_verify_expires_at=(
            datetime.now(timezone.utc)
            + timedelta(minutes=settings.email_token_expire_minutes)
        ),
        is_admin=is_admin,
        status=UserStatus.ACTIVE,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


async def authenticate(
    db: AsyncSession, email: str, password: str,
) -> User:
    user = await get_user_by_email(db, email)
    if user is None or not verify_password(password, user.password_hash):
        raise AuthError("Invalid email or password.")
    if user.status != UserStatus.ACTIVE:
        raise AuthError("This account is not active.")

    user.last_login_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(user)
    return user


async def verify_email(db: AsyncSession, token: str) -> User:
    if not token:
        raise AuthError("Verification token is missing.")
    result = await db.execute(
        select(User).where(User.email_verify_token == token)
    )
    user = result.scalar_one_or_none()
    if user is None:
        raise AuthError("Verification token is invalid or already used.")
    expires = user.email_verify_expires_at
    if expires is not None and expires < datetime.now(timezone.utc):
        raise AuthError("Verification token has expired.")

    user.email_verified = True
    user.email_verify_token = None
    user.email_verify_expires_at = None
    await db.commit()
    await db.refresh(user)
    return user


async def issue_password_reset(
    db: AsyncSession, email: str,
) -> Optional[str]:
    """Return the reset token if the user exists, else None.

    The caller must not leak whether the email is registered.
    """
    user = await get_user_by_email(db, email)
    if user is None:
        return None

    settings = get_settings()
    user.password_reset_token = new_token()
    user.password_reset_expires_at = (
        datetime.now(timezone.utc)
        + timedelta(minutes=settings.password_reset_expire_minutes)
    )
    await db.commit()
    return user.password_reset_token


async def reset_password(
    db: AsyncSession, token: str, new_password: str,
) -> User:
    settings = get_settings()
    if not token:
        raise AuthError("Reset token is missing.")
    if len(new_password) < settings.password_min_length:
        raise AuthError(
            f"Password must be at least "
            f"{settings.password_min_length} characters."
        )

    # --- Breached-password policy ---------------------------------
    # Mirrors the signup flow. A password reset is often the moment
    # an attacker who knows the victim's email tries to lock them
    # out; refusing known-breached passwords closes that loop.
    breached, count = await is_password_breached(new_password)
    if breached:
        raise AuthError(
            "This password has appeared in a known data breach "
            f"({count:,} times) and cannot be used. Please choose "
            "a different password."
        )
    # --- End breached-password policy -----------------------------

    result = await db.execute(
        select(User).where(User.password_reset_token == token)
    )
    user = result.scalar_one_or_none()
    if user is None:
        raise AuthError("Reset token is invalid or already used.")
    expires = user.password_reset_expires_at
    if expires is not None and expires < datetime.now(timezone.utc):
        raise AuthError("Reset token has expired.")

    user.password_hash = hash_password(new_password)
    user.password_reset_token = None
    user.password_reset_expires_at = None
    await db.commit()
    await db.refresh(user)
    return user
    return user


async def reissue_verification(db: AsyncSession, user: User) -> str:
    settings = get_settings()
    user.email_verify_token = new_token()
    user.email_verify_expires_at = (
        datetime.now(timezone.utc)
        + timedelta(minutes=settings.email_token_expire_minutes)
    )
    await db.commit()
    return user.email_verify_token

async def get_user_by_id(
    db: AsyncSession, user_id: UUID,
) -> Optional[User]:
    """Fetch a user by primary key with their trial eagerly loaded."""
    from uuid import UUID as _UUID
    try:
        uid = user_id if isinstance(user_id, _UUID) else _UUID(str(user_id))
    except Exception:
        return None
    result = await db.execute(
        select(User)
        .options(selectinload(User.trial))
        .where(User.id == uid)
    )
    return result.scalar_one_or_none()
