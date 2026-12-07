"""User account model."""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Enum as SAEnum, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from cloud.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from cloud.db.enums import UserStatus
from sqlalchemy.dialects.postgresql import JSONB

class User(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    company: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)

    email_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    email_verify_token: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    email_verify_expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    password_reset_token: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    password_reset_expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[UserStatus] = mapped_column(
        SAEnum(UserStatus, name="user_status"),
        default=UserStatus.ACTIVE,
        nullable=False,
    )
    last_login_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    trial = relationship(
        "Trial",
        back_populates="user",
        uselist=False,
        cascade="all, delete-orphan",
        lazy="selectin",
    )
        # --- GDPR / consent tracking ---
    gdpr_consent_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    terms_version: Mapped[Optional[str]] = mapped_column(
        String(20), nullable=True,
    )
    privacy_version: Mapped[Optional[str]] = mapped_column(
        String(20), nullable=True,
    )
        # --- MFA (TOTP) ---
    totp_secret: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True,
    )
    totp_enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False,
    )
    totp_backup_codes: Mapped[list] = mapped_column(
        JSONB, default=list, nullable=False,
    )
    totp_verified_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    def __repr__(self) -> str:
        return f"<User {self.email}>"
