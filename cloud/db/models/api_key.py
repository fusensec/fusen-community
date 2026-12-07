"""API key model.

Long-lived bearer tokens for CI/CD and IDE integrations. Each key
is scoped (``read`` / ``scan`` / ``admin``) and tied to a user, so
quota accounting (``trial.sast_scans_used`` etc.) works unchanged.

The plaintext is shown exactly once at creation. Only the SHA-256
hash and the last four characters are stored. The hash is fast
(SHA-256, not bcrypt) because the plaintext is 256 bits of
``secrets.token_urlsafe`` output — brute-forcing it is infeasible
regardless of hash cost. bcrypt would add ~100 ms per API call
for zero security gain.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from cloud.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ApiKey(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "api_keys"

    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # confined to that account's organization. NULL keeps the legacy
    # user-scoped behaviour for personal keys.

    name: Mapped[str] = mapped_column(
        String(200), nullable=False,
    )

    key_hash: Mapped[str] = mapped_column(
        String(128), unique=True, nullable=False, index=True,
    )

    # Last four of the plaintext, for display. "fusen_...aB3x"
    # is enough to identify the key, not enough to reconstruct it.
    last_four: Mapped[str] = mapped_column(
        String(4), nullable=False,
    )

    # "read" | "scan" | "admin". Scope is a ceiling — a "read" key
    # belonging to an admin user can only do read operations.
    scope: Mapped[str] = mapped_column(
        String(20), nullable=False, default="scan",
    )

    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    last_used_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    def is_active(self) -> bool:
        if self.revoked_at is not None:
            return False
        if (
            self.expires_at is not None
            and self.expires_at <= datetime.now(timezone.utc)
        ):
            return False
        return True

    def __repr__(self) -> str:
        return f"<ApiKey {self.id} {self.name} ...{self.last_four}>"