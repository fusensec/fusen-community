"""Scheduled scan definitions."""
from __future__ import annotations

from datetime import datetime
from typing import Optional
from uuid import UUID

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from cloud.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ScanSchedule(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "scan_schedules"

    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    org_id: Mapped[Optional[UUID]] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="SET NULL"),
        nullable=True, index=True,
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    scan_type: Mapped[str] = mapped_column(String(30), nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False)
    repo_name: Mapped[str] = mapped_column(String(512), nullable=False)
    cron: Mapped[str] = mapped_column(
        String(100), default="0 3 * * *", nullable=False,
    )
    enabled: Mapped[bool] = mapped_column(default=True, nullable=False)
    scan_config: Mapped[dict] = mapped_column(
        JSONB, default=dict, nullable=False,
    )
    next_run_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    last_run_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
