"""Support tickets opened by trial users and site visitors."""
from __future__ import annotations

from datetime import datetime
from typing import Optional
from uuid import UUID

from sqlalchemy import (
    BigInteger, DateTime, ForeignKey, String, Text, func,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from cloud.db.base import Base


class SupportTicket(Base):
    __tablename__ = "support_tickets"

    id: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True,
    )

    # Null for anonymous submissions.
    user_id: Mapped[Optional[UUID]] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Always populated — pulled from the user record when signed in.
    email: Mapped[str] = mapped_column(
        String(320), nullable=False, index=True,
    )
    full_name: Mapped[str] = mapped_column(
        String(200), default="", nullable=False,
    )
    company: Mapped[str] = mapped_column(
        String(200), default="", nullable=False,
    )

    subject: Mapped[str] = mapped_column(String(300), nullable=False)
    category: Mapped[str] = mapped_column(
        String(50), default="question", nullable=False, index=True,
    )
    message: Mapped[str] = mapped_column(Text, nullable=False)

    status: Mapped[str] = mapped_column(
        String(30), default="open", nullable=False, index=True,
    )
    priority: Mapped[str] = mapped_column(
        String(20), default="normal", nullable=False,
    )
    admin_notes: Mapped[str] = mapped_column(
        Text, default="", nullable=False,
    )

    # Where the ticket came from: "dashboard", "marketing", "trial".
    source: Mapped[str] = mapped_column(
        String(30), default="dashboard", nullable=False,
    )
    actor_ip: Mapped[str] = mapped_column(
        String(64), default="", nullable=False,
    )
    user_agent: Mapped[str] = mapped_column(
        String(500), default="", nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(),
        nullable=False, index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(), onupdate=func.now(),
        nullable=False,
    )
    resolved_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )