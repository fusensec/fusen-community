"""Contact form submissions from the marketing site."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    BigInteger, DateTime, String, Text, func,
)
from sqlalchemy.orm import Mapped, mapped_column

from cloud.db.base import Base


class ContactLead(Base):
    __tablename__ = "contact_leads"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)

    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False, index=True)
    company: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    role: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    team_size: Mapped[str] = mapped_column(String(50), default="", nullable=False)
    interest: Mapped[str] = mapped_column(String(50), default="", nullable=False)
    message: Mapped[str] = mapped_column(Text, default="", nullable=False)

    actor_ip: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    user_agent: Mapped[str] = mapped_column(String(500), default="", nullable=False)

    status: Mapped[str] = mapped_column(
        String(30), default="new", nullable=False, index=True,
    )
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(),
        nullable=False, index=True,
    )
