"""Signup and target abuse log."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Enum as SAEnum, String, func
from sqlalchemy.orm import Mapped, mapped_column

from cloud.db.base import Base
from cloud.db.enums import AbuseReason


class AbuseLog(Base):
    __tablename__ = "abuse_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(320), default="", nullable=False, index=True)
    ip: Mapped[str] = mapped_column(String(64), default="", nullable=False, index=True)
    user_agent: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    reason: Mapped[AbuseReason] = mapped_column(
        SAEnum(AbuseReason, name="abuse_reason"), nullable=False,
    )
    detail: Mapped[str] = mapped_column(String(1000), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    )