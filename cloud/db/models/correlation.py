"""Correlated findings.

One row per matched SAST↔DAST pair. Both the SAST finding and the
DAST finding point at the same correlation row via
``findings.correlation_id``.
"""
from __future__ import annotations

from uuid import UUID

from sqlalchemy import (
    ForeignKey, Integer, String, Text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from cloud.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Correlation(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "correlations"

    scan_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )

    # The "primary" side is the SAST finding (has file/line — easier
    # to display and fix). Secondary is the DAST finding.
    primary_finding_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    secondary_finding_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
    )

    combined_title: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    combined_severity: Mapped[str] = mapped_column(String(20), default="UNKNOWN", nullable=False)
    combined_description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    combined_mitigation: Mapped[str] = mapped_column(Text, default="", nullable=False)

    confidence_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    match_signals: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    def __repr__(self) -> str:
        return f"<Correlation {self.id} {self.combined_severity}>"
