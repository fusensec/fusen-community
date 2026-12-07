"""Trial record.

Every limit field is a snapshot of the global config taken at
signup. This keeps existing trials predictable when the admin
changes the global defaults.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional
from uuid import UUID

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum as SAEnum,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from cloud.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from cloud.db.enums import TrialStatus


class Trial(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "trials"

    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )

    status: Mapped[TrialStatus] = mapped_column(
        SAEnum(TrialStatus, name="trial_status"),
        default=TrialStatus.ACTIVE,
        nullable=False,
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
    )
    converted_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    # --- Snapshot of global limits ---
    trial_duration_days: Mapped[int] = mapped_column(Integer, nullable=False)
    max_sast_scans: Mapped[int] = mapped_column(Integer, nullable=False)
    max_dast_scans: Mapped[int] = mapped_column(Integer, nullable=False)
    max_combined_scans: Mapped[int] = mapped_column(Integer, nullable=False)
    max_sca_scans: Mapped[int] = mapped_column(Integer, nullable=False)
    max_secrets_scans: Mapped[int] = mapped_column(Integer, nullable=False)
    allowed_scan_types: Mapped[list] = mapped_column(JSONB, nullable=False)
    max_source_upload_mb: Mapped[int] = mapped_column(Integer, nullable=False)
    max_dast_targets_per_scan: Mapped[int] = mapped_column(Integer, nullable=False)
    max_dast_crawl_pages: Mapped[int] = mapped_column(Integer, nullable=False)
    max_scan_duration_min_sast: Mapped[int] = mapped_column(Integer, nullable=False)
    max_scan_duration_min_dast: Mapped[int] = mapped_column(Integer, nullable=False)
    max_scan_duration_min_combined: Mapped[int] = mapped_column(Integer, nullable=False)
    max_queued_scans_per_user: Mapped[int] = mapped_column(Integer, nullable=False)
    enable_llm_enrichment: Mapped[bool] = mapped_column(Boolean, nullable=False)
    enable_correlation: Mapped[bool] = mapped_column(Boolean, nullable=False)
    enable_pdf_reports: Mapped[bool] = mapped_column(Boolean, nullable=False)
    enable_json_reports: Mapped[bool] = mapped_column(Boolean, nullable=False)
    data_retention_days_after_expiry: Mapped[int] = mapped_column(Integer, nullable=False)

    # --- Counters ---
    sast_scans_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dast_scans_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    combined_scans_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sca_scans_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    secrets_scans_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # --- Admin ---
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    override_limits: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    user = relationship("User", back_populates="trial")
    scans = relationship("Scan", back_populates="trial")

    def effective_limit(self, field: str) -> int | bool | list:
        """Return the admin override if set, else the snapshot value."""
        if self.override_limits and field in self.override_limits:
            return self.override_limits[field]
        return getattr(self, field)