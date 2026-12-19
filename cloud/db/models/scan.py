"""Scan record: one scan run by one user."""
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
from cloud.db.enums import ScanStatus, ScanType, SourceType


class Scan(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "scans"

    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )

    type: Mapped[ScanType] = mapped_column(
        SAEnum(ScanType, name="scan_type"), nullable=False,
    )
    status: Mapped[ScanStatus] = mapped_column(
        SAEnum(ScanStatus, name="scan_status"),
        default=ScanStatus.QUEUED,
        nullable=False,
        index=True,
    )
    source_type: Mapped[SourceType] = mapped_column(
        SAEnum(SourceType, name="source_type"), nullable=False,
    )
    source_ref: Mapped[str] = mapped_column(String(1024), default="", nullable=False)
    source_meta: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    # Dashboard grouping / org rollup
    repo_name: Mapped[Optional[str]] = mapped_column(
        String(512), nullable=True, index=True,
    )
    org_id: Mapped[Optional[UUID]] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="SET NULL"),
        nullable=True, index=True,
    )
    scan_config: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    # --- Execution ---
    queued_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    finished_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    duration_seconds: Mapped[Optional[float]] = mapped_column(nullable=True)
    worker_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    queue_position_at_submit: Mapped[Optional[int]] = mapped_column(nullable=True)

    # --- Results ---
    summary: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    threshold_hit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    warnings: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    error_message: Mapped[str] = mapped_column(Text, default="", nullable=False)

    # --- Reports (S3 object keys) ---
    # Legacy / primary keys. Kept so existing scans and any external
    # reader of report_pdf_key / report_json_key keep working. For
    # combined scans these point at the DAST report; for single-engine
    # scans they point at whichever report that engine produced.
    report_pdf_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    report_json_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    report_html_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    report_correlated_pdf_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    # Split per-engine report keys. Populated whenever the
    # corresponding report file was produced, so the frontend can
    # render four discrete download buttons (SAST PDF/JSON, DAST
    # PDF/JSON) without any conditional guessing.
    report_sast_pdf_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    report_dast_pdf_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    report_sast_json_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    report_dast_json_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    # Machine-readable SARIF export (SAST and/or DAST), uploaded to
    # reports/<scan-id>/report.sarif by the worker alongside the JSON.
    report_sarif_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    report_sbom_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    # --- Correlation ---
    correlated_scan_id: Mapped[Optional[UUID]] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="SET NULL"),
        nullable=True,
    )

    findings = relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan",
    )
    progress = relationship(
        "ScanProgress",
        back_populates="scan",
        uselist=False,
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return f"<Scan {self.id} {self.type.value} {self.status.value}>"