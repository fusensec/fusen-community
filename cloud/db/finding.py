"""Finding record.

Columns mirror the shared ``core.models.Finding`` dataclass so the
worker can serialise a Finding directly with no transformation.
"""
from __future__ import annotations

from typing import Optional
from uuid import UUID

from sqlalchemy import (
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from cloud.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Finding(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "findings"

    scan_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )

    source: Mapped[str] = mapped_column(String(20), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    category: Mapped[str] = mapped_column(String(100), default="", nullable=False)

    # Location
    file_path: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    start_line: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    end_line: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    url: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    field_name: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)

    # Classification
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    confidence: Mapped[str] = mapped_column(String(20), default="UNKNOWN", nullable=False)
    confidence_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cwe: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    owasp: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)

    # Content
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    evidence: Mapped[str] = mapped_column(Text, default="", nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(20), default="static", nullable=False)
    payload: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    code_snippet: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Remediation
    impact: Mapped[str] = mapped_column(Text, default="", nullable=False)
    mitigation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    code_patch: Mapped[str] = mapped_column(Text, default="", nullable=False)
    references: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)

    # LLM
    verdict: Mapped[str] = mapped_column(String(30), default="UNCERTAIN", nullable=False)
    reasoning: Mapped[str] = mapped_column(Text, default="", nullable=False)

    # DAST-specific
    affected_urls: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    occurrences: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    poc_screenshot_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    exploitation_steps: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    timing_baseline_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    timing_payload_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    # Correlation
    related_rule_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    correlated: Mapped[bool] = mapped_column(default=False, nullable=False)

    scan = relationship("Scan", back_populates="findings")