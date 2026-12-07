"""Singleton table holding the global trial configuration.

The row with ``id = 1`` is the only row ever created. Its values are
copied into each new Trial row at signup so existing trials are not
affected when an admin changes the global defaults.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from cloud.db.base import Base


class GlobalTrialConfig(Base):
    __tablename__ = "global_trial_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)

    # --- Duration & counts ---
    trial_duration_days: Mapped[int] = mapped_column(Integer, default=14)
    max_sast_scans: Mapped[int] = mapped_column(Integer, default=5)
    max_dast_scans: Mapped[int] = mapped_column(Integer, default=2)
    max_combined_scans: Mapped[int] = mapped_column(Integer, default=1)
    max_sca_scans: Mapped[int] = mapped_column(Integer, default=5)
    max_secrets_scans: Mapped[int] = mapped_column(Integer, default=5)

    # --- Scan types (JSONB list of strings) ---
    allowed_scan_types: Mapped[list] = mapped_column(
        JSONB,
        default=lambda: ["sast", "dast", "sca", "secrets", "combined"],
    )

    # --- Input limits ---
    max_source_upload_mb: Mapped[int] = mapped_column(Integer, default=100)
    max_dast_targets_per_scan: Mapped[int] = mapped_column(Integer, default=1)
    max_dast_crawl_pages: Mapped[int] = mapped_column(Integer, default=50)

    # --- Timeouts (minutes) ---
    max_scan_duration_min_sast: Mapped[int] = mapped_column(Integer, default=20)
    max_scan_duration_min_dast: Mapped[int] = mapped_column(Integer, default=60)
    max_scan_duration_min_combined: Mapped[int] = mapped_column(Integer, default=90)

    # --- Queue ---
    max_queued_scans_per_user: Mapped[int] = mapped_column(Integer, default=1)

    # --- Feature flags ---
    enable_llm_enrichment: Mapped[bool] = mapped_column(default=True)
    enable_correlation: Mapped[bool] = mapped_column(default=True)
    enable_pdf_reports: Mapped[bool] = mapped_column(default=True)
    enable_json_reports: Mapped[bool] = mapped_column(default=True)

    # --- Retention ---
    data_retention_days_after_expiry: Mapped[int] = mapped_column(
        Integer, default=30,
    )

    # --- Audit ---
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
    updated_by: Mapped[str] = mapped_column(String(320), default="")