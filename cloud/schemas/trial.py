"""Trial and global-config schemas."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class GlobalConfigOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    trial_duration_days: int
    max_sast_scans: int
    max_dast_scans: int
    max_combined_scans: int
    max_sca_scans: int
    max_secrets_scans: int
    allowed_scan_types: list[str]
    max_source_upload_mb: int
    max_dast_targets_per_scan: int
    max_dast_crawl_pages: int
    max_scan_duration_min_sast: int
    max_scan_duration_min_dast: int
    max_scan_duration_min_combined: int
    max_queued_scans_per_user: int
    worker_concurrency: int
    enable_llm_enrichment: bool
    enable_correlation: bool
    enable_pdf_reports: bool
    enable_json_reports: bool
    data_retention_days_after_expiry: int


class GlobalConfigUpdate(BaseModel):
    trial_duration_days: int | None = None
    max_sast_scans: int | None = None
    max_dast_scans: int | None = None
    max_combined_scans: int | None = None
    max_sca_scans: int | None = None
    max_secrets_scans: int | None = None
    allowed_scan_types: list[str] | None = None
    max_source_upload_mb: int | None = None
    max_dast_targets_per_scan: int | None = None
    max_dast_crawl_pages: int | None = None
    max_scan_duration_min_sast: int | None = None
    max_scan_duration_min_dast: int | None = None
    max_scan_duration_min_combined: int | None = None
    max_queued_scans_per_user: int | None = None
    worker_concurrency: int | None = None
    enable_llm_enrichment: bool | None = None
    enable_correlation: bool | None = None
    enable_pdf_reports: bool | None = None
    enable_json_reports: bool | None = None
    data_retention_days_after_expiry: int | None = None


class TrialOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    status: str
    started_at: datetime
    expires_at: datetime
    converted_at: datetime | None
    sast_scans_used: int
    dast_scans_used: int
    combined_scans_used: int
    sca_scans_used: int
    secrets_scans_used: int
