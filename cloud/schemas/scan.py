"""Scan schemas."""
from __future__ import annotations

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    type: str
    status: str
    source_type: str
    source_ref: str
    source_meta: dict
    scan_config: dict
    queued_at: Optional[datetime]
    started_at: Optional[datetime]
    finished_at: Optional[datetime]
    duration_seconds: Optional[float]
    summary: dict
    threshold_hit: bool
    warnings: list
    error_message: str
    created_at: datetime

    # Report availability — set by the route from the stored keys.
    # False means the file does not exist; the frontend should not
    # offer a download button that would 404.
    has_pdf: bool = False
    has_json: bool = False
    has_sarif: bool = False
    has_sbom: bool = False
    has_correlated_pdf: bool = False
    has_sast_pdf: bool = False
    has_dast_pdf: bool = False
    has_sast_json: bool = False
    has_dast_json: bool = False
    has_combined_pdf: bool = False
    has_combined_json: bool = False
    has_sbom: bool = False


class ScanListItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    type: str
    status: str
    source_type: str
    source_meta: dict
    created_at: datetime
    duration_seconds: Optional[float]
    summary: dict


class ScanListOut(BaseModel):
    items: list[ScanListItem]
    total: int
    limit: int
    offset: int


class CorrelationOut(BaseModel):
    id: UUID
    primary_finding_id: UUID
    secondary_finding_id: UUID
    combined_title: str
    combined_severity: str
    combined_description: str
    combined_mitigation: str
    confidence_score: int
    match_signals: dict


class ScanDetailOut(ScanOut):
    queue_position: Optional[int] = None
    progress: Optional[dict] = None
    findings: list[dict] = Field(default_factory=list)
    correlations: list[CorrelationOut] = Field(default_factory=list)


class ScanUrlIn(BaseModel):
    url: str = Field(min_length=8, max_length=2048)
    scan_type: str = Field(default="dast")
    scan_config: dict = Field(default_factory=dict)
    repo_name: str = Field(default="", max_length=512)
    org_id: Optional[UUID] = None


class QueueStatusOut(BaseModel):
    queue_length: int
    running: Optional[dict]
    eta_seconds: Optional[int]
    your_position: Optional[int] = None
    worker_concurrency: int = 1
    worker_concurrency_by_queue: Optional[dict[str, int]] = None
    queue_depth_by_queue: Optional[dict[str, int]] = None
    workers_alive: int = 0


class ScanFeedbackIn(BaseModel):
    rating: int = Field(ge=1, le=5)
    comment: str = Field(default="", max_length=5000)


class ScanFeedbackOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: UUID
    rating: int
    comment: str
    created_at: datetime