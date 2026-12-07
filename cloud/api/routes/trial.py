"""Trial status endpoint."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.api.deps import current_user, db_session
from cloud.db.models.user import User
from cloud.schemas.trial import GlobalConfigOut, TrialOut
from cloud.services.trial_service import (
    days_remaining,
    get_or_create_global_config,
    refresh_trial_status,
)

router = APIRouter(prefix="/trial", tags=["trial"])


class _TrialStatusOut(TrialOut):
    days_remaining: int
    limits: GlobalConfigOut


@router.get("", response_model=_TrialStatusOut)
async def get_trial(
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> _TrialStatusOut:
    trial = user.trial
    if trial is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="User has no trial.",
        )
    trial = await refresh_trial_status(db, trial)

    # worker_concurrency lives on the global config, not on the
    # Trial snapshot. Fetch it here so /trial can report it.
    cfg = await get_or_create_global_config(db)

    limits = GlobalConfigOut(
        trial_duration_days=trial.trial_duration_days,
        max_sast_scans=trial.max_sast_scans,
        max_dast_scans=trial.max_dast_scans,
        max_combined_scans=trial.max_combined_scans,
        max_sca_scans=trial.max_sca_scans,
        max_secrets_scans=trial.max_secrets_scans,
        allowed_scan_types=list(trial.allowed_scan_types or []),
        max_source_upload_mb=trial.max_source_upload_mb,
        max_dast_targets_per_scan=trial.max_dast_targets_per_scan,
        max_dast_crawl_pages=trial.max_dast_crawl_pages,
        max_scan_duration_min_sast=trial.max_scan_duration_min_sast,
        max_scan_duration_min_dast=trial.max_scan_duration_min_dast,
        max_scan_duration_min_combined=trial.max_scan_duration_min_combined,
        max_queued_scans_per_user=trial.max_queued_scans_per_user,
        worker_concurrency=cfg.worker_concurrency,
        enable_llm_enrichment=trial.enable_llm_enrichment,
        enable_correlation=trial.enable_correlation,
        enable_pdf_reports=trial.enable_pdf_reports,
        enable_json_reports=trial.enable_json_reports,
        data_retention_days_after_expiry=(
            trial.data_retention_days_after_expiry
        ),
    )
    return _TrialStatusOut(
        **TrialOut.model_validate(trial).model_dump(),
        days_remaining=days_remaining(trial),
        limits=limits,
    )