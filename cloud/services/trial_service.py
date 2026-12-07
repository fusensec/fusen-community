"""Trial creation and status."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.db.enums import TrialStatus
from cloud.db.models.global_config import GlobalTrialConfig
from cloud.db.models.trial import Trial
from cloud.db.models.user import User


async def get_or_create_global_config(
    db: AsyncSession,
) -> GlobalTrialConfig:
    """Return the singleton global config, seeding defaults if missing."""
    result = await db.execute(
        select(GlobalTrialConfig).where(GlobalTrialConfig.id == 1)
    )
    cfg = result.scalar_one_or_none()
    if cfg is None:
        cfg = GlobalTrialConfig(id=1, updated_by="system-seed")
        db.add(cfg)
        await db.commit()
        await db.refresh(cfg)
    return cfg


async def create_trial_for_user(
    db: AsyncSession, user: User, cfg: GlobalTrialConfig,
) -> Trial:
    """Create a trial for ``user`` by snapshotting ``cfg``."""
    now = datetime.now(timezone.utc)
    trial = Trial(
        user_id=user.id,
        status=TrialStatus.ACTIVE,
        started_at=now,
        expires_at=now + timedelta(days=cfg.trial_duration_days),

        trial_duration_days=cfg.trial_duration_days,
        max_sast_scans=cfg.max_sast_scans,
        max_dast_scans=cfg.max_dast_scans,
        max_combined_scans=cfg.max_combined_scans,
        max_sca_scans=cfg.max_sca_scans,
        max_secrets_scans=cfg.max_secrets_scans,
        allowed_scan_types=list(cfg.allowed_scan_types or []),
        max_source_upload_mb=cfg.max_source_upload_mb,
        max_dast_targets_per_scan=cfg.max_dast_targets_per_scan,
        max_dast_crawl_pages=cfg.max_dast_crawl_pages,
        max_scan_duration_min_sast=cfg.max_scan_duration_min_sast,
        max_scan_duration_min_dast=cfg.max_scan_duration_min_dast,
        max_scan_duration_min_combined=cfg.max_scan_duration_min_combined,
        max_queued_scans_per_user=cfg.max_queued_scans_per_user,
        enable_llm_enrichment=cfg.enable_llm_enrichment,
        enable_correlation=cfg.enable_correlation,
        enable_pdf_reports=cfg.enable_pdf_reports,
        enable_json_reports=cfg.enable_json_reports,
        data_retention_days_after_expiry=cfg.data_retention_days_after_expiry,
    )
    db.add(trial)
    await db.commit()
    await db.refresh(trial)
    return trial


def days_remaining(trial: Trial) -> int:
    now = datetime.now(timezone.utc)
    if trial.expires_at <= now:
        return 0
    return (trial.expires_at - now).days


def is_expired(trial: Trial) -> bool:
    return trial.expires_at <= datetime.now(timezone.utc)


async def refresh_trial_status(db: AsyncSession, trial: Trial) -> Trial:
    """Flip ACTIVE -> EXPIRED when the wall clock passes expires_at."""
    if trial.status == TrialStatus.ACTIVE and is_expired(trial):
        trial.status = TrialStatus.EXPIRED
        await db.commit()
        await db.refresh(trial)
    return trial
