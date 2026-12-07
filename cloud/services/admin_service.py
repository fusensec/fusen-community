"""Admin operations: global config and trials."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.db.enums import TrialStatus
from cloud.db.models.global_config import GlobalTrialConfig
from cloud.db.models.trial import Trial
from cloud.db.models.user import User


CONFIG_FIELDS = {
    "trial_duration_days",
    "max_sast_scans",
    "max_dast_scans",
    "max_combined_scans",
    "max_sca_scans",
    "max_secrets_scans",
    "allowed_scan_types",
    "max_source_upload_mb",
    "max_dast_targets_per_scan",
    "max_dast_crawl_pages",
    "max_scan_duration_min_sast",
    "max_scan_duration_min_dast",
    "max_scan_duration_min_combined",
    "max_queued_scans_per_user",
    "worker_concurrency",
    "enable_llm_enrichment",
    "enable_correlation",
    "enable_pdf_reports",
    "enable_json_reports",
    "data_retention_days_after_expiry",
}


async def update_global_config(
    db: AsyncSession,
    cfg: GlobalTrialConfig,
    updates: dict,
    admin_email: str,
) -> GlobalTrialConfig:
    for key, value in updates.items():
        if key in CONFIG_FIELDS and value is not None:
            if key == "worker_concurrency":
                try:
                    v = int(value)
                except (TypeError, ValueError):
                    continue
                v = max(1, min(v, 16))
                setattr(cfg, key, v)
                continue
            setattr(cfg, key, value)
    cfg.updated_by = admin_email
    await db.commit()
    await db.refresh(cfg)
    return cfg


async def list_trials(
    db: AsyncSession,
    *,
    status: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[tuple[Trial, User]], int]:
    base = select(Trial, User).join(User, Trial.user_id == User.id)
    count_q = select(func.count()).select_from(Trial)
    if status:
        base = base.where(Trial.status == status)
        count_q = count_q.where(Trial.status == status)

    base = base.order_by(desc(Trial.created_at)).limit(limit).offset(offset)
    result = await db.execute(base)
    rows = list(result.all())

    total = (await db.execute(count_q)).scalar_one()
    return rows, int(total)


async def get_trial_with_user(
    db: AsyncSession, trial_id: UUID,
) -> Optional[tuple[Trial, User]]:
    result = await db.execute(
        select(Trial, User)
        .join(User, Trial.user_id == User.id)
        .where(Trial.id == trial_id)
    )
    row = result.one_or_none()
    return row


async def patch_trial(
    db: AsyncSession,
    trial: Trial,
    updates: dict,
) -> Trial:
    if "notes" in updates and updates["notes"] is not None:
        trial.notes = str(updates["notes"])

    if "status" in updates and updates["status"] is not None:
        try:
            trial.status = TrialStatus(updates["status"])
        except ValueError:
            pass

    if "extend_days" in updates and updates["extend_days"]:
        trial.expires_at = trial.expires_at + timedelta(
            days=int(updates["extend_days"])
        )

    if "expires_at" in updates and updates["expires_at"] is not None:
        val = updates["expires_at"]
        if isinstance(val, str):
            try:
                val = datetime.fromisoformat(
                    val.replace("Z", "+00:00")
                )
            except ValueError:
                val = None
        if val is not None:
            trial.expires_at = val

    if "override_limits" in updates:
        trial.override_limits = updates["override_limits"]

    await db.commit()
    await db.refresh(trial)
    return trial
