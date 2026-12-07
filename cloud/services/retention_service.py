"""Data retention.

Deletes trials that expired past their retention window, along with
their scans, findings, and S3 objects.

Uses typed SQLAlchemy ``delete()`` statements for the DB side so the
FK order is explicit and the cascade is handled by Postgres via the
``ON DELETE CASCADE`` constraints. This bypasses SQLAlchemy's ORM
cascade behavior (which would try to null the FK before deleting)
without relying on raw SQL string formatting, which does not
interoperate with asyncpg's parameter binding for array arguments.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.db.enums import TrialStatus
from cloud.db.models.finding import Finding
from cloud.db.models.scan import Scan
from cloud.db.models.scan_progress import ScanProgress
from cloud.db.models.trial import Trial
from cloud.services import storage_service
from cloud.settings import get_settings

logger = logging.getLogger(__name__)


@dataclass
class RetentionResult:
    trials_checked: int = 0
    trials_deleted: int = 0
    trials_skipped_s3: int = 0
    scans_deleted: int = 0
    s3_uploads_deleted: int = 0
    s3_reports_deleted: int = 0
    errors: list[str] = field(default_factory=list)

    def summary(self) -> str:
        return (
            f"checked={self.trials_checked} "
            f"deleted={self.trials_deleted} "
            f"skipped_s3={self.trials_skipped_s3} "
            f"scans={self.scans_deleted} "
            f"uploads={self.s3_uploads_deleted} "
            f"reports={self.s3_reports_deleted} "
            f"errors={len(self.errors)}"
        )


async def find_eligible_trials(db: AsyncSession) -> list[Trial]:
    now = datetime.now(timezone.utc)
    q = (
        select(Trial)
        .where(Trial.expires_at < now)
        .where(Trial.status != TrialStatus.CONVERTED)
    )
    rows = list((await db.execute(q)).scalars().all())

    eligible: list[Trial] = []
    for t in rows:
        window = timedelta(
            days=int(t.data_retention_days_after_expiry or 30)
        )
        cutoff = t.expires_at + window
        if cutoff < now:
            eligible.append(t)

    logger.info(
        "Retention: %d candidates, %d eligible for deletion",
        len(rows), len(eligible),
    )
    return eligible


async def _scan_ids_for_trial(
    db: AsyncSession, trial_id: UUID,
) -> list[UUID]:
    rows = (
        await db.execute(
            select(Scan.id).where(Scan.trial_id == trial_id)
        )
    ).scalars().all()
    return list(rows)


def _delete_trial_s3(
    scan_ids: list[UUID], result: RetentionResult,
) -> bool:
    settings = get_settings()
    ok = True

    for scan_id in scan_ids:
        for bucket, prefix, counter in (
            (
                settings.s3_bucket_uploads,
                f"uploads/{scan_id}/",
                "uploads",
            ),
            (
                settings.s3_bucket_reports,
                f"reports/{scan_id}/",
                "reports",
            ),
        ):
            try:
                n = storage_service.delete_prefix(
                    prefix, bucket=bucket,
                )
                if counter == "uploads":
                    result.s3_uploads_deleted += n
                else:
                    result.s3_reports_deleted += n
            except Exception as e:
                logger.error(
                    "S3 delete failed for %s in %s: %s",
                    prefix, bucket, e,
                )
                result.errors.append(f"{prefix}: {e}")
                ok = False

    return ok


async def delete_one_trial(
    db: AsyncSession, trial: Trial, result: RetentionResult,
) -> bool:
    """Delete one trial and all its data. Returns True on success."""
    trial_id = trial.id
    scan_ids = await _scan_ids_for_trial(db, trial_id)

    # --- S3 cleanup ---------------------------------------------
    # Best-effort: individual failures are logged, but do not abort
    # the whole pass. Orphans in S3 are preferable to a stuck
    # retention job.
    _delete_trial_s3(scan_ids, result)

    # --- DB cleanup: typed deletes in FK order ------------------
    # Order matters: findings + progress reference scans, scans
    # reference trials. Each statement uses a typed in_() clause
    # that asyncpg handles correctly.
    try:
        if scan_ids:
            await db.execute(
                delete(Finding).where(Finding.scan_id.in_(scan_ids))
            )
            await db.execute(
                delete(ScanProgress).where(
                    ScanProgress.scan_id.in_(scan_ids)
                )
            )
            await db.execute(
                delete(Scan).where(Scan.id.in_(scan_ids))
            )

        await db.execute(
            delete(Trial).where(Trial.id == trial_id)
        )
        await db.commit()
    except Exception as e:
        logger.exception(
            "Retention: DB delete failed for trial %s: %s",
            trial_id, e,
        )
        result.errors.append(f"db:{trial_id}: {e}")
        await db.rollback()
        return False

    result.trials_deleted += 1
    result.scans_deleted += len(scan_ids)
    logger.info(
        "Retention: deleted trial %s (%d scans)",
        trial_id, len(scan_ids),
    )
    return True


async def run_retention(
    db: AsyncSession, *, dry_run: bool = False,
) -> RetentionResult:
    result = RetentionResult()
    eligible = await find_eligible_trials(db)
    result.trials_checked = len(eligible)

    if dry_run:
        for t in eligible:
            print(
                f"  would delete trial {t.id} "
                f"expires_at={t.expires_at.isoformat()} "
                f"retention={t.data_retention_days_after_expiry}d"
            )
        return result

    for trial in eligible:
        await delete_one_trial(db, trial, result)

    return result