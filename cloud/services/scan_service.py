"""Scan creation, quota enforcement, listing."""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.db.enums import ScanStatus, ScanType, SourceType, TrialStatus
from cloud.db.models.scan import Scan
from cloud.db.models.trial import Trial
from cloud.db.models.user import User
from cloud.services.trial_service import is_expired

logger = logging.getLogger(__name__)


class ScanError(Exception):
    """Expected user-facing scan creation errors."""


_COUNTER_FIELD = {
    ScanType.SAST.value: "sast_scans_used",
    ScanType.DAST.value: "dast_scans_used",
    ScanType.SCA.value: "sca_scans_used",
    ScanType.SECRETS.value: "secrets_scans_used",
    ScanType.COMBINED.value: "combined_scans_used",
}

_LIMIT_FIELD = {
    ScanType.SAST.value: "max_sast_scans",
    ScanType.DAST.value: "max_dast_scans",
    ScanType.SCA.value: "max_sca_scans",
    ScanType.SECRETS.value: "max_secrets_scans",
    ScanType.COMBINED.value: "max_combined_scans",
}


def check_trial_active(trial: Trial) -> None:
    if trial.status != TrialStatus.ACTIVE:
        raise ScanError("Trial is not active.")
    if is_expired(trial):
        raise ScanError("Trial has expired.")


def check_scan_type_allowed(trial: Trial, scan_type: str) -> None:
    allowed = list(trial.allowed_scan_types or [])
    if scan_type not in allowed:
        raise ScanError(
            f"Scan type '{scan_type}' is not enabled for this trial."
        )


def check_quota(trial: Trial, scan_type: str) -> None:
    counter_field = _COUNTER_FIELD.get(scan_type)
    limit_field = _LIMIT_FIELD.get(scan_type)
    if not counter_field or not limit_field:
        raise ScanError(f"Unknown scan type: {scan_type}")

    limit = trial.effective_limit(limit_field)
    used = getattr(trial, counter_field, 0)
    if used >= limit:
        raise ScanError(
            f"Trial quota reached: {used}/{limit} "
            f"{scan_type} scans used."
        )


def increment_counter(trial: Trial, scan_type: str) -> None:
    field = _COUNTER_FIELD.get(scan_type)
    if field:
        setattr(trial, field, getattr(trial, field, 0) + 1)


async def create_scan(
    db: AsyncSession,
    *,
    user: User,
    trial: Trial,
    scan_type: str,
    source_type: str,
    source_ref: str = "",
    source_meta: Optional[dict] = None,
    scan_config: Optional[dict] = None,
) -> Scan:
    check_trial_active(trial)
    check_scan_type_allowed(trial, scan_type)
    check_quota(trial, scan_type)

    scan = Scan(
        trial_id=trial.id,
        user_id=user.id,
        type=ScanType(scan_type),
        status=ScanStatus.QUEUED,
        source_type=SourceType(source_type),
        source_ref=source_ref,
        source_meta=source_meta or {},
        scan_config=scan_config or {},
        queued_at=datetime.now(timezone.utc),
    )
    db.add(scan)
    increment_counter(trial, scan_type)
    await db.commit()
    await db.refresh(scan)
    return scan


async def rollback_scan(
    db: AsyncSession,
    scan: Scan,
    trial: Trial,
    scan_type: str,
) -> None:
    """Undo a scan creation.

    Called when a step after ``create_scan`` fails (S3 upload,
    queue enqueue, ...) so the user is not charged quota for a
    scan that never ran.

    Deletes the scan row and decrements the trial counter. If
    either step fails, the rollback logs and re-raises so the
    caller can report a consistent error.
    """
    try:
        await db.delete(scan)

        counter_field = _COUNTER_FIELD.get(scan_type)
        if counter_field:
            current = getattr(trial, counter_field, 0)
            if current > 0:
                setattr(trial, counter_field, current - 1)

        await db.commit()
        logger.info(
            "Rolled back scan %s (quota restored)", scan.id,
        )
    except Exception as e:
        logger.exception("Rollback failed for scan %s: %s", scan.id, e)
        await db.rollback()
        raise


async def list_user_scans(
    db: AsyncSession,
    user_id: UUID,
    *,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Scan], int]:
    q = (
        select(Scan)
        .where(Scan.user_id == user_id)
        .order_by(desc(Scan.created_at))
        .limit(limit)
        .offset(offset)
    )
    total_q = (
        select(func.count()).select_from(Scan)
        .where(Scan.user_id == user_id)
    )
    rows = list((await db.execute(q)).scalars().all())
    total = int((await db.execute(total_q)).scalar_one())
    return rows, total


async def get_user_scan(
    db: AsyncSession, user_id: UUID, scan_id: UUID,
) -> Optional[Scan]:
    q = select(Scan).where(
        Scan.id == scan_id, Scan.user_id == user_id,
    )
    return (await db.execute(q)).scalar_one_or_none()


async def mark_cancelled(db: AsyncSession, scan: Scan) -> Scan:
    scan.status = ScanStatus.CANCELLED
    scan.finished_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(scan)
    return scan