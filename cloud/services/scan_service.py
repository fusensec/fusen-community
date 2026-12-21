"""Scan creation, listing and cancellation."""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.db.enums import ScanStatus, ScanType, SourceType
from cloud.db.models.scan import Scan
from cloud.db.models.user import User
from cloud.services.scan_reconcile import is_stale_running

logger = logging.getLogger(__name__)


class ScanError(Exception):
    """Expected user-facing scan creation errors."""


async def create_scan(
    db: AsyncSession,
    *,
    user: User,
    scan_type: str,
    source_type: str,
    source_ref: str = "",
    source_meta: Optional[dict] = None,
    scan_config: Optional[dict] = None,
    org_id: Optional[UUID] = None,
) -> Scan:
    if scan_type not in {t.value for t in ScanType}:
        raise ScanError(f"Unknown scan type: {scan_type}")

    meta = source_meta or {}

    def _repo_name() -> str | None:
        from urllib.parse import urlparse
        for key in ("repo_name", "repository", "repo", "url"):
            value = meta.get(key)
            if isinstance(value, str) and value.strip():
                raw = value.strip()
                if key == "url":
                    host = urlparse(raw).netloc
                    return (host or raw)[:512]
                return raw[:512]
        name = meta.get("filename")
        if isinstance(name, str) and name.strip():
            clean = name.strip().replace("\\", "/").split("/")[-1]
            for ext in (".zip", ".tar.gz", ".tgz", ".tar"):
                if clean.lower().endswith(ext):
                    clean = clean[: -len(ext)]
                    break
            return clean[:512] or None
        return None

    scan = Scan(
        user_id=user.id,
        type=ScanType(scan_type),
        repo_name=_repo_name(),
        status=ScanStatus.QUEUED,
        source_type=SourceType(source_type),
        source_ref=source_ref,
        source_meta=source_meta or {},
        scan_config=scan_config or {},
        queued_at=datetime.now(timezone.utc),
        org_id=org_id,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    return scan


async def rollback_scan(db: AsyncSession, scan: Scan) -> None:
    """Delete a scan row when a step after creation fails."""
    try:
        await db.delete(scan)
        await db.commit()
        logger.info("Rolled back scan %s", scan.id)
    except Exception as e:
        logger.exception("Rollback failed for scan %s: %s", scan.id, e)
        await db.rollback()
        raise


async def _reconcile_stale_running(db: AsyncSession, scans) -> None:
    """Mark orphaned RUNNING scans TIMEOUT (worker killed by RQ timeout)."""
    now = datetime.now(timezone.utc)
    changed = False
    for scan in scans:
        if is_stale_running(scan.status, scan.started_at, now):
            scan.status = ScanStatus.TIMEOUT
            scan.finished_at = now
            scan.error_message = (
                "Scan timed out: worker job exceeded the 2-hour limit "
                "and was terminated."
            )
            changed = True
            logger.warning("Reconciled stale RUNNING scan %s to TIMEOUT", scan.id)
    if changed:
        await db.commit()


async def list_user_scans(
    db: AsyncSession,
    user_id: UUID,
    *,
    limit: int = 50,
    offset: int = 0,
    org_id: Optional[UUID] = None,
) -> tuple[list[Scan], int]:
    cond = [Scan.user_id == user_id]
    if org_id is not None:
        cond.append(Scan.org_id == org_id)
    q = (
        select(Scan)
        .where(*cond)
        .order_by(desc(Scan.created_at))
        .limit(limit)
        .offset(offset)
    )
    total_q = (
        select(func.count()).select_from(Scan)
        .where(*cond)
    )
    rows = list((await db.execute(q)).scalars().all())
    await _reconcile_stale_running(db, rows)
    total = int((await db.execute(total_q)).scalar_one())
    return rows, total


async def get_user_scan(
    db: AsyncSession, user_id: UUID, scan_id: UUID,
) -> Optional[Scan]:
    q = select(Scan).where(
        Scan.id == scan_id, Scan.user_id == user_id,
    )
    scan = (await db.execute(q)).scalar_one_or_none()
    if scan is not None:
        await _reconcile_stale_running(db, [scan])
    return scan


async def mark_cancelled(db: AsyncSession, scan: Scan) -> Scan:
    scan.status = ScanStatus.CANCELLED
    scan.finished_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(scan)
    return scan
