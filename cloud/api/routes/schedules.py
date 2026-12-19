"""Scheduled scans API."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.api.deps import current_user, db_session, require_scope
from cloud.db.models.user import User
from cloud.db.models.org import Membership
from cloud.db.models.schedule import ScanSchedule

router = APIRouter(prefix="/schedules", tags=["schedules"])
write_scope = require_scope("scan")
read_scope = require_scope("read")

ALLOWED = {"sast", "dast", "sca", "secrets", "combined", "image", "iac"}


def next_run(cron: str) -> datetime:
    """Compute next run for a simple 'M H * * *' cron, else daily 03:00."""
    now = datetime.now(timezone.utc)
    try:
        parts = (cron or "").split()
        minute, hour = int(parts[0]), int(parts[1])
        if not (0 <= minute < 60 and 0 <= hour < 24):
            raise ValueError
    except Exception:
        minute, hour = 0, 3
    nxt = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if nxt <= now:
        nxt += timedelta(days=1)
    return nxt


class ScheduleIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    scan_type: str
    target: str = Field(min_length=1)
    repo_name: str = Field(min_length=1, max_length=512)
    cron: str = Field(default="0 3 * * *", max_length=100)
    enabled: bool = True
    scan_config: dict = Field(default_factory=dict)
    org_id: Optional[UUID] = None


class ScheduleOut(BaseModel):
    id: UUID
    name: str
    scan_type: str
    target: str
    repo_name: str
    cron: str
    enabled: bool
    next_run_at: Optional[datetime]
    last_run_at: Optional[datetime]

    model_config = {"from_attributes": True}


async def _visible(db: AsyncSession, user: User):
    q = select(ScanSchedule)
    if not user.is_admin:
        orgs = list((await db.execute(
            select(Membership.org_id).where(Membership.user_id == user.id),
        )).scalars().all())
        cond = [ScanSchedule.user_id == user.id]
        if orgs:
            cond.append(ScanSchedule.org_id.in_(orgs))
        q = q.where(or_(*cond))
    return q


@router.get("", response_model=list[ScheduleOut])
async def list_schedules(
    user: User = Depends(read_scope),
    db: AsyncSession = Depends(db_session),
):
    rows = (await db.execute(
        (await _visible(db, user)).order_by(ScanSchedule.created_at.desc()),
    )).scalars().all()
    return [ScheduleOut.model_validate(r) for r in rows]


@router.post("", response_model=ScheduleOut, status_code=201)
async def create_schedule(
    payload: ScheduleIn,
    user: User = Depends(write_scope),
    db: AsyncSession = Depends(db_session),
):
    if payload.scan_type not in ALLOWED:
        raise HTTPException(400, f"scan_type must be one of: {sorted(ALLOWED)}")
    row = ScanSchedule(
        user_id=user.id, org_id=payload.org_id,
        name=payload.name, scan_type=payload.scan_type,
        target=payload.target, repo_name=payload.repo_name,
        cron=payload.cron, enabled=payload.enabled,
        scan_config=payload.scan_config,
        next_run_at=next_run(payload.cron) if payload.enabled else None,
    )
    db.add(row)
    await db.commit()
    await db.refresh(row)
    return ScheduleOut.model_validate(row)


@router.patch("/{schedule_id}", response_model=ScheduleOut)
async def update_schedule(
    schedule_id: UUID,
    payload: dict,
    user: User = Depends(write_scope),
    db: AsyncSession = Depends(db_session),
):
    row = (await db.execute(
        select(ScanSchedule).where(ScanSchedule.id == schedule_id),
    )).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "Schedule not found.")
    if not user.is_admin and row.user_id != user.id:
        raise HTTPException(403, "Not allowed.")
    for key in ("name", "target", "repo_name", "cron", "enabled", "scan_config"):
        if key in payload:
            setattr(row, key, payload[key])
    row.next_run_at = next_run(row.cron) if row.enabled else None
    await db.commit()
    await db.refresh(row)
    return ScheduleOut.model_validate(row)


@router.delete("/{schedule_id}", status_code=204)
async def delete_schedule(
    schedule_id: UUID,
    user: User = Depends(write_scope),
    db: AsyncSession = Depends(db_session),
):
    row = (await db.execute(
        select(ScanSchedule).where(ScanSchedule.id == schedule_id),
    )).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "Schedule not found.")
    if not user.is_admin and row.user_id != user.id:
        raise HTTPException(403, "Not allowed.")
    await db.delete(row)
    await db.commit()
    return None
