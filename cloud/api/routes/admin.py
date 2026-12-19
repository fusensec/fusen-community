"""Admin endpoints: leads, scans and feedback."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.api.deps import db_session, require_admin
from cloud.db.models.scan import Scan
from cloud.db.models.scan_feedback import ScanFeedback
from cloud.db.models.user import User
from cloud.services.audit_service import log_action
from cloud.services import queue_service


router = APIRouter(prefix="/admin", tags=["admin"])


# ----------------------------------------------------------------
# Contact leads (moved from contact.py)
# ----------------------------------------------------------------
@router.get("/leads")
async def list_leads(
    status_filter: str | None = None,
    limit: int = 100,
    offset: int = 0,
    _: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
):
    from cloud.db.models.contact_lead import ContactLead
    from cloud.schemas.contact import ContactOut

    q = select(ContactLead).order_by(desc(ContactLead.created_at))
    cq = select(func.count()).select_from(ContactLead)
    if status_filter:
        q = q.where(ContactLead.status == status_filter)
        cq = cq.where(ContactLead.status == status_filter)
    q = q.limit(min(limit, 500)).offset(offset)
    rows = list((await db.execute(q)).scalars().all())
    total = int((await db.execute(cq)).scalar_one())
    return {
        "items": [
            ContactOut.model_validate(r).model_dump() for r in rows
        ],
        "total": total,
    }


@router.patch("/leads/{lead_id}")
async def patch_lead(
    lead_id: int,
    payload: dict,
    _: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
):
    from cloud.db.models.contact_lead import ContactLead
    from cloud.schemas.contact import ContactOut

    lead = (
        await db.execute(
            select(ContactLead).where(ContactLead.id == lead_id)
        )
    ).scalar_one_or_none()
    if lead is None:
        raise HTTPException(404, "Lead not found.")
    if "status" in payload and payload["status"]:
        lead.status = str(payload["status"])[:30]
    if "notes" in payload and payload["notes"] is not None:
        lead.notes = str(payload["notes"])[:5000]
    await db.commit()
    await db.refresh(lead)
    return ContactOut.model_validate(lead)


# ----------------------------------------------------------------
# Scans (cross-tenant view)
# ----------------------------------------------------------------
@router.get("/scans")
async def admin_list_scans(
    status_filter: str | None = Query(default=None, alias="status"),
    type_filter: str | None = Query(default=None, alias="type"),
    email_filter: str | None = Query(default=None, alias="email"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
):
    """List all scans across all users, newest first."""
    q = (
        select(Scan, User)
        .join(User, Scan.user_id == User.id)
        .order_by(desc(Scan.created_at))
    )
    cq = select(func.count()).select_from(Scan)

    if status_filter:
        q = q.where(Scan.status == status_filter)
        cq = cq.where(Scan.status == status_filter)
    if type_filter:
        q = q.where(Scan.type == type_filter)
        cq = cq.where(Scan.type == type_filter)
    if email_filter:
        q = q.where(User.email.ilike(f"%{email_filter}%"))
        cq = cq.join(User).where(
            User.email.ilike(f"%{email_filter}%")
        )

    q = q.limit(limit).offset(offset)
    rows = list((await db.execute(q)).all())
    total = int((await db.execute(cq)).scalar_one())

    items = []
    for scan, user in rows:
        items.append({
            "id": str(scan.id),
            "type": scan.type.value,
            "status": scan.status.value,
            "source_type": scan.source_type.value,
            "source_ref": scan.source_ref[:200],
            "created_at": scan.created_at.isoformat(),
            "started_at": (
                scan.started_at.isoformat() if scan.started_at else None
            ),
            "finished_at": (
                scan.finished_at.isoformat() if scan.finished_at else None
            ),
            "duration_seconds": scan.duration_seconds,
            "error_message": (scan.error_message or "")[:500],
            "total_findings": (scan.summary or {}).get(
                "total_findings", 0
            ),
            "user": {
                "id": str(user.id),
                "email": user.email,
                "company": user.company,
            },
        })

    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    }


# ----------------------------------------------------------------
# Scan feedback
# ----------------------------------------------------------------
@router.get("/feedback")
async def admin_list_feedback(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
):
    """Return all scan feedback, newest first."""
    q = (
        select(ScanFeedback, User, Scan)
        .join(User, ScanFeedback.user_id == User.id)
        .join(Scan, ScanFeedback.scan_id == Scan.id)
        .order_by(desc(ScanFeedback.created_at))
        .limit(limit)
        .offset(offset)
    )
    rows = list((await db.execute(q)).all())

    return {
        "items": [
            {
                "id": fb.id,
                "rating": fb.rating,
                "comment": fb.comment,
                "created_at": fb.created_at.isoformat(),
                "scan_id": str(fb.scan_id),
                "scan_type": scan.type.value,
                "user_email": user.email,
                "user_company": user.company,
            }
            for fb, user, scan in rows
        ],
    }


class WorkerConcurrencyIn(BaseModel):
    concurrency: int = Field(ge=1, le=16)
    queue: str = "scanner"


@router.put("/worker-concurrency")
async def update_worker_concurrency(
    payload: WorkerConcurrencyIn,
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
):
    """Set per-queue worker concurrency (Enterprise edition only)."""
    from cloud.settings import get_settings
    if get_settings().scanner_mode != "enterprise":
        raise HTTPException(
            403,
            "Worker concurrency can only be changed in the Enterprise edition.",
        )
    queue = str(getattr(payload, "queue", "scanner") or "scanner")
    if queue not in queue_service.QUEUES:
        raise HTTPException(
            400,
            f"queue must be one of: {', '.join(queue_service.QUEUES)}",
        )
    value = queue_service.set_worker_concurrency(payload.concurrency, queue)
    await log_action(
        db,
        actor_user_id=admin.id,
        action="admin.worker_concurrency_updated",
        target_type="worker",
        details={"queue": queue, "concurrency": value},
    )
    await db.commit()
    return {"queue": queue, "worker_concurrency": value,
            "all": queue_service.all_worker_concurrency()}
