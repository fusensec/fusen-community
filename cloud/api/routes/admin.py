"""Admin endpoints for global config and trial management."""
from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.api.deps import db_session, require_admin
from cloud.db.models.scan import Scan
from cloud.db.models.scan_feedback import ScanFeedback
from cloud.db.models.trial_survey import TrialSurvey
from cloud.db.models.user import User
from cloud.schemas.trial import GlobalConfigOut, GlobalConfigUpdate
from cloud.services import admin_service
from cloud.services.audit_service import log_action
from cloud.services.trial_service import get_or_create_global_config


router = APIRouter(prefix="/admin", tags=["admin"])


# ----------------------------------------------------------------
# Global config
# ----------------------------------------------------------------
@router.get("/config", response_model=GlobalConfigOut)
async def get_config(
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
) -> GlobalConfigOut:
    cfg = await get_or_create_global_config(db)
    return GlobalConfigOut.model_validate(cfg)


@router.put("/config", response_model=GlobalConfigOut)
async def update_config(
    payload: GlobalConfigUpdate,
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
) -> GlobalConfigOut:
    cfg = await get_or_create_global_config(db)
    updates = payload.model_dump(exclude_unset=True)
    cfg = await admin_service.update_global_config(
        db, cfg, updates, admin.email,
    )
    await log_action(
        db,
        actor_user_id=admin.id,
        action="admin.config_updated",
        target_type="global_config",
        target_id="1",
        details=updates,
    )
    await db.commit()
    return GlobalConfigOut.model_validate(cfg)


# ----------------------------------------------------------------
# Trials
# ----------------------------------------------------------------
@router.get("/trials")
async def list_trials(
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
) -> dict:
    rows, total = await admin_service.list_trials(
        db, status=status_filter, limit=limit, offset=offset,
    )
    items = []
    for trial, user in rows:
        items.append({
            "id": str(trial.id),
            "status": trial.status.value,
            "started_at": trial.started_at.isoformat(),
            "expires_at": trial.expires_at.isoformat(),
            "converted_at": (
                trial.converted_at.isoformat()
                if trial.converted_at else None
            ),
            "sast_scans_used": trial.sast_scans_used,
            "dast_scans_used": trial.dast_scans_used,
            "combined_scans_used": trial.combined_scans_used,
            "sca_scans_used": trial.sca_scans_used,
            "secrets_scans_used": trial.secrets_scans_used,
            "max_sast_scans": trial.max_sast_scans,
            "max_dast_scans": trial.max_dast_scans,
            "max_combined_scans": trial.max_combined_scans,
            "override_limits": trial.override_limits,
            "notes": trial.notes,
            "user": {
                "id": str(user.id),
                "email": user.email,
                "full_name": user.full_name,
                "company": user.company,
                "email_verified": user.email_verified,
                "created_at": user.created_at.isoformat(),
                "last_login_at": (
                    user.last_login_at.isoformat()
                    if user.last_login_at else None
                ),
            },
        })
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/trials/{trial_id}")
async def get_trial(
    trial_id: UUID,
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
) -> dict:
    row = await admin_service.get_trial_with_user(db, trial_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trial not found.",
        )
    trial, user = row
    return {
        "id": str(trial.id),
        "status": trial.status.value,
        "started_at": trial.started_at.isoformat(),
        "expires_at": trial.expires_at.isoformat(),
        "converted_at": (
            trial.converted_at.isoformat()
            if trial.converted_at else None
        ),
        "sast_scans_used": trial.sast_scans_used,
        "dast_scans_used": trial.dast_scans_used,
        "combined_scans_used": trial.combined_scans_used,
        "sca_scans_used": trial.sca_scans_used,
        "secrets_scans_used": trial.secrets_scans_used,
        "override_limits": trial.override_limits,
        "notes": trial.notes,
        "user": {
            "id": str(user.id),
            "email": user.email,
            "full_name": user.full_name,
            "company": user.company,
            "email_verified": user.email_verified,
        },
    }


@router.patch("/trials/{trial_id}")
async def patch_trial(
    trial_id: UUID,
    payload: dict,
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
) -> dict:
    row = await admin_service.get_trial_with_user(db, trial_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trial not found.",
        )
    trial, user = row
    trial = await admin_service.patch_trial(db, trial, payload)

    await log_action(
        db,
        actor_user_id=admin.id,
        action="admin.trial_patched",
        target_type="trial",
        target_id=str(trial.id),
        details=payload,
    )
    await db.commit()

    return {
        "id": str(trial.id),
        "status": trial.status.value,
        "expires_at": trial.expires_at.isoformat(),
        "override_limits": trial.override_limits,
        "notes": trial.notes,
    }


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
    """List all scans across every trial, newest first."""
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


# ----------------------------------------------------------------
# Trial surveys
# ----------------------------------------------------------------
@router.get("/surveys")
async def admin_list_surveys(
    only_submitted: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    _: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
):
    """Return all trial surveys, newest first."""
    q = (
        select(TrialSurvey, User)
        .join(User, TrialSurvey.user_id == User.id)
        .order_by(desc(TrialSurvey.created_at))
        .limit(limit)
    )
    if only_submitted:
        q = q.where(TrialSurvey.submitted_at.is_not(None))

    rows = list((await db.execute(q)).all())
    return {
        "items": [
            {
                "id": s.id,
                "rating": s.rating,
                "nps": s.nps,
                "reason": s.reason,
                "comment": s.comment,
                "would_recommend": s.would_recommend,
                "submitted_at": (
                    s.submitted_at.isoformat()
                    if s.submitted_at else None
                ),
                "created_at": s.created_at.isoformat(),
                "user_email": u.email,
                "user_company": u.company,
            }
            for s, u in rows
        ],
    }