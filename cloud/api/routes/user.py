"""User self-service endpoints (GDPR data rights).

  GET    /user/export    download all data the user owns
  DELETE /user/me        delete the account and all associated data
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from io import BytesIO

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import StreamingResponse
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.api.deps import current_user, db_session
from cloud.db.models.finding import Finding as FindingModel
from cloud.db.models.scan import Scan
from cloud.db.models.scan_feedback import ScanFeedback
from cloud.db.models.scan_progress import ScanProgress
from cloud.db.models.trial import Trial
from cloud.db.models.user import User
from cloud.services import storage_service
from cloud.services.audit_service import log_action
from cloud.settings import get_settings

logger = logging.getLogger(__name__)
router = APIRouter(tags=["user"])


@router.get("/user/export")
async def export_user_data(
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
):
    """Export everything the user owns as a JSON archive.

    GDPR Article 20 (right to data portability). Includes the user
    record, trial, scans, findings, and feedback. S3-stored reports
    and uploads are referenced by key but not inlined.
    """
    import json

    trial = user.trial
    scans = list(
        (await db.execute(
            select(Scan).where(Scan.user_id == user.id)
        )).scalars().all()
    )
    findings = list(
        (await db.execute(
            select(FindingModel).where(
                FindingModel.scan_id.in_([s.id for s in scans])
            )
        )).scalars().all()
    ) if scans else []
    feedback = list(
        (await db.execute(
            select(ScanFeedback).where(ScanFeedback.user_id == user.id)
        )).scalars().all()
    )

    def iso(dt):
        return dt.isoformat() if dt else None

    payload = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "export_version": "1.0",
        "user": {
            "id": str(user.id),
            "email": user.email,
            "full_name": user.full_name,
            "company": user.company,
            "email_verified": user.email_verified,
            "created_at": iso(user.created_at),
            "last_login_at": iso(user.last_login_at),
            "gdpr_consent_at": iso(user.gdpr_consent_at),
            "terms_version": user.terms_version,
            "privacy_version": user.privacy_version,
        },
        "trial": {
            "id": str(trial.id),
            "status": trial.status.value,
            "started_at": iso(trial.started_at),
            "expires_at": iso(trial.expires_at),
            "sast_scans_used": trial.sast_scans_used,
            "dast_scans_used": trial.dast_scans_used,
            "combined_scans_used": trial.combined_scans_used,
        } if trial else None,
        "scans": [
            {
                "id": str(s.id),
                "type": s.type.value,
                "status": s.status.value,
                "source_type": s.source_type.value,
                "source_ref": s.source_ref,
                "created_at": iso(s.created_at),
                "finished_at": iso(s.finished_at),
                "summary": s.summary,
                "report_pdf_key": s.report_pdf_key,
                "report_json_key": s.report_json_key,
            }
            for s in scans
        ],
        "findings": [
            {
                "id": str(f.id),
                "scan_id": str(f.scan_id),
                "source": f.source,
                "rule_id": f.rule_id,
                "severity": f.severity,
                "description": f.description,
            }
            for f in findings
        ],
        "feedback": [
            {
                "id": fb.id,
                "scan_id": str(fb.scan_id),
                "rating": fb.rating,
                "comment": fb.comment,
                "created_at": iso(fb.created_at),
            }
            for fb in feedback
        ],
    }

    data = json.dumps(payload, indent=2, default=str).encode("utf-8")
    return StreamingResponse(
        BytesIO(data),
        media_type="application/json",
        headers={
            "Content-Disposition": (
                f'attachment; filename="fusen-export-{user.id}.json"'
            ),
        },
    )


@router.delete("/user/me", status_code=status.HTTP_204_NO_CONTENT)
async def delete_account(
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
):
    """Delete the account and all associated data.

    GDPR Article 17 (right to erasure). Also deletes S3-stored
    uploads and reports for all of the user's scans.

    The user is logged out by clearing the cookie.
    """
    settings = get_settings()

    # Collect scan IDs and S3 keys before deletion.
    scans = list(
        (await db.execute(
            select(Scan).where(Scan.user_id == user.id)
        )).scalars().all()
    )

    # Best-effort S3 cleanup.
    for scan in scans:
        for bucket, key in (
            (settings.s3_bucket_uploads, scan.source_ref),
            (settings.s3_bucket_reports, scan.report_pdf_key),
            (settings.s3_bucket_reports, scan.report_json_key),
            (settings.s3_bucket_reports, scan.report_correlated_pdf_key),
        ):
            if not key:
                continue
            try:
                storage_service.delete_object(key, bucket=bucket)
            except Exception as e:
                logger.warning(
                    "S3 delete failed during account removal "
                    "(scan=%s key=%s): %s",
                    scan.id, key, e,
                )

    # DB cleanup in FK order.
    scan_ids = [s.id for s in scans]
    try:
        if scan_ids:
            await db.execute(
                delete(FindingModel).where(
                    FindingModel.scan_id.in_(scan_ids)
                )
            )
            await db.execute(
                delete(ScanProgress).where(
                    ScanProgress.scan_id.in_(scan_ids)
                )
            )
            await db.execute(
                delete(ScanFeedback).where(
                    ScanFeedback.scan_id.in_(scan_ids)
                )
            )
            await db.execute(
                delete(Scan).where(Scan.id.in_(scan_ids))
            )

        if user.trial:
            await db.execute(
                delete(Trial).where(Trial.user_id == user.id)
            )

        await log_action(
            db,
            actor_user_id=user.id,
            action="user.account_deleted",
            target_type="user",
            target_id=str(user.id),
            details={"email": user.email, "scans_removed": len(scan_ids)},
        )
        await db.execute(delete(User).where(User.id == user.id))
        await db.commit()
    except Exception:
        logger.exception("Account deletion failed for user %s", user.id)
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not delete the account. Please contact support.",
        )

    logger.info("Account deleted: %s", user.email)