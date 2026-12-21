"""Scan submission, listing, detail, cancellation, correlation."""
from __future__ import annotations

import asyncio
import json
import logging
from io import BytesIO
from urllib.parse import urlparse
from typing import Optional
from uuid import UUID

from fastapi import (
    APIRouter, Depends, File, Form, HTTPException, UploadFile, status,
)
from fastapi.responses import StreamingResponse
from sqlalchemy import case, select
from sqlalchemy.ext.asyncio import AsyncSession
from pydantic import BaseModel, Field

from cloud.api.deps import current_user, db_session, require_verified
from cloud.db.enums import ScanStatus
from cloud.db.models.correlation import Correlation
from cloud.db.models.finding import Finding as FindingModel
from cloud.db.models.scan import Scan
from cloud.db.models.scan_progress import ScanProgress
from cloud.db.models.user import User
from cloud.db.models.org import Membership
from cloud.schemas.scan import (
    ScanDetailOut, ScanListOut, ScanListItem, ScanOut, ScanUrlIn,
)
from cloud.services import scan_service, storage_service, queue_service
from cloud.services.audit_service import log_action
from cloud.services.scan_service import ScanError
from cloud.services.target_validator import TargetRejected, validate_target
from cloud.services.scan_config import seal_scan_config
from cloud.settings import get_settings

from cloud.api.deps import (
    db_session,
    require_scope_read,
    require_scope_scan,
)
logger = logging.getLogger(__name__)
router = APIRouter(prefix="/scans", tags=["scans"])

# SCA and secrets are source-archive scans; DAST/combined need a URL.
_ALLOWED_SCAN_TYPES = {"sast", "dast", "sca", "secrets", "combined", "image", "iac"}
_UPLOAD_EXTENSIONS = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2")

_VALID_REPORT_FORMATS = (
    "pdf",
    "json",
    "sarif",
    "sbom",
    "combined-pdf",
    "combined-json",
    "correlated-pdf",
    "sast-pdf",
    "dast-pdf",
    "sast-json",
    "dast-json",
)


def _parse_scan_config(raw: Optional[str]) -> dict:
    """Parse the JSON ``scan_config`` form field sent by the GUI."""
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        raise HTTPException(400, "scan_config must be valid JSON.")
    if not isinstance(data, dict):
        raise HTTPException(400, "scan_config must be a JSON object.")
    return seal_scan_config(data)


def _scan_to_out(scan: Scan) -> dict:
    data = ScanOut.model_validate(scan).model_dump()
    data["has_pdf"] = bool(scan.report_pdf_key or scan.report_sast_pdf_key or scan.report_dast_pdf_key)
    data["has_json"] = bool(scan.report_json_key or scan.report_sast_json_key or scan.report_dast_json_key)
    data["has_sarif"] = bool(scan.report_sarif_key)
    data["has_sbom"] = bool(getattr(scan, "report_sbom_key", None)) or str(getattr(scan.type, "value", scan.type)).lower() in ("sast", "sca", "image", "combined")
    data["has_correlated_pdf"] = bool(scan.report_correlated_pdf_key)
    data["has_sast_pdf"] = bool(scan.report_sast_pdf_key)
    data["has_dast_pdf"] = bool(scan.report_dast_pdf_key)
    data["has_sast_json"] = bool(scan.report_sast_json_key)
    data["has_dast_json"] = bool(scan.report_dast_json_key)
    _combined = str(getattr(scan.type, "value", scan.type)) == "combined"
    data["has_combined_pdf"] = bool(_combined and scan.report_pdf_key)
    data["has_combined_json"] = bool(_combined and scan.report_json_key)
    data["has_sbom"] = bool(getattr(scan, "report_sbom_key", None))
    return data


async def _enqueue_after_upload(
    db: AsyncSession,
    scan: Scan,
) -> None:
    """Enqueue the scan and record its initial queue position.

    Called after a successful S3 upload. If either the enqueue or
    the position update fails, the exception propagates so the
    caller can rollback the whole scan.
    """
    scan_type = (
        scan.type.value if hasattr(scan.type, "value") else str(scan.type)
    )
    # Sync Redis/RQ must not block the event loop or hang the submit
    # request: run in a thread, hard-cap the wait. The scan itself
    # (image pull + Trivy) always runs in the worker.
    await asyncio.wait_for(
        asyncio.to_thread(queue_service.enqueue_scan, str(scan.id), scan_type),
        timeout=15,
    )
    # Detail computes queue position live; submit returns now.
    scan.queue_position_at_submit = None
    await db.commit()


@router.post(
    "/upload",
    response_model=ScanOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_upload_scan(
    file: UploadFile = File(...),
    scan_type: str = Form("sast"),
    repo_name: str = Form(""),
    org_id: Optional[UUID] = Form(None),
    scan_config: str = Form(""),
    user: User = Depends(require_verified),
    db: AsyncSession = Depends(db_session),
) -> ScanOut:
    scan_type = scan_type.lower().strip()
    if scan_type not in _ALLOWED_SCAN_TYPES:
        raise HTTPException(400, f"Unknown scan type: {scan_type}")
    if scan_type in ("dast", "combined"):
        raise HTTPException(
            400,
            "DAST/combined use /scans/url or /scans/combined. "
            "SCA and secrets scans require a source archive.",
        )

    filename = (file.filename or "upload").strip()
    lower = filename.lower()
    if not any(lower.endswith(ext) for ext in _UPLOAD_EXTENSIONS):
        raise HTTPException(400, "Only archive uploads accepted.")

    max_mb = get_settings().max_source_upload_mb
    max_bytes = max_mb * 1024 * 1024 if max_mb > 0 else 0

    fileobj = file.file
    fileobj.seek(0, 2)
    size = fileobj.tell()
    fileobj.seek(0)
    if max_bytes > 0 and size > max_bytes:
        raise HTTPException(413, "File exceeds upload size limit.")

    try:
        scan = await scan_service.create_scan(
            db, user=user, scan_type=scan_type,
            source_type="upload", source_ref="",
            source_meta={"filename": filename, "size_bytes": size,
                         "repo_name": repo_name or filename},
            scan_config=_parse_scan_config(scan_config),
        )
    except ScanError as e:
        raise HTTPException(400, str(e))

    key = f"uploads/{scan.id}/{filename}"
    try:
        storage_service.upload_fileobj(
            fileobj, key,
            content_type=file.content_type or "application/octet-stream",
        )
    except Exception as e:
        logger.exception("Upload to S3 failed: %s", e)
        await scan_service.rollback_scan(db, scan)
        raise HTTPException(500, "Failed to store the uploaded file.")

    scan.source_ref = key
    await db.commit()
    await db.refresh(scan)

    try:
        await _enqueue_after_upload(db, scan)
    except Exception as e:
        logger.exception("Enqueue failed: %s", e)
        try:
            storage_service.delete_object(key)
        except Exception:
            pass
        await scan_service.rollback_scan(db, scan)
        raise HTTPException(500, "Failed to queue the scan.")

    await log_action(
        db, actor_user_id=user.id, action="scan.created",
        target_type="scan", target_id=str(scan.id),
        details={"scan_type": scan_type, "source_type": "upload",
                 "filename": filename},
    )
    await db.commit()
    return ScanOut.model_validate(scan)


class ImageScanIn(BaseModel):
    image_ref: str = Field(min_length=1, max_length=2048)
    idempotency_key: str = Field(default="", max_length=128)
    scan_config: dict = Field(default_factory=dict)
    repo_name: str = Field(default="", max_length=512)
    org_id: Optional[UUID] = None


@router.post(
    "/image",
    response_model=ScanOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_image_scan(
    payload: ImageScanIn,
    user: User = Depends(require_verified),
    db: AsyncSession = Depends(db_session),
) -> ScanOut:
    """Scan a container image reference or a saved image tar path."""
    from shared.image_ref import normalize_image_ref
    try:
        ref = normalize_image_ref(payload.image_ref)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if payload.idempotency_key:
        recent = (await db.execute(
            select(Scan)
            .where(Scan.user_id == user.id, Scan.source_ref == ref)
            .order_by(Scan.created_at.desc())
            .limit(20)
        )).scalars().all()
        for existing in recent:
            if (existing.source_meta or {}).get(
                "idempotency_key"
            ) == payload.idempotency_key:
                return ScanOut.model_validate(existing)
    try:
        scan = await scan_service.create_scan(
            db, user=user, scan_type="image",
            source_type="url", source_ref=ref,
            source_meta={"image_ref": ref, "repo_name": payload.repo_name or ref, "idempotency_key": payload.idempotency_key},
            scan_config=seal_scan_config(payload.scan_config),
            org_id=await _resolve_org_id(db, user, payload.org_id),
        )
    except ScanError as e:
        raise HTTPException(400, str(e))
    try:
        await _enqueue_after_upload(db, scan)
    except Exception as e:
        logger.exception("Image scan enqueue failed: %s", e)
        await scan_service.rollback_scan(db, scan)
        raise HTTPException(
            503,
            "Scan queue is unavailable right now. "
            "Please try again in a moment.",
        )
    await db.refresh(scan)
    await log_action(
        db, actor_user_id=user.id, action="scan.created",
        target_type="image", target_id=ref,
        details={"scan_type": "image"},
    )
    await db.commit()
    return ScanOut.model_validate(scan)


@router.post(
    "/url",
    response_model=ScanOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_url_scan(
    payload: ScanUrlIn,
    user: User = Depends(require_verified),
    db: AsyncSession = Depends(db_session),
) -> ScanOut:
    scan_type = payload.scan_type.lower().strip()
    if scan_type not in ("dast", "combined"):
        raise HTTPException(
            400,
            "URL scans must be 'dast' or 'combined'. "
            "SCA and secrets scans require an uploaded archive.",
        )

    try:
        validate_target(payload.url, allow_private=False)
    except TargetRejected as e:
        await log_action(
            db, actor_user_id=user.id, action="scan.target_rejected",
            target_type="url", target_id=payload.url,
            details={"reason": e.reason, "category": e.category},
        )
        await db.commit()
        raise HTTPException(400, e.reason)


    try:
        scan = await scan_service.create_scan(
            db, user=user, scan_type=scan_type,
            source_type="url", source_ref=payload.url,
            source_meta={"urls": [payload.url],
                         "repo_name": payload.repo_name or (
                             urlparse(payload.url).netloc or payload.url
                         )},
            scan_config=seal_scan_config(payload.scan_config),
            org_id=await _resolve_org_id(db, user, payload.org_id),
        )
    except ScanError as e:
        raise HTTPException(400, str(e))

    try:
        await _enqueue_after_upload(db, scan)
    except Exception as e:
        logger.exception("Enqueue failed: %s", e)
        await scan_service.rollback_scan(db, scan)
        raise HTTPException(500, "Failed to queue the scan.")

    await db.refresh(scan)

    await log_action(
        db, actor_user_id=user.id, action="scan.created",
        target_type="scan", target_id=str(scan.id),
        details={"scan_type": scan_type, "source_type": "url",
                 "url": payload.url},
    )
    await db.commit()
    return ScanOut.model_validate(scan)


@router.post(
    "/combined",
    response_model=ScanOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_combined_scan(
    file: UploadFile = File(...),
    url: str = Form(...),
    repo_name: str = Form(""),
    org_id: Optional[UUID] = Form(None),
    scan_config: str = Form(""),
    user: User = Depends(require_verified),
    db: AsyncSession = Depends(db_session),
) -> ScanOut:
    filename = (file.filename or "upload").strip()
    lower = filename.lower()
    if not any(lower.endswith(ext) for ext in _UPLOAD_EXTENSIONS):
        raise HTTPException(400, "Only archive uploads accepted.")

    try:
        validate_target(url, allow_private=False)
    except TargetRejected as e:
        await log_action(
            db, actor_user_id=user.id, action="scan.target_rejected",
            target_type="url", target_id=url,
            details={"reason": e.reason, "category": e.category},
        )
        await db.commit()
        raise HTTPException(400, e.reason)

    max_mb = get_settings().max_source_upload_mb
    max_bytes = max_mb * 1024 * 1024 if max_mb > 0 else 0

    fileobj = file.file
    fileobj.seek(0, 2)
    size = fileobj.tell()
    fileobj.seek(0)
    if max_bytes > 0 and size > max_bytes:
        raise HTTPException(413, "File exceeds upload size limit.")

    try:
        scan = await scan_service.create_scan(
            db, user=user, scan_type="combined",
            source_type="upload", source_ref="",
            source_meta={"filename": filename, "size_bytes": size,
                         "url": url, "repo_name": repo_name or filename},
            scan_config=_parse_scan_config(scan_config),
            org_id=await _resolve_org_id(db, user, org_id),
        )
    except ScanError as e:
        raise HTTPException(400, str(e))

    key = f"uploads/{scan.id}/{filename}"
    try:
        storage_service.upload_fileobj(
            fileobj, key,
            content_type=file.content_type or "application/octet-stream",
        )
    except Exception as e:
        logger.exception("Upload to S3 failed: %s", e)
        await scan_service.rollback_scan(db, scan)
        raise HTTPException(500, "Failed to store the uploaded file.")

    scan.source_ref = key
    await db.commit()
    await db.refresh(scan)

    try:
        await _enqueue_after_upload(db, scan)
    except Exception as e:
        logger.exception("Enqueue failed: %s", e)
        try:
            storage_service.delete_object(key)
        except Exception:
            pass
        await scan_service.rollback_scan(db, scan)
        raise HTTPException(500, "Failed to queue the scan.")

    await log_action(
        db, actor_user_id=user.id, action="scan.created",
        target_type="scan", target_id=str(scan.id),
        details={"scan_type": "combined", "source_type": "combined",
                 "filename": filename, "url": url},
    )
    await db.commit()
    return ScanOut.model_validate(scan)


@router.get("", response_model=ScanListOut)
async def list_scans(
    limit: int = 50, offset: int = 0,
    org_id: Optional[UUID] = None,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> ScanListOut:
    limit = max(1, min(limit, 200))
    rows, total = await scan_service.list_user_scans(
        db, user.id, limit=limit, offset=offset, org_id=org_id,
    )
    return ScanListOut(
        items=[ScanListItem.model_validate(r) for r in rows],
        total=total, limit=limit, offset=offset,
    )


@router.get("/{scan_id}", response_model=ScanDetailOut)
async def get_scan(
    scan_id: UUID,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> ScanDetailOut:
    scan = await scan_service.get_user_scan(db, user.id, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")

    pos: Optional[int] = None
    if scan.status == ScanStatus.QUEUED:
        pos = queue_service.queue_position(str(scan.id))

    progress_row = (
        await db.execute(
            select(ScanProgress).where(ScanProgress.scan_id == scan.id)
        )
    ).scalar_one_or_none()
    progress = None
    if progress_row is not None:
        progress = {
            "stage": progress_row.stage,
            "current": progress_row.current,
            "total": progress_row.total,
            "message": progress_row.message,
            "findings_so_far": progress_row.findings_so_far,
            "updated_at": progress_row.updated_at.isoformat(),
        }

    severity_rank = case(
        (FindingModel.severity == "CRITICAL", 0),
        (FindingModel.severity == "HIGH", 1),
        (FindingModel.severity == "MEDIUM", 2),
        (FindingModel.severity == "LOW", 3),
        (FindingModel.severity == "INFO", 4),
        else_=5,
    )
    findings_rows = list(
        (await db.execute(
            select(FindingModel)
            .where(FindingModel.scan_id == scan.id)
            .order_by(
                severity_rank,
                FindingModel.source,
                FindingModel.file_path,
                FindingModel.start_line,
                FindingModel.created_at,
            )
        )).scalars().all()
    )
    findings = [
        {
            "id": str(f.id),
            "source": f.source,
            "rule_id": f.rule_id,
            "category": f.category,
            "severity": f.severity,
            "confidence": f.confidence,
            "verdict": f.verdict,
            "file_path": f.file_path,
            "start_line": f.start_line,
            "url": f.url,
            "field_name": f.field_name,
            "cwe": f.cwe, "owasp": f.owasp,
            "description": f.description,
            "mitigation": f.mitigation,
            "code_snippet": f.code_snippet,
            # NEW: fields the report UI needs for reproduction.
            "payload": f.payload,
            "evidence": f.evidence,
            "evidence_type": f.evidence_type,
            # PoC screenshots are uploaded to S3 by the worker. The URL is
            # relative to the API base so the UI can prefix it with its
            # configured API_BASE (no hard-coded /api/v1 here).
            "has_evidence": bool(f.poc_screenshot_key),
            "evidence_url": (
                f"/scans/{scan.id}/finding/{f.id}/evidence"
                if f.poc_screenshot_key else None
            ),
            "exploitation_steps": list(f.exploitation_steps or []),
            "affected_urls": list(f.affected_urls or []),
            "correlated": f.correlated,
            "correlation_id": (
                str(f.correlation_id) if f.correlation_id else None
            ),
        }
        for f in findings_rows
    ]
    corr_rows = list(
        (await db.execute(
            select(Correlation)
            .where(Correlation.scan_id == scan.id)
            .order_by(Correlation.created_at)
        )).scalars().all()
    )
    correlations = [
        {
            "id": str(c.id),
            "primary_finding_id": str(c.primary_finding_id),
            "secondary_finding_id": str(c.secondary_finding_id),
            "combined_title": c.combined_title,
            "combined_severity": c.combined_severity,
            "combined_description": c.combined_description,
            "combined_mitigation": c.combined_mitigation,
            "confidence_score": c.confidence_score,
            "match_signals": c.match_signals,
        }
        for c in corr_rows
    ]

    data = _scan_to_out(scan)
    return ScanDetailOut(
        **data,
        queue_position=pos,
        progress=progress,
        findings=findings,
        correlations=correlations,
    )


@router.get("/{scan_id}/finding/{finding_id}/evidence")
async def get_finding_evidence(
    scan_id: UUID,
    finding_id: UUID,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
):
    """Stream a finding's PoC screenshot from the reports bucket.

    Both the scan and the finding must belong to the caller; findings
    without an uploaded screenshot return 404 so the UI can hide the
    image gracefully.
    """
    scan = await scan_service.get_user_scan(db, user.id, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")

    finding = (
        await db.execute(
            select(FindingModel).where(
                FindingModel.id == finding_id,
                FindingModel.scan_id == scan.id,
            )
        )
    ).scalar_one_or_none()
    if finding is None or not finding.poc_screenshot_key:
        raise HTTPException(
            404, "No PoC evidence available for this finding.",
        )

    from cloud.settings import get_settings
    try:
        return StreamingResponse(
            storage_service.stream_bytes(
                finding.poc_screenshot_key,
                bucket=get_settings().s3_bucket_reports,
            ),
            media_type="image/png",
            headers={"Cache-Control": "private, max-age=3600"},
        )
    except Exception as e:
        logger.exception(
            "Finding evidence download failed (key=%s): %s",
            finding.poc_screenshot_key, e,
        )
        raise HTTPException(500, "Evidence unavailable.")


@router.post("/{scan_id}/cancel", response_model=ScanOut)
async def cancel_scan(
    scan_id: UUID,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> ScanOut:
    scan = await scan_service.get_user_scan(db, user.id, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    if scan.status not in (ScanStatus.QUEUED, ScanStatus.RUNNING):
        raise HTTPException(
            400, f"Cannot cancel a scan in status '{scan.status.value}'.",
        )
    try:
        from rq.command import send_stop_job_command
        from rq.job import Job
        from cloud.services.queue_service import _redis  # noqa
        conn = _redis()
        job = Job.fetch(f"scan-{scan.id}", connection=conn)
        if job.is_started:
            # job.cancel() does not stop a running job; it would keep
            # holding its queue worker until it finishes on its own.
            send_stop_job_command(conn, job.id)
        else:
            job.cancel()
    except Exception as e:
        logger.debug("RQ cancel failed: %s", e)
    scan = await scan_service.mark_cancelled(db, scan)
    await log_action(
        db, actor_user_id=user.id, action="scan.cancelled",
        target_type="scan", target_id=str(scan.id),
    )
    await db.commit()
    return ScanOut.model_validate(scan)


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scan(
    scan_id: UUID,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> None:
    scan = await scan_service.get_user_scan(db, user.id, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    if scan.status == ScanStatus.RUNNING:
        raise HTTPException(400, "Cannot delete a running scan.")
    if scan.source_ref and scan.source_type.value == "upload":
        storage_service.delete_object(scan.source_ref)
    await db.delete(scan)
    await log_action(
        db, actor_user_id=user.id, action="scan.deleted",
        target_type="scan", target_id=str(scan_id),
    )
    await db.commit()


@router.get("/{scan_id}/report")
async def download_report(
    scan_id: UUID,
    format: str = "pdf",
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
):
    fmt = format.lower().strip()
    if fmt not in _VALID_REPORT_FORMATS:
        raise HTTPException(
            400,
            f"Format must be one of: {', '.join(_VALID_REPORT_FORMATS)}.",
        )

    scan = await scan_service.get_user_scan(db, user.id, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")

    if fmt == "sbom":
        from shared.sbom import build_cyclonedx, components_from_findings
        if getattr(scan, "report_sbom_key", None):
            try:
                from cloud.settings import get_settings
                data = storage_service.download_bytes(
                    scan.report_sbom_key, bucket=get_settings().s3_bucket_reports)
                return StreamingResponse(BytesIO(data),
                    media_type="application/vnd.cyclonedx+json",
                    headers={"Content-Disposition":
                        f'attachment; filename="scan-{scan.id}.cdx.json"'})
            except Exception:
                logger.exception("Stored SBOM download failed; regenerating")
        finding_rows = list((await db.execute(
            select(FindingModel).where(FindingModel.scan_id == scan.id)
        )).scalars().all())
        bom = build_cyclonedx(components_from_findings(finding_rows),
            finding_rows, name=str(scan.repo_name or scan.id),
            serial=str(scan.id), full_inventory=False)
        return StreamingResponse(
            BytesIO(json.dumps(bom, indent=2).encode("utf-8")),
            media_type="application/vnd.cyclonedx+json",
            headers={"Content-Disposition":
                f'attachment; filename="scan-{scan.id}.cdx.json"'})

    key_map = {
        "pdf": scan.report_pdf_key or scan.report_sast_pdf_key or scan.report_dast_pdf_key,
        "json": scan.report_json_key or scan.report_sast_json_key or scan.report_dast_json_key,
        "sarif": scan.report_sarif_key,
        "combined-pdf": scan.report_pdf_key,
        "combined-json": scan.report_json_key,
        "correlated-pdf": scan.report_correlated_pdf_key,
        "sast-pdf": scan.report_sast_pdf_key or scan.report_pdf_key,
        "dast-pdf": scan.report_dast_pdf_key,
        "sast-json": scan.report_sast_json_key or scan.report_json_key,
        "dast-json": scan.report_dast_json_key,
    }
    key = key_map.get(fmt)

    if not key:
        raise HTTPException(
            404, f"No {fmt.upper()} report available for this scan.",
        )

    from cloud.settings import get_settings
    try:
        data = storage_service.download_bytes(
            key, bucket=get_settings().s3_bucket_reports,
        )
    except Exception as e:
        logger.exception("Report download failed (key=%s): %s", key, e)
        raise HTTPException(500, "Report unavailable.")

    if fmt == "sarif":
        content_type = "application/sarif+json"
        filename = f"scan-{scan.id}.sarif"
    elif fmt.endswith("json"):
        content_type = "application/json"
        suffix = ""
        if fmt == "combined-json":
            suffix = "-combined"
        elif fmt == "sast-json":
            suffix = "-sast"
        elif fmt == "dast-json":
            suffix = "-dast"
        filename = f"scan-{scan.id}{suffix}.json"
    else:
        content_type = "application/pdf"
        suffix_map = {
            "pdf": "",
            "combined-pdf": "-combined",
            "correlated-pdf": "-correlations",
            "sast-pdf": "-sast",
            "dast-pdf": "-dast",
        }
        suffix = suffix_map.get(fmt, "")
        filename = f"scan-{scan.id}{suffix}.pdf"

    return StreamingResponse(
        BytesIO(data), media_type=content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


# ----------------------------------------------------------------
# Scan feedback
# ----------------------------------------------------------------
from cloud.schemas.scan import ScanFeedbackIn, ScanFeedbackOut
from cloud.db.models.scan_feedback import ScanFeedback


@router.post(
    "/{scan_id}/feedback",
    response_model=ScanFeedbackOut,
    status_code=status.HTTP_201_CREATED,
)
async def submit_scan_feedback(
    scan_id: UUID,
    payload: ScanFeedbackIn,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
):
    """Submit a rating and optional comment for a completed scan.

    One submission per scan. The scan must belong to the caller.
    """
    scan = await scan_service.get_user_scan(db, user.id, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")

    existing = (
        await db.execute(
            select(ScanFeedback).where(ScanFeedback.scan_id == scan_id)
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            409, "Feedback has already been submitted for this scan.",
        )

    fb = ScanFeedback(
        scan_id=scan_id,
        user_id=user.id,
        rating=payload.rating,
        comment=payload.comment.strip(),
    )
    db.add(fb)
    await db.commit()
    await db.refresh(fb)
    return ScanFeedbackOut.model_validate(fb)


@router.get("/{scan_id}/feedback", response_model=ScanFeedbackOut | None)
async def get_scan_feedback(
    scan_id: UUID,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
):
    """Return the caller's own feedback for a scan, or null."""
    scan = await scan_service.get_user_scan(db, user.id, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")

    fb = (
        await db.execute(
            select(ScanFeedback).where(ScanFeedback.scan_id == scan_id)
        )
    ).scalar_one_or_none()
    return ScanFeedbackOut.model_validate(fb) if fb else None

async def _resolve_org_id(db, user: User, org_id: Optional[UUID]) -> Optional[UUID]:
    """Validate that the user belongs to the target organisation."""
    if org_id is None:
        return None
    from sqlalchemy import select
    membership = (await db.execute(
        select(Membership).where(
            Membership.org_id == org_id, Membership.user_id == user.id,
        )
    )).scalar_one_or_none()
    if membership is None and not user.is_admin:
        raise HTTPException(403, "You are not a member of this organisation.")
    return org_id

