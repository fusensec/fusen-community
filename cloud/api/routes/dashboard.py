"""Unified dashboard APIs: findings, repositories, risk scores, orgs."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.api.deps import current_user, db_session, require_admin
from cloud.db.enums import ScanStatus
from cloud.db.models.finding import Finding
from cloud.db.models.scan import Scan
from cloud.db.models.user import User
from cloud.db.models.org import Organization, Membership

from cloud.services.audit_service import log_action

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

_SEVERITY_WEIGHT = {
    "CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 1, "INFO": 0,
}
_VALID_STATUS = {"OPEN", "RESOLVED", "FALSE_POSITIVE"}


def _derived_repo(scan) -> str:
    """Repo label for a scan, including legacy scans without repo_name."""
    if getattr(scan, "repo_name", None):
        return scan.repo_name
    meta = getattr(scan, "source_meta", None) or {}
    for key in ("repo_name", "repository", "repo", "url", "filename"):
        value = meta.get(key)
        if isinstance(value, str) and value.strip():
            raw = value.strip()
            if key == "url":
                from urllib.parse import urlparse
                return (urlparse(raw).netloc or raw)[:512]
            if key == "filename":
                raw = raw.replace("\\", "/").split("/")[-1]
                for ext in (".zip", ".tar.gz", ".tgz", ".tar"):
                    if raw.lower().endswith(ext):
                        raw = raw[: -len(ext)]
                        break
            return raw[:512]
    return str(getattr(scan, "id", ""))


async def _ensure_user_org(db: AsyncSession, user: User) -> None:
    """Give a user a default organisation from their email domain."""
    from re import sub
    existing = list((await db.execute(
        select(Membership).where(Membership.user_id == user.id)
    )).scalars().all())
    if existing:
        return
    domain = (getattr(user, "email", "") or "personal").split("@")[-1].strip().lower()
    domain = domain or "personal"
    slug = sub(r"[^a-z0-9-]", "-", domain)[:100] or "personal"
    org = (await db.execute(
        select(Organization).where(Organization.slug == slug)
    )).scalar_one_or_none()
    if org is None:
        org = Organization(
            name=domain, slug=slug,
            owner_user_id=user.id, is_active=True,
        )
        db.add(org)
        await db.flush()
    db.add(Membership(org_id=org.id, user_id=user.id, role="owner"))
    await db.execute(
        update(Scan).where(
            Scan.user_id == user.id, Scan.org_id.is_(None),
        ).values(org_id=org.id)
    )
    await db.commit()


def _score(findings) -> int:
    total = 0
    for f in findings:
        if getattr(f, "status", "OPEN") != "OPEN":
            continue
        total += _SEVERITY_WEIGHT.get((f.severity or "").upper(), 0)
    return min(100, total)


async def _org_ids(db: AsyncSession, user: User) -> list[UUID]:
    rows = (await db.execute(
        select(Membership.org_id).where(Membership.user_id == user.id)
    )).scalars().all()
    return list(rows)


async def _scoped(db: AsyncSession, user: User):
    """Base query of scans the user may see."""
    q = select(Scan)
    if user.is_admin:
        return q
    orgs = await _org_ids(db, user)
    cond = [Scan.user_id == user.id]
    if orgs:
        cond.append(Scan.org_id.in_(orgs))
    return q.where(or_(*cond))


@router.get("/summary")
async def summary(
    org_id: Optional[UUID] = None,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
):
    scans = list((await db.execute(await _scoped(db, user))).scalars().all())
    if org_id is not None:
        scans = [s for s in scans if s.org_id == org_id]
    scan_ids = [s.id for s in scans]
    findings = []
    if scan_ids:
        findings = list((await db.execute(
            select(Finding).where(Finding.scan_id.in_(scan_ids))
        )).scalars().all())

    by_severity: dict[str, int] = {}
    by_status: dict[str, int] = {}
    by_source: dict[str, int] = {}
    for f in findings:
        sev = (f.severity or "UNKNOWN").upper()
        st = (f.status or "OPEN").upper()
        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_status[st] = by_status.get(st, 0) + 1
        src = (f.source or "UNKNOWN").upper()
        by_source[src] = by_source.get(src, 0) + 1

    # Per-organisation rollup (org name + risk score).
    org_rows = list((await db.execute(select(Organization))).scalars().all())
    org_scores = []
    allowed_orgs = None if user.is_admin else set(await _org_ids(db, user))
    scan_org = {
        str(s.id): str(s.org_id) for s in scans if s.org_id
    }
    for org in org_rows:
        if allowed_orgs is not None and str(org.id) not in allowed_orgs:
            continue
        group = [
            f for f in findings
            if scan_org.get(str(f.scan_id)) == str(org.id)
        ]
        org_scores.append({
            "org_id": str(org.id), "name": org.name, "slug": org.slug,
            "risk_score": _score(group), "open_findings":
            sum(1 for f in group if (f.status or "OPEN") == "OPEN"),
            "total_findings": len(group),
        })

    recent = list((await db.execute(
        (await _scoped(db, user)).order_by(Scan.created_at.desc()).limit(10)
    )).scalars().all())
    return {
        "total_scans": len(scan_ids),
        "total_findings": len(findings),
        "open_findings": sum(
            1 for f in findings if (f.status or "OPEN") == "OPEN"
        ),
        "risk_score": _score(findings),
        "by_severity": by_severity,
        "by_status": by_status,
        "by_source": by_source,
        "organizations": org_scores,
        "recent_scans": [
            {
                "id": str(s.id), "type": s.type.value if hasattr(s.type, "value") else str(s.type),
                "status": s.status.value if hasattr(s.status, "value") else str(s.status),
                "repo_name": s.repo_name, "created_at": s.created_at.isoformat() if s.created_at else None,
            }
            for s in recent
        ],
    }


@router.get("/findings")
async def list_findings(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    source: Optional[str] = None,
    repo: Optional[str] = None,
    org_id: Optional[UUID] = None,
    search: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
):
    await _ensure_user_org(db, user)
    scan_ids = [
        s.id for s in (await db.execute(await _scoped(db, user))).scalars().all()
    ]
    if not scan_ids:
        return {"items": [], "total": 0}
    scan_rows = list((await db.execute(
        select(Scan).where(Scan.id.in_(scan_ids))
    )).scalars().all())
    id_to_scan = {str(s.id): s for s in scan_rows}
    q = select(Finding).where(Finding.scan_id.in_(scan_ids))
    if severity:
        q = q.where(func.upper(Finding.severity) == severity.upper())
    if status:
        q = q.where(func.upper(Finding.status) == status.upper())
    if source:
        q = q.where(func.upper(Finding.source) == source.upper())
    if search:
        like = f"%{search}%"
        q = q.where(or_(
            Finding.rule_id.ilike(like),
            Finding.description.ilike(like),
            Finding.file_path.ilike(like),
            Finding.url.ilike(like),
        ))
    rows = list((await db.execute(q)).scalars().all())
    if repo:
        rows = [f for f in rows if repo.lower() in (
            _derived_repo(id_to_scan[str(f.scan_id)]) or ""
        ).lower()]
    if org_id:
        rows = [f for f in rows if id_to_scan[str(f.scan_id)].org_id == org_id]

    # Collapse duplicate OPEN rows for the same persisting
    # finding (pre-fix rescans inserted a new row each time);
    # keep the row from the newest scan.
    try:
        from shared.rescan_matching import finding_key as _fk
        _seen = {}
        _deduped = []
        for _f in sorted(rows, key=lambda x: str(
                id_to_scan[str(x.scan_id)].created_at or ''),
                reverse=True):
            if (_f.status or 'OPEN') == 'OPEN':
                _k = (_derived_repo(id_to_scan[str(_f.scan_id)]),
                      _fk(_f))
                if _k in _seen:
                    continue
                _seen[_k] = _f
            _deduped.append(_f)
        rows = _deduped
    except Exception:
        pass
    total = len(rows)
    items = []
    for f in rows[offset:offset + limit]:
        s = id_to_scan[str(f.scan_id)]
        items.append({
            "id": str(f.id), "scan_id": str(f.scan_id),
            "repo_name": _derived_repo(s),
            "org_id": str(s.org_id) if s.org_id else None,
            "scan_type": s.type.value if hasattr(s.type, "value") else str(s.type),
            "rule_id": f.rule_id, "source": f.source,
            "severity": f.severity, "status": f.status or "OPEN",
            "file_path": f.file_path, "url": f.url,
            "description": f.description, "mitigation": f.mitigation,
            "cwe": f.cwe, "created_at": s.created_at.isoformat() if s.created_at else None,
            "resolution_note": f.resolution_note,
        })
    return {"items": items, "total": total}


class StatusIn(BaseModel):
    status: str = Field(
        pattern="^(OPEN|RESOLVED|FALSE_POSITIVE|ACCEPTED)$",
    )
    note: str = Field(default="", max_length=2000)
    accepted_until: Optional[datetime] = None


@router.patch("/findings/{finding_id}/status")
async def set_finding_status(
    finding_id: UUID,
    payload: StatusIn,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
):
    finding = (await db.execute(
        select(Finding).where(Finding.id == finding_id)
    )).scalar_one_or_none()
    if finding is None:
        raise HTTPException(404, "Finding not found.")
    scan = (await db.execute(
        select(Scan).where(Scan.id == finding.scan_id)
    )).scalar_one_or_none()
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    allowed_orgs = set(await _org_ids(db, user))
    if not user.is_admin and scan.user_id != user.id and (
        not scan.org_id or scan.org_id not in allowed_orgs
    ):
        raise HTTPException(403, "Not allowed to change this finding.")
    finding.status = payload.status
    finding.resolution_note = payload.note[:2000]
    finding.accept_reason = payload.note[:2000] if payload.status == "ACCEPTED" else ""
    finding.accepted_until = (
        payload.accepted_until if payload.status == "ACCEPTED" else None
    )
    finding.accepted_by = user.id if payload.status == "ACCEPTED" else None
    if payload.status == "OPEN":
        finding.resolved_at = None
        finding.resolved_by = None
    else:
        finding.resolved_at = datetime.now(timezone.utc)
        finding.resolved_by = user.id
    await log_action(
        db, actor_user_id=user.id,
        action="finding.status_updated", target_type="finding",
        target_id=str(finding.id),
        details={"status": payload.status, "note": payload.note[:2000]},
    )
    await db.commit()
    return {"id": str(finding.id), "status": finding.status}


@router.get("/repositories")
async def repositories(
    org_id: Optional[UUID] = None,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
):
    scans = list((await db.execute(await _scoped(db, user))).scalars().all())
    if org_id is not None:
        scans = [s for s in scans if s.org_id == org_id]
    groups: dict[str, dict] = {}
    for s in scans:
        name = _derived_repo(s)
        groups.setdefault(name, {"name": name, "scans": [], "findings": []})
        groups[name]["scans"].append(s)
    if groups:
        scan_ids = [s.id for s in scans]
        for f in (await db.execute(
            select(Finding).where(Finding.scan_id.in_(scan_ids))
        )).scalars().all():
            s = next((x for x in scans if str(x.id) == str(f.scan_id)), None)
            if s:
                name = _derived_repo(s)
                groups[name]["findings"].append(f)
    out = []
    for name, g in groups.items():
        out.append({
            "name": name,
            "scan_count": len(g["scans"]),
            "last_scan_at": max(
                (s.created_at for s in g["scans"] if s.created_at),
                default=None,
            ).isoformat() if any(s.created_at for s in g["scans"]) else None,
            "open_findings": sum(
                1 for f in g["findings"] if (f.status or "OPEN") == "OPEN"
            ),
            "risk_score": _score(g["findings"]),
        })
    return sorted(out, key=lambda x: x["risk_score"], reverse=True)
