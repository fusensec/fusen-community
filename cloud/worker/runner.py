"""Scan executor with path cleanup, finding_id back-write, and correlation.

One behavioral change in this revision: ``_build_summary_dict`` now
persists the detected tech stack and WAF state into the scan's
``summary`` JSONB column. In prior versions the stack was detected,
rendered into the PDF, and then discarded — so the admin UI,
analytics, and any future stack-aware triage could not see what
the scanner had found.

Everything else — finding persistence,
report upload, correlation, and cleanup — is unchanged.
"""
from __future__ import annotations

import asyncio
import logging
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.db.enums import ScanStatus, ScanType, SourceType
from cloud.db.models.finding import Finding as FindingModel
from cloud.db.models.scan import Scan
from cloud.db.session import get_session_factory, init_engine
from cloud.services.queue_service import record_duration
from cloud.services import report_service, storage_service
from cloud.worker import scanner_runner
from cloud.worker.extract import ExtractError, extract_archive
from cloud.worker.progress import DbProgressReporter, set_progress
from core.exceptions import TargetUnreachable
from shared.cwe_references import references_for_cwes
from shared.severity import reconcile_severity
from shared.rescan_matching import finding_key as _finding_key, match_rescan as _match_rescan

logger = logging.getLogger(__name__)


def _upload_poc_screenshot(
    scan_id: str, finding_id: str, b64_data: str,
) -> str | None:
    """Upload a PoC screenshot (PNG) to report storage; return its key."""
    if not b64_data:
        return None
    try:
        import base64
        import io
        from cloud.settings import get_settings

        raw = base64.b64decode(b64_data, validate=False)
        if not raw or len(raw) < 3000:
            return None
        if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
            return None

        key = f"scans/{scan_id}/poc/{finding_id}.png"
        storage_service.upload_fileobj(
            io.BytesIO(raw), key,
            bucket=get_settings().s3_bucket_reports,
            content_type="image/png",
        )
        logger.debug(
            "PoC screenshot uploaded: %s (%d bytes)",
            key, len(raw),
        )
        return key
    except Exception as e:
        logger.debug("PoC screenshot upload failed: %s", e)
        return None


async def _progress(factory, scan_id, stage, current, total=100, msg=""):
    async with factory() as db:
        await set_progress(db, scan_id, stage, current, total, msg)
        await db.commit()


def _strip_worker_prefix(path, work: Path):
    """Return a finding path relative to the worker's extracted source.

    Findings may contain the absolute temp working directory; strip it
    so stored/displayed paths are portable across workers and scans.
    """
    if not path:
        return path
    p = str(path).replace("\\", "/")
    src_root = (work / "src").as_posix()
    if p.startswith(src_root + "/"):
        return p[len(src_root) + 1:]
    if p == src_root:
        return ""
    marker = "/src/"
    idx = p.find(marker)
    if idx >= 0 and "/tmp/scan-" in p[:idx]:
        return p[idx + 1:]
    return p


async def execute_scan(scan_id: str) -> None:
    init_engine()
    factory = get_session_factory()
    loop = asyncio.get_running_loop()

    async with factory() as db:
        scan = await _get_scan(db, scan_id)
        if scan is None:
            logger.error("Scan %s not found", scan_id)
            return
        result = await db.execute(
            update(Scan)
            .where(Scan.id == scan.id, Scan.status == ScanStatus.QUEUED)
            .values(
                status=ScanStatus.RUNNING,
                started_at=datetime.now(timezone.utc),
                worker_id="worker-1",
            )
        )
        if result.rowcount == 0:
            logger.info("Scan %s not QUEUED; aborting.", scan_id)
            await db.commit()
            return
        await set_progress(db, scan.id, "Starting", 0, 100, "")
        await db.commit()
        scan = await _get_scan(db, scan_id)

    work = Path(tempfile.mkdtemp(prefix=f"scan-{scan_id}-"))
    summary = None
    error_msg = ""

    progress_reporter = DbProgressReporter(loop, factory, scan.id)
    try:
        summary = await _run(scan, work, progress_reporter)
        if summary is not None:
            for f in (summary.findings or []):
                f.file_path = _strip_worker_prefix(f.file_path, work)
    except TargetUnreachable as e:
        error_msg = str(e)
        logger.warning(
            "Target unreachable for scan %s: %s", scan_id, error_msg,
        )
    except ExtractError as e:
        error_msg = f"Archive extraction failed: {e}"
        logger.exception(error_msg)
    except Exception as e:
        error_msg = f"Scan failed: {e}"
        logger.exception(error_msg)

    async with factory() as db:
        scan = await _get_scan(db, scan_id)
        if scan is None:
            _cleanup(work)
            return
        finished = datetime.now(timezone.utc)

        if error_msg:
            result = await db.execute(
                update(Scan)
                .where(Scan.id == scan.id, Scan.status == ScanStatus.RUNNING)
                .values(
                    status=ScanStatus.FAILED,
                    finished_at=finished,
                    error_message=error_msg[:2000],
                )
            )

            await set_progress(db, scan.id, "Failed", 0, 100, error_msg)
            await db.commit()

            try:
                from cloud.services.notification_service import (
                    notify_scan_failed,
                )
                from cloud.db.models.user import User as UserModel
                owner = (
                    await db.execute(
                        select(UserModel).where(
                            UserModel.id == scan.user_id
                        )
                    )
                ).scalar_one_or_none()
                await notify_scan_failed(
                    scan_id=str(scan.id),
                    scan_type=scan.type.value,
                    user_email=owner.email if owner else "",
                    error_message=error_msg,
                )
            except Exception as e:
                logger.warning(
                    "Failure notification dispatch failed: %s", e,
                )

            _cleanup(work)
            return

        await _persist_findings(db, scan, summary, work)
        await _reconcile_with_previous(db, scan, summary)
        await db.commit()

    # Correlation pairs SAST/SCA/secrets findings with DAST findings;
    # single-engine scans (including DAST-only and SAST-only) cannot
    # produce a match, so skip the stage and its extra LLM health check.
    if summary is not None and scan.type == ScanType.COMBINED:
        await _progress(factory, scan.id, "Correlating", 92, 100, "")
        try:
            from cloud.services.correlation_service import CorrelationService
            async with factory() as db:
                svc = CorrelationService(llm_client=_get_llm())
                cr = await svc.correlate_scan(db, scan.id)
                logger.info("Correlation result: %s", cr.summary())
        except Exception as e:
            logger.exception("Correlation failed: %s", e)

        # The worker used to look for correlations_<id>.pdf on disk even
        # though nothing ever wrote it, so report_correlated_pdf_key was
        # always NULL. Generate it here from the persisted correlation rows.
        if summary is not None:
            try:
                from cloud.db.models.correlation import Correlation
                from cloud.services.correlation_report import (
                    generate_correlated_pdf,
                )

                async with factory() as db:
                    corr_rows = (
                        await db.execute(
                            select(Correlation).where(
                                Correlation.scan_id == scan.id,
                            )
                        )
                    ).scalars().all()
                    if corr_rows:
                        finding_rows = (
                            await db.execute(
                                select(FindingModel).where(
                                    FindingModel.scan_id == scan.id,
                                )
                            )
                        ).scalars().all()
                        findings_by_id = {
                            str(f.id): {
                                "rule_id": f.rule_id or "",
                                "severity": f.severity or "UNKNOWN",
                                "category": f.category or "",
                                "description": f.description or "",
                                "evidence": f.evidence or "",
                                "mitigation": f.mitigation or "",
                                "url": f.url or "",
                                "file_path": f.file_path or "",
                                "cwe": list(f.cwe or []),
                            }
                            for f in finding_rows
                        }
                        payload = [
                            {
                                "primary_finding_id": str(
                                    c.primary_finding_id
                                ),
                                "secondary_finding_id": str(
                                    c.secondary_finding_id
                                ),
                                "combined_title": c.combined_title or "",
                                "combined_severity": (
                                    c.combined_severity or "UNKNOWN"
                                ),
                                "combined_description": (
                                    c.combined_description or ""
                                ),
                                "combined_mitigation": (
                                    c.combined_mitigation or ""
                                ),
                                "confidence_score": c.confidence_score,
                                "match_signals": list(
                                    c.match_signals or []
                                ),
                            }
                            for c in corr_rows
                        ]
                        summary.correlations = payload
                        out_pdf = (
                            work
                            / f"correlations_{str(scan.id)[:8]}.pdf"
                        )
                        generate_correlated_pdf(
                            str(scan.id), payload, findings_by_id,
                            str(out_pdf),
                            target=getattr(summary, "target", "") or "",
                        )
            except Exception as e:
                logger.exception(
                    "Correlated PDF generation failed: %s", e,
                )

    async with factory() as db:
        scan = await _get_scan(db, scan_id)
        if scan is None:
            _cleanup(work)
            return
        await _progress(factory, scan.id, "Uploading reports", 95, 100, "")
        await db.commit()

        pdf_key = json_key = corr_key = sarif_key = sbom_key = None
        sast_pdf_key = dast_pdf_key = None
        sast_json_key = dast_json_key = None

        if summary is not None:
            reports_dir = work / "reports"
            all_pdfs = (
                sorted(reports_dir.rglob("*.pdf"))
                if reports_dir.exists() else []
            )
            all_jsons = (
                sorted(reports_dir.rglob("*.json"))
                if reports_dir.exists() else []
            )
            # Both engines write a .sarif next to their PDF/JSON when
            # report.write_sarif is enabled (the cloud default).
            all_sarifs = (
                sorted(reports_dir.rglob("*.sarif"))
                if reports_dir.exists() else []
            )

            sast_pdf = next(
                (p for p in all_pdfs
                 if "sast" in p.name.lower()
                 and "combined" not in p.name.lower()),
                None,
            )
            dast_pdf = next(
                (p for p in all_pdfs
                 if "dast" in p.name.lower()
                 and "combined" not in p.name.lower()),
                None,
            )
            # Image scans write report-image.pdf / .json / .sarif.
            image_pdf = next(
                (p for p in all_pdfs
                 if p.name.startswith("report-image")),
                None,
            )
            image_json = next(
                (p for p in all_jsons
                 if p.name.startswith("report-image")),
                None,
            )
            sast_json = next(
                (p for p in all_jsons
                 if "sast" in p.name.lower()
                 and "sbom" not in p.name.lower()
                 and "cdx" not in p.name.lower()),
                None,
            )
            dast_json = next(
                (p for p in all_jsons
                 if "dast" in p.name.lower()
                 and "sbom" not in p.name.lower()
                 and "cdx" not in p.name.lower()),
                None,
            )

            corr_pdf = work / f"correlations_{str(scan.id)[:8]}.pdf"

            if sast_pdf is not None:
                sast_pdf_key = report_service.upload_report(
                    sast_pdf,
                    f"reports/{scan.id}/report-sast.pdf",
                )
            if dast_pdf is not None:
                dast_pdf_key = report_service.upload_report(
                    dast_pdf,
                    f"reports/{scan.id}/report-dast.pdf",
                )
            if sast_json is not None:
                sast_json_key = report_service.upload_report(
                    sast_json,
                    f"reports/{scan.id}/report-sast.json",
                )
            if dast_json is not None:
                dast_json_key = report_service.upload_report(
                    dast_json,
                    f"reports/{scan.id}/report-dast.json",
                )
            if all_sarifs:
                sarif_key = report_service.upload_report(
                    all_sarifs[0],
                    f"reports/{scan.id}/report.sarif",
                )

            if image_pdf is not None:
                pdf_key = report_service.upload_report(
                    image_pdf,
                    f"reports/{scan.id}/report-image.pdf",
                )
            if image_json is not None:
                json_key = report_service.upload_report(
                    image_json,
                    f"reports/{scan.id}/report-image.json",
                )

            pdf_key = dast_pdf_key or sast_pdf_key or pdf_key
            json_key = dast_json_key or sast_json_key or json_key
            # Fallback: any non-correlation/combined report file
            # (renamed outputs) still becomes the primary report.
            if pdf_key is None:
                _any_pdf = next((p for p in all_pdfs if 'correlation' not in p.name.lower() and 'combined' not in p.name.lower()), None)
                if _any_pdf is not None:
                    pdf_key = report_service.upload_report(_any_pdf, f"reports/{scan.id}/report.pdf")
                    sast_pdf_key = sast_pdf_key or pdf_key
            if json_key is None:
                _any_json = next((p for p in all_jsons if 'sbom' not in p.name.lower() and 'cdx' not in p.name.lower() and 'combined' not in p.name.lower()), None)
                if _any_json is not None:
                    json_key = report_service.upload_report(_any_json, f"reports/{scan.id}/report.json")
                    sast_json_key = sast_json_key or json_key

            # Combined scans: single Combined report is primary.
            if scan.type == ScanType.COMBINED:
                try:
                    from shared.combined_report import (
                        write_combined_reports,
                    )
                    written = write_combined_reports(
                        summary, reports_dir)
                    if "pdf" in written:
                        pdf_key = report_service.upload_report(
                            written["pdf"],
                            f"reports/{scan.id}/combined_report.pdf",
                        )
                    if "json" in written:
                        json_key = report_service.upload_report(
                            written["json"],
                            f"reports/{scan.id}/combined_report.json",
                        )
                    if "sarif" in written:
                        sarif_key = report_service.upload_report(
                            written["sarif"],
                            f"reports/{scan.id}/combined_report.sarif",
                        )
                except Exception as e:
                    logger.exception(
                        "Combined report generation failed: %s", e)

            _comps = list(getattr(summary, "sbom_components", []) or [])
            if _comps:
                try:
                    from shared.sbom import write_sbom
                    _sbom_path = work / "sbom.cdx.json"
                    write_sbom(_sbom_path, _comps, summary.findings,
                               name=str(scan.repo_name or scan.id), serial=str(scan.id))
                    sbom_key = report_service.upload_report(
                        _sbom_path, f"reports/{scan.id}/sbom.cdx.json")
                except Exception:
                    logger.exception("SBOM generation failed")
            if corr_pdf.exists():
                corr_key = report_service.upload_report(
                    corr_pdf, f"reports/{scan.id}/correlations.pdf",
                )

        finished = datetime.now(timezone.utc)
        duration = (
            (finished - scan.started_at).total_seconds()
            if scan.started_at else 0.0
        )
        result = await db.execute(
            update(Scan)
            .where(Scan.id == scan.id, Scan.status == ScanStatus.RUNNING)
            .values(
                status=ScanStatus.COMPLETED,
                finished_at=finished,
                duration_seconds=duration,
                summary=_build_summary_dict(summary),
                warnings=(summary.warnings if summary else [])[:50],
                threshold_hit=bool(getattr(summary, "threshold_hit", False)),
                report_pdf_key=pdf_key,
                report_json_key=json_key,
                report_sarif_key=sarif_key,
                report_sbom_key=sbom_key,
                report_correlated_pdf_key=corr_key,
                report_sast_pdf_key=sast_pdf_key,
                report_dast_pdf_key=dast_pdf_key,
                report_sast_json_key=sast_json_key,
                report_dast_json_key=dast_json_key,
            )
        )
        if result.rowcount == 0:
            logger.info("Scan %s cancelled during execution.", scan_id)
            await db.rollback()
        else:
            await set_progress(db, scan.id, "Completed", 100, 100, "")
            await db.commit()
            record_duration(scan.type.value, duration)
            logger.info(
                "Scan %s completed in %.1fs with %d findings",
                scan_id, duration,
                len(summary.findings) if summary else 0,
            )

    _cleanup(work)


async def _run(scan: Scan, work: Path, progress_cb=None):
    if scan.source_type == SourceType.UPLOAD:
        return await _run_upload(scan, work, progress_cb)
    elif scan.source_type == SourceType.URL:
        return await _run_url(scan, work, progress_cb)
    raise RuntimeError(f"Unknown source_type: {scan.source_type}")


async def _run_upload(scan: Scan, work: Path, progress_cb=None):
    original_name = "source.zip"
    meta = scan.source_meta or {}
    if isinstance(meta, dict) and meta.get("filename"):
        original_name = str(meta["filename"])
    original_name = original_name.replace("\\", "/").split("/")[-1] or "source.zip"

    archive_path = work / original_name
    ref = scan.source_ref or ""
    if ref.startswith("/") and Path(ref).is_file():
        data = Path(ref).read_bytes()
    else:
        data = storage_service.download_bytes(ref)
    archive_path.write_bytes(data)

    extracted = work / "src"
    extract_archive(archive_path, extracted)

    reports = work / "reports"
    reports.mkdir(exist_ok=True)

    url = (meta or {}).get("url") if isinstance(meta, dict) else None
    scan_id_str = str(scan.id)

    if scan.type == ScanType.COMBINED and url:
        return await scanner_runner.run_combined(
            extracted, url, reports,
            progress_cb=progress_cb,
            display_name=original_name,
            scan_id=scan_id_str,
            scan_config=scan.scan_config,
        )
    if scan.type == ScanType.IAC:
        return await scanner_runner.run_iac(
            extracted, reports,
            progress_cb=progress_cb,
            display_name=original_name,
        )
    if scan.type in (
        ScanType.SAST, ScanType.SCA, ScanType.SECRETS, ScanType.COMBINED,
    ):
        only = None
        if scan.type == ScanType.SCA:
            only = "sca"
        elif scan.type == ScanType.SECRETS:
            only = "secrets"
        return await scanner_runner.run_sast(
            extracted, reports,
            progress_cb=progress_cb,
            display_name=original_name,
            only=only,
        )
    raise RuntimeError(f"Unsupported scan type: {scan.type}")


async def _run_url(scan: Scan, work: Path, progress_cb=None):
    url = scan.source_ref
    if not url:
        urls = (scan.source_meta or {}).get("urls") or []
        if urls:
            url = urls[0]
    if not url:
        raise RuntimeError("No URL provided for DAST scan.")
    reports = work / "reports"
    reports.mkdir(exist_ok=True)

    scan_id_str = str(scan.id)

    if scan.type == ScanType.IMAGE:
        return await scanner_runner.run_image(
            url, reports, progress_cb=progress_cb,
            scan_id=scan_id_str, scan_config=scan.scan_config,
        )
    if scan.type == ScanType.DAST:
        return await scanner_runner.run_dast(
            url, reports,
            progress_cb=progress_cb,
            scan_id=scan_id_str,
            scan_config=scan.scan_config,
        )
    if scan.type == ScanType.COMBINED:
        return await scanner_runner.run_dast(
            url, reports,
            progress_cb=progress_cb,
            scan_id=scan_id_str,
            scan_config=scan.scan_config,
        )
    raise RuntimeError(f"Unsupported scan type for URL: {scan.type}")


async def _get_scan(db: AsyncSession, scan_id: str) -> Scan | None:
    try:
        uid = UUID(scan_id)
    except Exception:
        return None
    return (await db.execute(select(Scan).where(Scan.id == uid))).scalar_one_or_none()


async def _reconcile_with_previous(db, scan, summary) -> tuple[int, int]:
    """Auto-resolve fixed findings; reuse rows for persisting ones.

    Persisting findings must appear ONCE in the vulnerabilities list:
    the previous OPEN row is moved to the current scan and refreshed
    from the current row, and the duplicate current row is deleted.
    """
    from datetime import datetime, timezone

    if not getattr(scan, "repo_name", None):
        return 0, 0
    prev = (await db.execute(
        select(Scan)
        .where(
            Scan.repo_name == scan.repo_name,
            Scan.id != scan.id,
            Scan.user_id == scan.user_id,
            Scan.status == ScanStatus.COMPLETED,
        )
        .order_by(Scan.created_at.desc())
        .limit(1)
    )).scalar_one_or_none()
    if prev is None:
        return 0, 0

    current_rows = list((await db.execute(
        select(FindingModel).where(FindingModel.scan_id == scan.id)
    )).scalars().all())
    previous_rows = list((await db.execute(
        select(FindingModel).where(
            FindingModel.scan_id == prev.id,
            FindingModel.status == "OPEN",
        )
    )).scalars().all())

    from shared.rescan_matching import plan_rescan
    plan = plan_rescan(current_rows, previous_rows)

    for old, cur in plan["persisting"]:
        # Refresh the reused row from the current scan's finding.
        for field in (
            "source", "rule_id", "category", "file_path", "start_line",
            "end_line", "url", "field_name", "severity", "confidence",
            "confidence_score", "cvss_score", "cwe", "owasp",
            "description", "evidence", "evidence_type", "payload",
            "code_snippet", "impact", "mitigation", "code_patch",
            "references", "verdict", "reasoning", "affected_urls",
            "occurrences", "exploitation_steps", "related_rule_ids",
            "poc_screenshot_key",
        ):
            if hasattr(old, field) and hasattr(cur, field):
                setattr(old, field, getattr(cur, field))
        old.scan_id = scan.id
        old.status = "OPEN"
        old.resolved_at = None
        old.resolution_note = ""
        await db.delete(cur)

    for f in plan["fixed"]:
        f.status = "RESOLVED"
        f.resolved_at = datetime.now(timezone.utc)
        f.resolution_note = f"Fixed in scan {scan.id}"
        f.accept_reason = ""
        f.accepted_until = None
        f.accepted_by = None

    new_count = len(plan["new"])
    fixed_count = len(plan["fixed"])
    if summary is not None:
        summary.new_findings = new_count
        summary.fixed_findings = fixed_count
        summary.previous_scan_id = str(prev.id)
    await db.flush()
    return new_count, fixed_count


def _build_summary_dict(summary) -> dict:
    """Serialize a ScanSummary into the JSONB ``summary`` column.

    Persists the detected tech stack and WAF state so the admin UI,
    analytics, and any downstream consumer can see what the scanner
    found. Prior versions dropped this information after the PDF
    was rendered.
    """
    if summary is None:
        return {}
    try:
        counts = dict(summary.severity_counts or {})
        vc = dict(summary.verdict_counts or {})
        sc = dict(summary.source_counts or {})
    except Exception:
        counts, vc, sc = {}, {}, {}
    return {
        "total_findings": getattr(summary, "total_findings", 0),
        "new_findings": getattr(summary, "new_findings", 0),
        "fixed_findings": getattr(summary, "fixed_findings", 0),
        "previous_scan_id": getattr(summary, "previous_scan_id", None),
        "severity_counts": counts,
        "verdict_counts": vc,
        "source_counts": sc,
        "pages_scanned": getattr(summary, "pages_scanned", 0),
        "files_scanned": getattr(summary, "files_scanned", 0),
        "threshold_hit": bool(getattr(summary, "threshold_hit", False)),
        "sbom_component_count": len(getattr(summary, "sbom_components", []) or []),
        # NEW — persist detected stack and WAF state
        "tech_stack_summary": getattr(summary, "tech_stack_summary", ""),
        "tech_stack_languages": list(getattr(summary, "tech_stack_languages", []) or []),
        "tech_stack_frameworks": list(getattr(summary, "tech_stack_frameworks", []) or []),
        "tech_stack_cms": getattr(summary, "tech_stack_cms", ""),
        "waf_probed": bool(getattr(summary, "waf_probed", False)),
        "waf_detected": bool(getattr(summary, "waf_detected", False)),
        "waf_name": getattr(summary, "waf_name", ""),
    }


async def _persist_findings(db, scan, summary, work):
    if summary is None:
        return
    findings = getattr(summary, "findings", []) or []
    for f in findings:
        clean_path = _strip_worker_prefix(f.file_path, work)
        reconciled = reconcile_severity(f)

        refs = list(f.references or [])
        for url in references_for_cwes(f.cwe):
            if url not in refs:
                refs.append(url)

        row = FindingModel(
            scan_id=scan.id,
            source=f.source or "",
            rule_id=f.rule_id or "",
            category=f.category or "",
            file_path=clean_path,
            start_line=f.start_line,
            end_line=f.end_line,
            url=f.url,
            field_name=f.field_name,
            severity=reconciled,
            confidence=f.confidence or "UNKNOWN",
            confidence_score=f.confidence_score,
            cvss_score=getattr(f, "cvss_score", None),
            cwe=list(f.cwe or []),
            owasp=list(f.owasp or []),
            description=f.description or "",
            evidence=f.evidence or "",
            evidence_type=f.evidence_type or "static",
            payload=f.payload,
            code_snippet=f.code_snippet,
            impact=f.impact or "",
            mitigation=f.mitigation or "",
            code_patch=f.code_patch or "",
            references=refs,
            verdict=f.verdict or "UNCERTAIN",
            reasoning=f.reasoning or "",
            affected_urls=list(f.affected_urls or []),
            occurrences=int(f.occurrences or 1),
            exploitation_steps=list(f.exploitation_steps or []),
            timing_baseline_ms=f.timing_baseline_ms,
            timing_payload_ms=f.timing_payload_ms,
            related_rule_ids=list(f.related_rule_ids or []),
            correlated=False,
        )
        db.add(row)
        await db.flush()

        if getattr(f, "poc_screenshot", None):
            key = _upload_poc_screenshot(
                scan_id=str(scan.id),
                finding_id=str(row.id),
                b64_data=f.poc_screenshot,
            )
            if key:
                row.poc_screenshot_key = key

        try:
            f.finding_id = str(row.id)
            f.severity = reconciled
        except Exception:
            pass
    await db.flush()


def _find_report(root: Path, suffix: str) -> Path | None:
    if not root.exists():
        logger.warning("_find_report: root %s does not exist", root)
        return None
    try:
        all_files = sorted(root.rglob("*"))
        rel = [str(p.relative_to(root)) for p in all_files]
        logger.info(
            "_find_report(%s, %r): %d entries: %s",
            root, suffix, len(rel), rel,
        )
    except Exception as e:
        logger.warning("_find_report: tree walk failed: %s", e)

    for p in sorted(root.rglob(f"*{suffix}")):
        if p.is_file():
            logger.info("_find_report: matched %s", p)
            return p
    logger.warning("_find_report: no *%s found in %s", suffix, root)
    return None


def _cleanup(work: Path) -> None:
    try:
        shutil.rmtree(work, ignore_errors=True)
    except Exception:
        pass


def _get_llm():
    """Build the correlation LLM client with config-file model names."""
    try:
        from cloud.settings import get_settings
        if not get_settings().llm_enabled:
            return None
        client = scanner_runner._build_client(
            scanner_runner._default_model_cfg()
        )
        ok, _ = client.health_check()
        return client if ok else None
    except Exception as e:
        logger.debug("LLM unavailable: %s", e)
        return Nonee