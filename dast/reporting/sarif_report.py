"""SARIF 2.1.0 export for DAST findings.

Mirrors the SAST SARIF exporter but adapts the location model:

  * DAST findings have a ``url`` and ``field_name`` instead of a
    ``file_path`` and ``start_line``. The URL goes into
    ``artifactLocation.uri``; the field name goes into the result's
    ``properties``.
  * Proof-of-concept screenshots are recorded as SARIF attachments
    so a CI consumer can display the evidence inline.
  * Evidence type (visual, timing, static, oob) is preserved in
    ``properties.evidence_type`` so a reader can distinguish a
    confirmed exploit from a heuristic timing match.

OOB evidence
------------
Confirmed OOB findings carry ``oob_interactions``. The SARIF
result for such a finding includes:

  * ``properties.oob_poll_status`` — ``"confirmed"``,
    ``"no_callback"``, or ``"pending"``.
  * ``properties.oob_interactions`` — the array of interaction
    records (protocol, remote_address, timestamp, raw summary).

A CI consumer can filter on ``oob_poll_status == "confirmed"`` to
gate on definitive callback evidence, or on
``oob_poll_status == "pending"`` to warn without failing.

With OOB off, no finding carries OOB state; the exporter produces
byte-identical output to the pre-OOB version.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from core.models import Finding, ScanSummary
from shared.severity import cvss_for, reconcile_severity
from shared.verdict_policy import mode as policy_mode


_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
    "UNKNOWN": "none",
}

# Fallback used only when no CVSS score can be derived at all.
_SECURITY_SEVERITY_BY_SEV = {
    "CRITICAL": "9.8",
    "HIGH": "7.5",
    "MEDIUM": "5.5",
    "LOW": "3.0",
    "INFO": "0.0",
    "UNKNOWN": "0.0",
}


def _sev(f: Finding) -> str:
    return (reconcile_severity(f) or "UNKNOWN").upper()


def _security_severity(f: Finding) -> str:
    """GitHub's ``security-severity`` value (CVSS-like, 0.0-10.0).

    Uses the same estimate as the human report, so CI gating and the
    PDF never disagree.
    """
    value = cvss_for(f)
    try:
        return f"{float(value):.1f}"
    except (TypeError, ValueError):
        return _SECURITY_SEVERITY_BY_SEV.get(_sev(f), "0.0")


def _fingerprint(f: Finding) -> str:
    """Stable identity for a DAST finding.

    Hashes the rule ID, URL, field name, and payload. Two findings
    on the same URL/field with different payloads are different;
    the same finding re-discovered across scans is identical.
    """
    import hashlib

    parts = [
        (f.rule_id or "").strip(),
        (f.url or "").strip(),
        (f.field_name or "").strip(),
        (f.payload or "").strip(),
    ]
    blob = "\x00".join(parts)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:24]


def _rule(rule_id: str, f: Finding) -> Dict[str, Any]:
    severity = _sev(f)
    entry: Dict[str, Any] = {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": f.category or rule_id},
        "defaultConfiguration": {
            "level": _SARIF_LEVEL.get(severity, "warning"),
        },
        # ``security-severity`` is what GitHub code scanning uses to
        # rank alerts. Without it every rule is treated as medium.
        "properties": {
            "severity": severity,
            "security-severity": _security_severity(f),
        },
    }
    if f.references:
        entry["helpUri"] = f.references[0]
    return entry


def _result(f: Finding, rule_index: int) -> Dict[str, Any]:
    severity = _sev(f)
    original_severity = str(
        getattr(f, "_original_severity", None)
        or f.severity
        or "UNKNOWN"
    ).upper()
    level = _SARIF_LEVEL.get(severity, "warning")
    result: Dict[str, Any] = {
        "ruleId": f.rule_id or "unknown",
        "ruleIndex": rule_index,
        "level": level,
        "message": {"text": (f.description or "")[:2000]},
        "partialFingerprints": {
            "primaryLocationLineHash": _fingerprint(f),
        },
        "properties": {
            "evidence_type": f.evidence_type or "static",
            "confidence": f.confidence or "UNKNOWN",
            "confidence_score": f.confidence_score or 0,
            "verdict": f.verdict or "UNCERTAIN",
            "severity": severity,
            "original_severity": original_severity,
            "security-severity": _security_severity(f),
        },
    }

    cvss_value = cvss_for(f)
    try:
        result["properties"]["cvss_score"] = float(cvss_value)
    except (TypeError, ValueError):
        pass

    if getattr(f, "filter_reason", None):
        result["properties"]["filter_reason"] = f.filter_reason

    if f.url:
        physical: Dict[str, Any] = {
            "artifactLocation": {"uri": f.url},
        }
        result["locations"] = [{"physicalLocation": physical}]

    if f.field_name:
        result["properties"]["field_name"] = f.field_name

    if f.payload:
        result["properties"]["payload"] = f.payload[:500]

    if f.cwe:
        result["taxa"] = [
            {"id": c, "toolComponent": {"name": "CWE"}}
            for c in f.cwe
        ]

    if getattr(f, "poc_screenshot", None):
        result["properties"]["has_poc_screenshot"] = True

    # --- OOB evidence --------------------------------------------
    # Emitted only when the finding carries OOB state. With OOB
    # off, the whole branch is skipped and the finding produces
    # byte-identical output to the pre-OOB exporter.
    oob_status = getattr(f, "oob_poll_status", "") or ""
    oob_interactions = getattr(f, "oob_interactions", None) or []
    if oob_status or oob_interactions:
        result["properties"]["oob_poll_status"] = oob_status
        if oob_interactions:
            result["properties"]["oob_interactions"] = [
                {
                    "unique_id": str(i.get("unique_id") or ""),
                    "protocol": str(i.get("protocol") or ""),
                    "remote_address": str(
                        i.get("remote_address") or "",
                    ),
                    "timestamp": str(i.get("timestamp") or ""),
                    "raw": str(i.get("raw") or "")[:200],
                }
                for i in oob_interactions
            ]

    return result


def build_sarif(summary: ScanSummary) -> Dict[str, Any]:
    findings = list(summary.findings)

    seen: set = set()
    rule_ids: List[str] = []
    for f in findings:
        rid = f.rule_id or "unknown"
        if rid not in seen:
            seen.add(rid)
            rule_ids.append(rid)

    index = {rid: i for i, rid in enumerate(rule_ids)}
    first_by_id = {f.rule_id or "unknown": f for f in findings}
    rules = [_rule(rid, first_by_id[rid]) for rid in rule_ids]
    results = [
        _result(f, index[f.rule_id or "unknown"]) for f in findings
    ]

    run: Dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "securityscanner",
                # Points at the public DAST docs page. Without this,
                # GitHub Advanced Security renders a broken "docs"
                # link on every DAST rule.
                "informationUri": "https://fusensec.dev/docs/dast",
                "version": "0.1.0",
                "rules": rules,
            },
        },
        "results": results,
        "properties": {
            "waf_probed": bool(getattr(
                summary, "waf_probed", False,
            )),
            "waf_detected": bool(getattr(
                summary, "waf_detected", False,
            )),
            "waf_name": str(getattr(
                summary, "waf_name", "", 
            ) or ""),
            "result_policy": policy_mode(),
            "pages_scanned": int(
                getattr(summary, "pages_scanned", 0) or 0
            ),
            "authenticated": bool(
                getattr(summary, "authenticated", False)
            ),
            "filtered_findings": int(
                getattr(summary, "filtered_findings_count", 0) or 0
            ),
            "oob_poller_status": str(getattr(
                summary, "oob_poller_status", "",
            ) or ""),
        },
    }

    notifications: List[Dict[str, Any]] = []

    filtered_count = int(getattr(
        summary, "filtered_findings_count", 0,
    ) or 0)
    if filtered_count:
        notifications.append({
            "level": "note",
            "message": {
                "text": (
                    f"{filtered_count} finding(s) were filtered before "
                    f"publication (unconfirmed out-of-band probes, LLM "
                    f"false positives, or duplicates). The JSON export "
                    f"lists them under filtered_findings."
                ),
            },
        })

    oob_state = str(
        getattr(summary, "oob_poller_status", "") or ""
    ).lower()
    if oob_state in ("unavailable", "failed"):
        notifications.append({
            "level": "warning",
            "message": {
                "text": (
                    f"OOB collaborator {oob_state}: blind and "
                    f"out-of-band probes were not confirmed. Absence of "
                    f"blind findings does not mean the target is safe."
                ),
            },
        })

    if not bool(getattr(summary, "authenticated", False)):
        notifications.append({
            "level": "note",
            "message": {
                "text": (
                    "Scan was anonymous: no credentials were configured, "
                    "so login-protected pages were not crawled or tested."
                ),
            },
        })

    for warning in (summary.warnings or []):
        text = str(warning or "").strip()
        if not text:
            continue
        notifications.append({
            "level": "warning",
            "message": {"text": text[:500]},
        })

    run["invocations"] = [{
        "executionSuccessful": True,
        "exitCode": 0,
        "toolExecutionNotifications": notifications,
    }]

    attachments = []
    for i, f in enumerate(findings):
        if getattr(f, "poc_screenshot", None):
            attachments.append({
                "description": {
                    "text": (
                        f"Proof-of-concept screenshot for "
                        f"finding {i + 1}"
                    ),
                },
                "artifactLocation": {
                    "uri": f"scan-{summary.scan_date}-finding-{i + 1}.png",
                },
            })
    if attachments:
        run["attachments"] = attachments

    return {
        "$schema": (
            "https://raw.githubusercontent.com/oasis-tcs/"
            "sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
        ),
        "version": "2.1.0",
        "runs": [run],
    }


def write_sarif(
    summary: ScanSummary, output_path: str | Path,
) -> str:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            build_sarif(summary), indent=2, ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return str(path)