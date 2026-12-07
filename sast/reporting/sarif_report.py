"""SARIF 2.1.0 export for SAST findings.

Consumed directly by GitHub Advanced Security, GitLab SAST,
Azure DevOps, and the SonarQube community SARIF plugin. One file
per scan, one ``runs[0]`` document.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from core.models import Finding, ScanSummary


_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
    "UNKNOWN": "none",
}


def _package_version() -> str:
    """Return the installed package version, or a fallback.

    importlib.metadata reads the version from the installed
    distribution metadata. Falls back to a hardcoded value for
    dev installs (``pip install -e .`` without proper metadata)
    so the SARIF is still well-formed.
    """
    try:
        from importlib.metadata import version
        return version("securityscanner")
    except Exception:
        return "0.1.0"


def _fingerprint(f: Finding) -> str:
    from sast.baseline import fingerprint
    return fingerprint(f)


def _rule(rule_id: str, f: Finding) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": f.category or rule_id},
        "defaultConfiguration": {
            "level": _SARIF_LEVEL.get(
                (f.severity or "").upper(), "warning",
            ),
        },
    }
    if f.references:
        entry["helpUri"] = f.references[0]
    return entry


def _result(f: Finding, rule_index: int) -> Dict[str, Any]:
    level = _SARIF_LEVEL.get(
        (f.severity or "").upper(), "warning",
    )
    result: Dict[str, Any] = {
        "ruleId": f.rule_id or "unknown",
        "ruleIndex": rule_index,
        "level": level,
        "message": {"text": (f.description or "")[:2000]},
        "partialFingerprints": {
            "primaryLocationLineHash": _fingerprint(f),
        },
    }

    if f.file_path:
        region: Dict[str, Any] = {}
        if f.start_line:
            region["startLine"] = f.start_line
            if f.end_line and f.end_line != f.start_line:
                region["endLine"] = f.end_line
        physical: Dict[str, Any] = {
            "artifactLocation": {
                "uri": f.file_path.replace("\\", "/"),
            },
        }
        if region:
            physical["region"] = region
        result["locations"] = [{"physicalLocation": physical}]

    if f.cwe:
        result["taxa"] = [
            {"id": c, "toolComponent": {"name": "CWE"}}
            for c in f.cwe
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

    return {
        "$schema": (
            "https://raw.githubusercontent.com/oasis-tcs/"
            "sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
        ),
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "securityscanner",
                    # FIX: was "https://example.invalid/" — a
                    # guaranteed-broken link in the GitHub Security
                    # tab. Point at the public docs.
                    "informationUri": "https://fusensec.dev/docs/sast",
                    "version": _package_version(),
                    "rules": rules,
                },
            },
            "results": results,
        }],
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