"""Baseline fingerprinting for diff-based SAST scanning.

A baseline is a snapshot of every finding you have reviewed and
accepted. Pass ``--baseline path/to/baseline.json`` and the scanner
drops any finding that matches a fingerprint in the file. The
finding moves to ``ScanSummary.filtered_findings`` with
``filter_reason = "baseline"`` and is excluded from triage, the
threshold check, and the report's actionable section.

The fingerprint is stable across line shifts. It hashes the rule
ID, normalized file path, and normalized code snippet — not the
line number. A finding that moves because an import was added
does not become "new".
"""
from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from collections import Counter
from typing import List, Optional, Set, Union

from core.models import Finding, ScanSummary

logger = logging.getLogger(__name__)


def _normalize_file(path: str) -> str:
    p = (path or "").replace("\\", "/")
    for marker in ("/src/", "/workspace/"):
        idx = p.rfind(marker)
        if idx >= 0:
            return p[idx + len(marker):]
    return p.lstrip("/")


def _normalize_snippet(snippet: str) -> str:
    return " ".join((snippet or "").split())


def fingerprint(f: Finding) -> str:
    parts = [
        (f.rule_id or "").strip(),
        _normalize_file(f.file_path or ""),
        _normalize_snippet(f.code_snippet or f.evidence or ""),
    ]
    blob = "\x00".join(parts)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:24]


def load_baseline(path: Path) -> Counter:
    """Read fingerprint counts from a baseline file.

    Counts matter: if the baseline accepted one occurrence of a
    duplicated finding, a second identical finding is new.

    Accepts the JSON shape written by ``write_baseline`` or a SARIF
    file. Any other format logs a warning and returns an empty set.
    """
    if not path.exists():
        return Counter()

    raw = path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("Baseline %s is not valid JSON", path)
        return Counter()

    # Our own export format
    if isinstance(data, dict) and "findings" in data:
        out: Counter = Counter()
        for entry in data["findings"]:
            if not isinstance(entry, dict):
                continue
            f = Finding()
            for k, v in entry.items():
                if hasattr(f, k):
                    try:
                        setattr(f, k, v)
                    except Exception:
                        pass
            out[fingerprint(f)] += 1
        return out

    # SARIF
    if isinstance(data, dict) and "runs" in data:
        out = Counter()
        for run in data.get("runs", []):
            for result in run.get("results", []):
                pf = result.get("partialFingerprints") or {}
                fp = pf.get("primaryLocationLineHash")
                if fp:
                    out[fp] += 1
        return out

    return Counter()


def apply_baseline(
    findings: List[Finding],
    baseline: Union[Counter, Set[str]],
) -> tuple[List[Finding], List[Finding]]:
    if not baseline:
        return findings, []

    new: List[Finding] = []
    suppressed: List[Finding] = []

    # Multiset: each baseline occurrence suppresses at most one
    # finding, so an extra duplicate is reported as new.
    remaining = Counter(baseline)
    for f in findings:
        fp = fingerprint(f)
        if remaining[fp] > 0:
            remaining[fp] -= 1
            f.filter_reason = "baseline"
            suppressed.append(f)
        else:
            new.append(f)

    logger.info(
        "Baseline: %d new, %d suppressed",
        len(new), len(suppressed),
    )
    return new, suppressed


def write_baseline(summary: ScanSummary, path: Path) -> None:
    payload = {
        "version": 1,
        "generated": summary.scan_date,
        "target": summary.target,
        "findings": [f.to_dict() for f in summary.findings],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )