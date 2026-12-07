"""Verify the unified Finding model round-trips through JSON."""
import json

from core.models import Finding, ScanSummary
from core.enums import FindingSource, EvidenceType


def test_sast_finding_json_shape():
    f = Finding(
        source=FindingSource.SAST.value,
        rule_id="python.lang.security.audit.sql",
        file_path="src/db.py",
        start_line=42,
        severity="HIGH",
        cwe=["CWE-89"],
        owasp=["A03:2021"],
        evidence_type=EvidenceType.STATIC.value,
    )
    d = f.to_dict()
    assert d["source"] == "SAST"
    assert d["file_path"] == "src/db.py"
    assert d["cwe"] == ["CWE-89"]


def test_dast_finding_json_shape():
    f = Finding(
        source=FindingSource.DAST.value,
        rule_id="DAST:XSS-CONFIRMED",
        url="https://example.com/search",
        field_name="q",
        severity="CRITICAL",
        cwe=["CWE-79"],
        owasp=["A03:2021"],
        evidence_type=EvidenceType.VISUAL.value,
    )
    d = f.to_dict()
    assert d["url"] == "https://example.com/search"
    assert d["field_name"] == "q"


def test_summary_recompute_counts():
    s = ScanSummary(target="t")
    s.findings = [
        Finding(severity="HIGH", source="SAST"),
        Finding(severity="HIGH", source="DAST"),
        Finding(severity="LOW", source="SCA"),
    ]
    s.recompute_counts()
    assert s.total_findings == 3
    assert s.severity_counts["HIGH"] == 2
    assert s.source_counts["DAST"] == 1


def test_roundtrip_json():
    s = ScanSummary(target="t", findings=[Finding(severity="HIGH")])
    s.recompute_counts()
    payload = json.loads(s.to_json())
    assert payload["total_findings"] == 1