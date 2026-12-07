"""Verify the correlation stub merges summaries."""
from core.models import Finding, ScanSummary
from correlation.correlator import Correlator


def test_stub_merge():
    sast = ScanSummary(target="src", findings=[
        Finding(source="SAST", severity="HIGH"),
    ])
    sast.recompute_counts()
    dast = ScanSummary(target="http://x", findings=[
        Finding(source="DAST", severity="CRITICAL"),
    ])
    dast.recompute_counts()

    merged = Correlator().correlate(sast, dast)
    assert merged.scan_type == "COMBINED"
    assert merged.total_findings == 2
    assert all(not f.correlated for f in merged.findings)


def test_stub_handles_none():
    s = ScanSummary(target="x")
    s.recompute_counts()
    merged = Correlator().correlate(s, None)
    assert merged is s