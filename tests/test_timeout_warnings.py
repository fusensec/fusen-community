"""Timeout/coverage warnings must reach summary/GUI/report (source checks)."""
import pathlib
ROOT = pathlib.Path(__file__).resolve().parents[1]
def _read(rel): return (ROOT / rel).read_text(encoding="utf-8")
def test_crawler_records_limit_warnings():
    s = _read("dast/browser/crawler.py")
    assert "Crawl stopped at page limit" in s
    assert "Crawl stopped at time limit" in s
def test_scanner_propagates_and_llm_budget():
    s = _read("dast/scanner.py")
    assert "propagate crawler limits" in s
    assert "LLM triage time budget exhausted" in s
def test_reports_show_warnings():
    assert "Scan warnings (partial coverage" in _read(
        "dast/reporting/pdf_report.py")
