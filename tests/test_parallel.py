"""Bounded-concurrency helper tests."""
from __future__ import annotations

import asyncio

from dast.parallel import gather_limited


def test_gather_limited_respects_limit():
    active = 0
    peak = 0

    async def task():
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.02)
        active -= 1
        return True

    results = asyncio.run(gather_limited([task] * 12, limit=3))
    assert len(results) == 12
    assert all(r is True for r in results)
    assert peak <= 3
    assert peak > 1


def test_gather_limited_converts_exceptions():
    async def ok():
        return "ok"

    async def bad():
        raise RuntimeError("boom")

    results = asyncio.run(gather_limited([ok, bad, ok], limit=2))
    assert results[0] == "ok"
    assert results[1] is None
    assert results[2] == "ok"


def test_llm_triage_logs_percentages(caplog):
    import logging
    from config.settings import load_dast_config
    from core.models import Finding
    from dast.scanner import DastScanner

    class FakeLLM:
        def enrich_dast(self, **kwargs):
            return {"verdict": "TRUE_POSITIVE", "severity": "MEDIUM"}

        def exploitation_steps(self, **kwargs):
            return []

    class FakeProgress:
        def start(self, *a, **kw): pass
        def update(self, *a, **kw): pass
        def finish(self, *a, **kw): pass
        def banner(self, *a, **kw): pass

    scanner = DastScanner.__new__(DastScanner)
    scanner.config = load_dast_config("config/dastconfig.yaml")
    scanner.llm = FakeLLM()
    scanner.progress = FakeProgress()
    findings = [
        Finding(rule_id=f"TEST:{i}", category="Custom", severity="MEDIUM",
                evidence="evidence", description="desc", payload="p")
        for i in range(4)
    ]
    with caplog.at_level(logging.INFO):
        kept, dropped = scanner._enrich_findings(findings)
    assert len(kept) == 4 and dropped == []
    text = caplog.text
    assert "%" in text
    assert "LLM triage:" in text
    assert "LLM triage complete:" in text


def test_parallel_checks_config():
    from config.settings import load_dast_config
    cfg = load_dast_config("config/dastconfig.yaml")
    assert cfg.parallel_checks == 4
