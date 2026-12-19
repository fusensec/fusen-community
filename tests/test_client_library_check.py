"""Regression tests for landing-page client-library SCA.

Bug: on businessonline.eand.ae the crawler yielded 0 pages
(pages_scanned=0, F5 WAF) while Wappalyzer still reported
jQuery/jQuery UI/Dojo/Font Awesome/Lightbox. ClientLibraryCheck
only ran inside the crawl loop, so no vulnerable-library finding
could ever be produced, and the fingerprinted versions were
display-only. These tests pin the fix: Wappalyzer candidates are
normalised and resolved through the same cascade, independent of
the crawl.
"""
from __future__ import annotations

import types

import pytest

from dast.sca.library_check import ClientLibraryCheck


def _config(**overrides):
    cfg = types.SimpleNamespace(
        client_library_enabled=True,
        client_library_scope="all",
        client_library_cache_dir="./.dast_sca_cache",
        client_library_cache_ttl_hours=6.0,
        client_library_trivy_enabled=False,
        client_library_retire_enabled=True,
        client_library_osv_enabled=False,
        client_library_nvd_enabled=False,
        airgap=True,
    )
    for key, value in overrides.items():
        setattr(cfg, key, value)
    return cfg


def test_candidates_from_wappalyzer_normalises_names():
    wapp = {
        "jQuery": {"versions": ["1.12.4"], "categories": []},
        "jQuery UI": {"versions": ["1.12.1"], "categories": []},
        "Font Awesome": {"versions": ["4.7.0"], "categories": []},
        "Dojo": {"versions": [], "categories": []},
        "Lightbox": {"versions": ["2.11.3"], "categories": []},
    }
    candidates = ClientLibraryCheck.candidates_from_wappalyzer(wapp)
    assert candidates[("jquery", "1.12.4")] == ""
    assert candidates[("jquery-ui", "1.12.1")] == ""
    assert candidates[("font-awesome", "4.7.0")] == ""
    assert candidates[("lightbox", "2.11.3")] == ""
    # No version -> no candidate (cannot match CVEs without one).
    assert not any(name == "dojo" for name, _ in candidates)


@pytest.mark.asyncio
async def test_check_candidates_resolves_via_retire(monkeypatch):
    check = ClientLibraryCheck(_config())

    class _FakeRetire:
        def query(self, library, version):
            assert (library, version) == ("jquery", "1.12.4")
            return [{
                "id": "CVE-2020-11022",
                "aliases": ["CVE-2020-11022"],
                "summary": "XSS in jQuery < 3.5.0",
            }]

    monkeypatch.setattr(check, "_get_retire", lambda: _FakeRetire())
    findings = await check.check_candidates(
        {("jquery", "1.12.4"): ""},
        "https://businessonline.eand.ae/",
    )
    assert len(findings) == 1
    assert findings[0].category == "Vulnerable Library"
    assert "CVE-2020-11022" in findings[0].evidence


@pytest.mark.asyncio
async def test_check_candidates_respects_disabled_flag():
    check = ClientLibraryCheck(
        _config(client_library_enabled=False),
    )
    findings = await check.check_candidates(
        {("jquery", "1.12.4"): ""},
        "https://example.test/",
    )
    assert findings == []
