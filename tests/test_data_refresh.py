"""Tests for air-gap guards and data refresh wiring."""
from __future__ import annotations

import asyncio
import json
import os
import time
from types import SimpleNamespace

from dast.sca.retire_client import RetireClient


def test_airgap_config_is_parsed(tmp_path):
    from config.settings import load_dast_config
    cfg_file = tmp_path / "dast.yaml"
    cfg_file.write_text("profile: normal\nairgap: true\n")
    cfg = load_dast_config(cfg_file)
    assert cfg.airgap is True


def test_airgap_skips_data_refresh(monkeypatch):
    import cloud.worker.data_refresh as dr

    monkeypatch.setattr(
        dr, "get_settings",
        lambda: SimpleNamespace(airgap=True),
    )
    report = asyncio.run(dr.refresh_all())
    assert report["skipped"] is True
    assert report["reason"] == "airgap"


def test_refreshers_include_only_trivy():
    import cloud.worker.data_refresh as dr
    names = [name for name, _ in dr._REFRESHERS]
    assert names == ["trivy"]


def test_retire_offline_never_downloads(tmp_path, monkeypatch):
    db = tmp_path / "retire_db.json"
    db.write_text(json.dumps({"jquery": {"vulnerabilities": []}}))
    # Make the file stale.
    old = time.time() - 100 * 86400
    os.utime(db, (old, old))

    client = RetireClient(cache_path=str(db), ttl_hours=1.0, offline=True)

    def forbidden(*a, **kw):  # pragma: no cover - would fail the test
        raise AssertionError("offline RetireClient attempted a download")

    monkeypatch.setattr(client, "_download", forbidden)
    client._load()
    assert "jquery" in client._db
