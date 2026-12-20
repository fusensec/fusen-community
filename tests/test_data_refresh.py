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


def test_refreshers_include_retire():
    import cloud.worker.data_refresh as dr
    names = [name for name, _ in dr._REFRESHERS]
    assert names == ["trivy", "retire"]


def test_startup_refresh_due_logic(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone
    import cloud.worker.data_refresh as dr

    monkeypatch.setattr(dr, "STATE_PATH", tmp_path / "state.json")
    monkeypatch.delenv("SCANNER_DATA_REFRESH_ON_STARTUP", raising=False)
    now = datetime.now(timezone.utc)
    # Never refreshed -> due (fresh install).
    assert dr._startup_refresh_due(now) is True
    # Fresh successful refresh -> not due.
    dr._write_state({"at": now.isoformat(), "ok": True})
    assert dr._startup_refresh_due(now) is False
    # Successful but stale (>26h) -> due.
    dr._write_state(
        {"at": (now - timedelta(hours=30)).isoformat(), "ok": True})
    assert dr._startup_refresh_due(now) is True
    # Recently failed -> wait, no restart loop.
    dr._write_state(
        {"at": (now - timedelta(hours=1)).isoformat(), "ok": False})
    assert dr._startup_refresh_due(now) is False
    # Failed long ago -> retry.
    dr._write_state(
        {"at": (now - timedelta(hours=7)).isoformat(), "ok": False})
    assert dr._startup_refresh_due(now) is True
    # Opt-out wins over everything.
    monkeypatch.setenv("SCANNER_DATA_REFRESH_ON_STARTUP", "false")
    assert dr._startup_refresh_due(now) is False


def test_default_data_path_env_override_wins(tmp_path, monkeypatch):
    import cloud.worker.data_refresh as dr
    monkeypatch.setenv("FUSEN_TEST_PATH", str(tmp_path / "x"))
    assert dr._default_data_path(
        "FUSEN_TEST_PATH", "/app/data/x", tmp_path / "y"
    ) == tmp_path / "x"


def test_default_data_path_unwritable_docker_falls_back(tmp_path, monkeypatch):
    import cloud.worker.data_refresh as dr
    monkeypatch.delenv("FUSEN_TEST_PATH", raising=False)
    # /proc exists but is never writable.
    assert dr._default_data_path(
        "FUSEN_TEST_PATH", "/proc/fusen/x", tmp_path / "y"
    ) == tmp_path / "y"


def test_default_data_path_writable_docker_kept(tmp_path, monkeypatch):
    import cloud.worker.data_refresh as dr
    monkeypatch.delenv("FUSEN_TEST_PATH", raising=False)
    docker = tmp_path / "data" / "x"
    assert dr._default_data_path(
        "FUSEN_TEST_PATH", str(docker), tmp_path / "y"
    ) == docker
