"""Tests for air-gap guards, data refresh and Nuclei coverage flags."""
from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

from config.settings import load_dast_config
from dast.attack_taxonomy import build_taxonomy
from dast.tech_stack import TechStack
from dast.sca.retire_client import RetireClient


def test_airgap_config_is_parsed(tmp_path):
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


def test_refreshers_include_binary_and_vendor_payloads():
    import cloud.worker.data_refresh as dr
    names = [name for name, _ in dr._REFRESHERS]
    assert "nuclei_binary" in names
    assert "vendor_payloads" in names
    # The index must be rebuilt AFTER the vendor tree is swapped.
    assert names.index("vendor_payloads") < names.index("payload_index")


def test_vendor_payload_refresh_can_be_disabled(monkeypatch):
    import cloud.worker.data_refresh as dr
    monkeypatch.setattr(
        dr, "get_settings",
        lambda: SimpleNamespace(refresh_vendor_payloads=False),
    )
    ok, detail = asyncio.run(dr.refresh_vendor_payloads())
    assert ok is True
    assert "disabled" in detail


def test_nuclei_binary_downloader_uses_pinned_version(tmp_path, monkeypatch):
    import dast.exploit.download as dl
    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            import io, zipfile
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("nuclei", b"#!/bin/sh\necho nuclei")
            return buf.getvalue()

    def fake_urlopen(url, timeout=0):
        captured["url"] = url
        return FakeResponse()

    monkeypatch.setattr(dl, "urlopen", fake_urlopen)
    binary = dl.download_binary(tmp_path, version="3.11.1")
    assert binary.name == "nuclei"
    assert binary.stat().st_mode & 0o111
    assert "/v3.11.1/nuclei_3.11.1_linux_" in captured["url"]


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


def test_exploit_db_scan_runs_in_normal_profile():
    cfg = load_dast_config("config/dastconfig.yaml")
    taxonomy = build_taxonomy("normal")
    allowed, reason = taxonomy.should_run(
        "exploit-db-scan", TechStack(), cfg,
    )
    assert allowed is True, reason


def test_nuclei_template_dir_resolves_symlink(monkeypatch, tmp_path):
    import dast.exploit.runner as runner

    real = tmp_path / "real_templates"
    real.mkdir()
    (real / "dummy.yaml").write_text("id: dummy\n")
    link = tmp_path / "link_templates"
    try:
        link.symlink_to(real, target_is_directory=True)
    except (OSError, NotImplementedError):
        return
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", str(link))
    resolved = runner._resolve_template_dir()
    assert Path(resolved).resolve() == real.resolve()
    assert not Path(resolved).is_symlink()


def test_nuclei_uses_one_tags_flag(monkeypatch, tmp_path):
    """All plan tags must go into a single -tags argument."""
    import dast.exploit.runner as runner

    (tmp_path / "dummy.yaml").write_text("id: dummy\n")
    monkeypatch.setattr(
        runner, "_resolve_template_dir", lambda: str(tmp_path),
    )
    monkeypatch.setattr(runner, "is_nuclei_available", lambda: True)
    captured = {}

    class Completed:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        out = cmd[cmd.index("-o") + 1]
        from pathlib import Path as _Path
        _Path(out).write_text("")
        return Completed()

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    runner.run_nuclei(
        "http://example.com",
        TechStack(),
        missing_dast_classes=["sqli", "xss"],
        interactsh_server="https://oob.example.com",
        interactsh_token="secret-token",
    )

    cmd = captured["cmd"]
    tag_values = [cmd[i + 1] for i, c in enumerate(cmd) if c == "-tags"]
    assert len(tag_values) == 1, cmd
    tags = set(tag_values[0].split(","))
    assert {"cve", "api", "sqli", "xss"} <= tags, tags
    assert cmd[cmd.index("-iserver") + 1] == "https://oob.example.com"
    assert cmd[cmd.index("-itoken") + 1] == "secret-token"


def test_blind_sqli_payloads_cover_all_dbms_families():
    from dast.oob.payloads import all_payloads_for_class

    payloads = all_payloads_for_class(
        "blind_sqli", "0123456789abcdef", "oob.example.com",
    )
    blob = " ".join(payloads).lower()
    assert "xp_dirtree" in blob          # MSSQL
    assert "utl_http" in blob            # Oracle
    assert "copy" in blob and "program" in blob   # PostgreSQL
    assert "load_file" in blob           # MySQL/MariaDB
    assert len(payloads) >= 12


def test_nuclei_api_and_kubernetes_tags_are_available():
    from dast.exploit.version_match import (
        NucleiTagPlan, _API_TAGS, _EXPOSURE_LIFT_TAGS,
    )

    assert {"api", "swagger", "openapi", "graphql"} <= set(_API_TAGS)
    assert "api" in _EXPOSURE_LIFT_TAGS

    plan = NucleiTagPlan(universal=["cve"])
    plan = plan.with_api_tags()
    assert set(_API_TAGS) <= set(plan.all_tags)
