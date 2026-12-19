"""Tests for container image scanning."""
from __future__ import annotations

from core.models import Finding
from sast.runners.image_runner import ImageRunner


def test_runner_prefixes_and_confidence(monkeypatch):
    runner = ImageRunner(scan_timeout=10)
    finding = Finding(
        source="sca", rule_id="SCA:CVE-2024-0001", category="Dependency",
        file_path="", severity="HIGH", confidence="MEDIUM",
        confidence_score=None,
    )
    monkeypatch.setattr(runner._trivy, "run", lambda target: [finding])
    out = runner.run("repo/image:tag")
    assert out[0].rule_id == "IMAGE:SCA:CVE-2024-0001"
    assert out[0].category.startswith("Container image")
    assert out[0].confidence == "HIGH"
    assert out[0].confidence_score == 95
    assert out[0].file_path == "repo/image:tag"


def test_runner_rejects_empty_target():
    import pytest
    with pytest.raises(ValueError):
        ImageRunner().run("   ")


def test_trivy_accepts_image_mode():
    from shared.runners.trivy_runner import TrivyRunner
    r = TrivyRunner(scan_mode="image")
    assert r.scan_mode == "image"
    cmd = r._build_cmd("repo/image:tag")
    assert cmd[1] == "image" and cmd[-1] == "repo/image:tag"
    cmd_tar = r._build_cmd("image.tar")
    assert "--input" in cmd_tar
