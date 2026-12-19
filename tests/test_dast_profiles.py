"""Tests for the DAST profiles (quick/normal) and the check-tier taxonomy."""
from __future__ import annotations

from pathlib import Path

import pytest

from config.settings import load_dast_config
from core.exceptions import ConfigError
from dast.attack_taxonomy import build_taxonomy
from dast.tech_stack import TechStack


CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"

PROFILE_FILES = {
    "quick": "dastconfig_quick.yaml",
    "normal": "dastconfig.yaml",
}


def _load(profile: str):
    return load_dast_config(CONFIG_DIR / PROFILE_FILES[profile])


def _tech():
    return TechStack()


def test_each_profile_yaml_loads_with_matching_profile():
    for profile, filename in PROFILE_FILES.items():
        cfg = _load(profile)
        assert cfg.profile == profile, filename
        # PoC, SARIF and LLM triage must be available in every profile.
        assert cfg.capture_poc_screenshots is True, filename
        assert cfg.write_sarif is True, filename
        assert cfg.enable_llm is True, filename


def test_quick_is_bounded_and_normal_is_default():
    quick = _load("quick")
    normal = _load("normal")

    assert quick.target_max_pages == 15
    assert quick.target_max_depth == 5
    assert quick.max_per_template == 1
    assert quick.prioritize_pages is True
    assert quick.max_payloads_per_input == 4
    assert quick.requests_per_second == 8

    assert normal.target_max_pages == 100
    assert normal.target_max_depth == 10
    assert normal.max_per_template == 10

    # Priority selection + capped budgets.
    assert normal.target_max_pages == 100
    assert normal.target_max_depth == 10
    assert normal.max_per_template == 10


def test_tier_gating_quick():
    taxonomy = build_taxonomy("quick")
    cfg = _load("quick")
    tech = _tech()

    assert taxonomy.should_run("header", tech, cfg)[0] is True
    assert taxonomy.should_run("clickjacking", tech, cfg)[0] is True
    # Slower / heavier classes must not run in quick.
    for name in (
        "file-upload", "request-smuggling", "oauth-misconfig",
        "websocket-cswsh", "jwt-alg-confusion",
    ):
        assert taxonomy.should_run(name, tech, cfg)[0] is False, name


def test_tier_gating_normal():
    taxonomy = build_taxonomy("normal")
    cfg = _load("normal")
    tech = _tech()

    assert taxonomy.should_run("backup-files", tech, cfg)[0] is True
    assert taxonomy.should_run("idor", tech, cfg)[0] is True
    assert taxonomy.should_run("file-upload", tech, cfg)[0] is False


def test_mass_assignment_runs_on_php_api_stack():
    """A PHP stack exposing /api endpoints must not be skipped."""
    tech = _tech()
    tech.add_language("php", 90, "test")
    cfg = _load("normal")
    taxonomy = build_taxonomy("normal")
    allowed, reason = taxonomy.should_run(
        "mass-assignment", tech, cfg,
    )
    assert allowed is True, reason


def test_hidden_discovery_config_and_registry():
    from dast.injectors.vuln_types import get

    cfg = _load("normal")
    assert cfg.hidden_param_max_endpoints == 5
    assert cfg.hidden_path_enum is False
    assert cfg.hidden_path_max == 100
    # No UNKNOWN fallback metadata for the hidden-parameter finding.
    assert get("hidden_param").cwe == "CWE-20"


def test_unknown_profile_is_rejected(tmp_path):
    bad = tmp_path / "dastconfig_bad.yaml"
    bad.write_text("profile: turbo\n")
    with pytest.raises(ConfigError):
        load_dast_config(bad)
