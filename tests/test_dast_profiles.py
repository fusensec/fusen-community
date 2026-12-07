"""Tests for the three DAST profiles and the check-tier taxonomy."""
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
    "comprehensive": "dastconfig_comprehensive.yaml",
    "custom": "dastconfig_custom.yaml",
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


def test_quick_is_bounded_and_comprehensive_is_deep():
    quick = _load("quick")
    full = _load("comprehensive")

    assert quick.target_max_pages == 15
    assert quick.target_max_depth == 5
    assert quick.max_per_template == 1
    assert quick.prioritize_pages is True
    assert quick.max_payloads_per_input == 4
    assert quick.requests_per_second == 8
    assert quick.exploit_db_enabled is False
    assert quick.oob.enabled is False
    assert quick.enable_vendored_payloads is False

    # OOB/blind checks are comprehensive-only. Normal must stay in-band.
    assert _load("normal").oob.enabled is False
    assert full.oob.enabled is True

    # Priority selection + capped budgets: quick 15, normal 100,
    # comprehensive unlimited but still importance-ordered.
    normal = _load("normal")
    assert normal.target_max_pages == 100
    assert normal.target_max_depth == 10
    assert normal.prioritize_pages is True
    assert normal.max_per_template == 10

    assert full.target_max_pages == 0
    assert full.target_max_depth == 20
    assert full.max_per_template == 20
    assert full.prioritize_pages is True
    assert full.max_payloads_per_input == 30
    assert full.requests_per_second == 3
    assert full.exploit_db_enabled is True
    assert full.oob.enabled is True
    assert full.enable_vendored_payloads is True


def test_tier_gating_quick():
    taxonomy = build_taxonomy("quick")
    cfg = _load("quick")
    tech = _tech()

    assert taxonomy.should_run("header", tech, cfg)[0] is True
    assert taxonomy.should_run("clickjacking", tech, cfg)[0] is True
    # Comprehensive-only classes must not run in quick.
    for name in (
        "file-upload", "request-smuggling", "oauth-misconfig",
        "websocket-cswsh", "jwt-alg-confusion", "blind-xxe",
        "exploit-db-scan",
    ):
        assert taxonomy.should_run(name, tech, cfg)[0] is False, name


def test_tier_gating_normal():
    taxonomy = build_taxonomy("normal")
    cfg = _load("normal")
    tech = _tech()

    assert taxonomy.should_run("backup-files", tech, cfg)[0] is True
    assert taxonomy.should_run("idor", tech, cfg)[0] is True
    assert taxonomy.should_run("file-upload", tech, cfg)[0] is False
    assert taxonomy.should_run("pqc-tls", tech, cfg)[0] is False


def test_tier_gating_comprehensive():
    taxonomy = build_taxonomy("comprehensive")
    cfg = _load("comprehensive")
    tech = _tech()

    for name in (
        "file-upload", "request-smuggling", "oauth-misconfig",
        "websocket-cswsh", "jwt-alg-confusion", "blind-ssrf",
        "exploit-db-scan", "pqc-tls",
    ):
        assert taxonomy.should_run(name, tech, cfg)[0] is True, name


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


def test_full_dvwa_menu_checks_are_registered():
    from dast.checks import (
        RateLimitCheck, CaptchaCheck, WeakSessionCheck,
        SessionFixationCheck, DomXssCheck, StoredXssCheck,
        CspBypassCheck, ClientValidationCheck, BlindSqliInbandCheck,
        TlsConfigCheck, MethodCheck, RaceConditionCheck,
    )
    from dast.injectors.vuln_types import get

    checks = [
        RateLimitCheck, CaptchaCheck, WeakSessionCheck,
        SessionFixationCheck, DomXssCheck, StoredXssCheck,
        CspBypassCheck, ClientValidationCheck, BlindSqliInbandCheck,
        TlsConfigCheck, MethodCheck, RaceConditionCheck,
    ]
    taxonomy = build_taxonomy("comprehensive")
    cfg = _load("comprehensive")
    tech = _tech()
    for cls in checks:
        name = cls.name
        allowed, reason = taxonomy.should_run(name, tech, cfg)
        assert allowed is True, (name, reason)
        # No UNKNOWN fallback metadata.
        assert get(name.replace("-", "_")).cwe != "CWE-200", name


def test_explicit_check_overrides():
    cfg = _load("quick")
    tech = _tech()
    quick = build_taxonomy("quick")

    assert quick.should_run("file-upload", tech, cfg)[0] is False
    cfg.profile_enabled_checks = ["file-upload"]
    assert quick.should_run("file-upload", tech, cfg)[0] is True

    full = build_taxonomy("comprehensive")
    full_cfg = _load("comprehensive")
    assert full.should_run("file-upload", tech, full_cfg)[0] is True
    full_cfg.profile_disabled_checks = ["file-upload"]
    assert full.should_run("file-upload", tech, full_cfg)[0] is False


def test_custom_profile_is_strict_allow_list():
    cfg = _load("custom")
    custom = build_taxonomy("custom")
    tech = _tech()

    assert cfg.profile_enabled_checks == ["llm-security"]
    assert custom.should_run("llm-security", tech, cfg)[0] is True
    for name in ("xss", "sqli", "file-upload", "clickjacking",
                 "pqc-tls", "exploit-db-scan", "unregistered-check",
                 # These used to bypass the taxonomy in the scanner and
                 # leaked into custom scans (crAPI report).
                 "header", "backup-files", "cleartext", "login-sqli",
                 "injector-stage", "default-pages", "client-library-check",
                 "xhr-scan", "api-scan"):
        assert custom.should_run(name, tech, cfg)[0] is False, name

    # Editing the list immediately enables other checks, including ones
    # that are comprehensive-only or opt-in.
    cfg.profile_enabled_checks = ["pqc-tls", "bruteforce-params"]
    assert custom.should_run("pqc-tls", tech, cfg)[0] is True
    assert custom.should_run("bruteforce-params", tech, cfg)[0] is True
    assert custom.should_run("llm-security", tech, cfg)[0] is False


def test_openai_variants_mirror_their_base_profiles():
    import yaml
    pairs = [
        ("dastconfig.yaml", "dastconfig_openai.yml"),
        ("dastconfig_quick.yaml", "dastconfig_quick_openai.yml"),
        ("dastconfig_comprehensive.yaml",
         "dastconfig_comprehensive_openai.yml"),
        ("dastconfig_custom.yaml", "dastconfig_custom_openai.yml"),
    ]
    for base, variant in pairs:
        a = yaml.safe_load((CONFIG_DIR / base).read_text())
        b = yaml.safe_load((CONFIG_DIR / variant).read_text())
        assert b["llm"]["provider"] == "openai", variant
        assert b["llm"]["api_key"] == "${env:OPENROUTER_API_KEY}", variant
        a.pop("llm")
        b.pop("llm")
        assert a == b, f"{variant} scan settings differ from {base}"


def test_unknown_profile_is_rejected(tmp_path):
    bad = tmp_path / "dastconfig_bad.yaml"
    bad.write_text("profile: turbo\n")
    with pytest.raises(ConfigError):
        load_dast_config(bad)
