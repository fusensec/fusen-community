"""Default-credential check: confirm only on a real differential."""
from __future__ import annotations

from collections import Counter

from dast.checks.default_credentials_checks import (
    DefaultCredentialsCheck, _fingerprint, _pairs,
)


def test_no_username_is_tried_more_than_twice():
    pairs = _pairs()
    counts = Counter(u.lower() for u, _ in pairs)
    assert counts and max(counts.values()) <= 2
    assert counts["admin"] == 2


def test_identical_bodies_are_not_a_success():
    base = {"status": 200, "body": "<html>login</html>",
            "fingerprint": _fingerprint(200, "<html>login</html>")}
    result = dict(base)
    assert DefaultCredentialsCheck._is_success(base, result) is False


def test_failure_markers_are_not_a_success():
    base = {"status": 200, "body": "login", "fingerprint": "x"}
    result = {"status": 200, "body": "Invalid credentials",
              "fingerprint": "y"}
    assert DefaultCredentialsCheck._is_success(base, result) is False


def test_waf_rejection_is_not_a_success():
    base = {"status": 401, "body": "bad auth", "fingerprint": "x"}
    result = {"status": 200, "body": "Request Rejected",
              "fingerprint": "y"}
    assert DefaultCredentialsCheck._is_success(base, result) is False


def test_success_marker_difference_is_confirmed():
    base = {"status": 200, "body": "Please sign in", "fingerprint": "x"}
    result = {"status": 200, "body": "Welcome back, dashboard",
              "fingerprint": "y"}
    assert DefaultCredentialsCheck._is_success(base, result) is True


def test_status_change_with_substantial_body_difference_is_confirmed():
    base = {"status": 401, "body": "bad", "fingerprint": "x"}
    result = {"status": 200, "body": "x" * 500, "fingerprint": "y"}
    assert DefaultCredentialsCheck._is_success(base, result) is True


def test_check_is_opt_in():
    from types import SimpleNamespace
    cfg = SimpleNamespace(enable_default_credentials=False)
    check = DefaultCredentialsCheck(cfg)
    import asyncio
    assert asyncio.run(check.run(None, None, "https://x.test/", "x.test")) == []


def _load_taxonomy_module():
    """Load the taxonomy without importing the heavy ``dast`` package.

    ``dast/__init__.py`` eagerly imports the scanner (and optional
    dependencies such as ollama/reportlab) which are not needed to check
    the profile gate. Register a lightweight package with the real
    ``tech_stack`` module so the taxonomy's relative import resolves.
    """
    import importlib.util
    import sys
    import types
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    pkg_name = "_community_taxonomy_pkg"
    pkg = sys.modules.get(pkg_name)
    if pkg is None:
        pkg = types.ModuleType(pkg_name)
        pkg.__path__ = [str(root / "dast")]
        sys.modules[pkg_name] = pkg

    tech_name = f"{pkg_name}.tech_stack"
    if tech_name not in sys.modules:
        spec = importlib.util.spec_from_file_location(
            tech_name, root / "dast" / "tech_stack.py",
        )
        tech = importlib.util.module_from_spec(spec)
        sys.modules[tech_name] = tech
        spec.loader.exec_module(tech)
        setattr(pkg, "tech_stack", tech)

    name = f"{pkg_name}.attack_taxonomy"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(
            name, root / "dast" / "attack_taxonomy.py",
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    return sys.modules[name]


def test_default_credentials_runs_in_every_profile_when_enabled():
    from types import SimpleNamespace

    taxonomy = _load_taxonomy_module()
    spec = next(
        s for s in taxonomy.SPECS if s.name == "default-credentials"
    )
    assert spec.min_profile == "quick"

    cfg = SimpleNamespace(enable_default_credentials=True)
    ts = taxonomy.tech_stack.TechStack()
    for profile in ("quick", "normal", "comprehensive"):
        run, _ = taxonomy.build_taxonomy(profile).should_run(
            "default-credentials", ts, cfg,
        )
        assert run is True, f"skipped in {profile} profile"
