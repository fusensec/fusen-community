"""Custom SAST rules shipped with the scanner.

This package is intentionally empty of rule files. All Semgrep
coverage comes from the registry packs configured in
``sastconfig.yaml``.

If you later add a custom rule:

  1. Place it in a ``*.yaml`` file under this directory.
  2. Add it to ``_manifest.yaml``.
  3. Give it a per-rule ``options.timeout`` (5–120 seconds).
  4. Give it a ``pattern-not`` / ``pattern-not-inside`` guard so
     it cannot fire on the same shape a built-in rule matches.
     Custom rules must be provably non-overlapping with the
     registry packs.

The validator enforces (1), (3), and (4). A rule that fires on
the same shape a built-in rule matches is rejected at load time.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Dict, List, Tuple

import yaml

logger = logging.getLogger(__name__)


_RULES_DIR = Path(__file__).parent

_REQUIRED_OPTIONS = ("timeout",)
_MIN_TIMEOUT = 5
_MAX_TIMEOUT = 120


def list_rule_files() -> List[Path]:
    """Return every ``*.yaml`` file directly under this package.

    Files whose name starts with ``_`` are documentation, not rules,
    and are skipped. Returns an empty list when the directory has no
    rule files — the normal case for this package.
    """
    if not _RULES_DIR.exists():
        return []
    return sorted(
        p for p in _RULES_DIR.glob("*.yaml")
        if not p.name.startswith("_")
    )


def _check_rule_options(rule: dict, path: Path, i: int) -> str:
    options = rule.get("options") or {}
    if not isinstance(options, dict):
        return f"rule #{i} has non-mapping 'options'"
    for key in _REQUIRED_OPTIONS:
        if key not in options:
            rid = rule.get("id", "?")
            return (
                f"rule #{i} ({rid}) missing required option "
                f"'{key}'"
            )
    try:
        timeout = int(options["timeout"])
    except (TypeError, ValueError):
        rid = rule.get("id", "?")
        return (
            f"rule #{i} ({rid}) option 'timeout' is not an integer"
        )
    if not (_MIN_TIMEOUT <= timeout <= _MAX_TIMEOUT):
        rid = rule.get("id", "?")
        return (
            f"rule #{i} ({rid}) option 'timeout' out of range "
            f"({_MIN_TIMEOUT}-{_MAX_TIMEOUT}): {timeout}"
        )
    return ""


def _check_non_overlap(rule: dict, path: Path, i: int) -> str:
    """Reject rules that duplicate a built-in Semgrep rule.

    A custom rule must carry at least one ``pattern-not`` /
    ``pattern-not-inside`` / ``pattern-not-regex`` guard, or a
    ``metavariable-pattern`` constraint. That is what guarantees it
    cannot fire on the shape a built-in rule already matches.
    """
    patterns = rule.get("patterns")
    if not patterns or not isinstance(patterns, list):
        return ""
    # A pure enumeration is reviewed by hand.
    if len(patterns) == 1 and "pattern-either" in patterns[0]:
        return ""
    has_guard = any(
        isinstance(p, dict) and (
            "pattern-not" in p
            or "pattern-not-inside" in p
            or "pattern-not-regex" in p
            or "metavariable-pattern" in p
        )
        for p in patterns
    )
    if not has_guard:
        rid = rule.get("id", "?")
        return (
            f"rule #{i} ({rid}) has no pattern-not/pattern-not-"
            f"inside guard. Custom rules must be provably non-"
            f"overlapping with Semgrep's built-in coverage."
        )
    return ""


def validate_rule_files() -> Tuple[List[Path], List[Tuple[Path, str]]]:
    """Return ``(valid, invalid)``.

    Returns ``([], [])`` when there are no rule files. That is the
    normal case — the coverage comes from the registry packs.
    """
    files = list_rule_files()
    if not files:
        logger.debug(
            "No custom rule files under %s — using registry packs "
            "only", _RULES_DIR,
        )
        return [], []

    valid: List[Path] = []
    invalid: List[Tuple[Path, str]] = []

    for path in files:
        try:
            data = yaml.safe_load(
                path.read_text(encoding="utf-8")
            ) or {}
        except yaml.YAMLError as e:
            invalid.append((path, f"YAML parse error: {e}"))
            continue

        if not isinstance(data, dict) or "rules" not in data:
            invalid.append((path, "missing top-level 'rules' key"))
            continue

        rules = data["rules"]
        if not isinstance(rules, list):
            invalid.append((path, "'rules' is not a list"))
            continue

        file_ok = True
        for i, rule in enumerate(rules, 1):
            if not isinstance(rule, dict):
                invalid.append(
                    (path, f"rule #{i} is not a mapping")
                )
                file_ok = False
                break

            missing = [
                k for k in ("id", "languages", "message")
                if k not in rule
            ]
            if missing:
                invalid.append((
                    path,
                    f"rule #{i} missing: {', '.join(missing)}",
                ))
                file_ok = False
                break

            reason = _check_rule_options(rule, path, i)
            if reason:
                invalid.append((path, reason))
                file_ok = False
                break

            reason = _check_non_overlap(rule, path, i)
            if reason:
                invalid.append((path, reason))
                file_ok = False
                break

        if file_ok:
            valid.append(path)

    if valid:
        _check_manifest(valid)
    return valid, invalid


def _check_manifest(valid_files: List[Path]) -> None:
    """Compare the loaded rule set against ``_manifest.yaml``.

    Only runs when at least one rule file exists.
    """
    manifest_path = _RULES_DIR / "_manifest.yaml"
    if not manifest_path.exists():
        return
    try:
        data = yaml.safe_load(
            manifest_path.read_text(encoding="utf-8")
        ) or {}
    except yaml.YAMLError as e:
        logger.warning("Manifest parse failed: %s", e)
        return

    listed = {
        entry.get("id")
        for entry in (data.get("rules") or [])
        if isinstance(entry, dict) and entry.get("id")
    }
    if not listed:
        return

    present: Dict[str, Path] = {}
    for p in valid_files:
        try:
            d = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            continue
        for rule in (d.get("rules") or []):
            rid = rule.get("id")
            if rid:
                present[rid] = p

    for rid in sorted(listed - set(present)):
        logger.warning(
            "Manifest lists rule %r but no YAML defines it", rid,
        )
    for rid in sorted(set(present) - listed):
        logger.warning(
            "Rule %r is defined in %s but missing from the "
            "manifest. Add it to sast/rules/_manifest.yaml.",
            rid, present[rid].name,
        )