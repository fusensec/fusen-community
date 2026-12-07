#!/usr/bin/env python3
"""Run the scanner against a local vulnerable target and emit a JSON report.

This is a deliberately defensive harness skeleton:

* All scanner imports happen lazily, inside functions -- importing this
  module never touches the network and never shells out.
* If the scanner package is not installed (or exposes no supported API),
  the script prints a clear message, still writes a structurally complete
  report, and exits with a distinct status code. It never dies with a bare
  ``ModuleNotFoundError``.

See README.md in this directory for how to start the targets (OWASP Juice
Shop, crAPI, DVWA) and how to read the metrics.
"""
from __future__ import annotations

import argparse
import asyncio
import inspect
import json
import sys
from collections import Counter
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_OUTPUT = "engine_bench_report.json"


class ScannerUnavailable(RuntimeError):
    """Raised when the scanner package or a supported scan API is missing."""


# ---------------------------------------------------------------------------
# Lazy scanner integration
# ---------------------------------------------------------------------------

def _resolve(value: Any) -> Any:
    """Await an awaitable result when it is safe to do so."""
    if not inspect.isawaitable(value):
        return value
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(value)
    raise ScannerUnavailable(
        "The scan returned an awaitable but an event loop is already running; "
        "call run_bench from plain synchronous code."
    )


def _load_default_dast_config() -> Any:
    """Best-effort load of the bundled DAST config. Returns None on failure."""
    try:
        from config.settings import load_dast_config
    except Exception:
        return None

    candidates: list[Path] = []
    try:
        import config as config_pkg

        candidates.append(Path(config_pkg.__file__).parent / "dastconfig.yaml")
    except Exception:
        pass
    candidates.append(Path.cwd() / "config" / "dastconfig.yaml")

    for path in candidates:
        if path.exists():
            try:
                return load_dast_config(path)
            except Exception:
                continue
    return None


def _run_scan(target: str, profile: str) -> tuple[Any, str]:
    """Run a scan and return ``(summary, scanner_label)``.

    Tries the known integration points in order. This keeps the harness
    usable across scanner versions without pinning it to one internal API.
    Raises ScannerUnavailable with an explanatory message if none work.
    """
    errors: list[str] = []

    # Strategy 1: the DastScanner class with the bundled default config.
    try:
        from dast.scanner import DastScanner

        scanner = DastScanner(_load_default_dast_config())
        result = _resolve(scanner.scan(target, scan_type=profile))
        return result, "dast.scanner.DastScanner"
    except Exception as exc:
        errors.append(f"DastScanner: {type(exc).__name__}: {exc}")

    # Strategy 2: a module-level convenience function, if present.
    try:
        import dast.scanner as scanner_module

        for name in ("scan_target", "run_scan", "scan"):
            fn = getattr(scanner_module, name, None)
            if not callable(fn):
                continue
            try:
                result = fn(target, profile=profile)
            except TypeError:
                result = fn(target)
            return _resolve(result), f"dast.scanner.{name}"
    except Exception as exc:
        errors.append(f"convenience API: {type(exc).__name__}: {exc}")

    raise ScannerUnavailable(
        "Scanner package is not installed or exposes no supported scan API. "
        "Install it with `pip install -e .` from the repository root and make "
        "sure the repository root is on PYTHONPATH. Details: "
        + " | ".join(errors)
    )


# ---------------------------------------------------------------------------
# Report construction helpers (stdlib only)
# ---------------------------------------------------------------------------

def _to_dict(obj: Any) -> dict[str, Any]:
    """Convert a summary-like object to a plain dict, defensively."""
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "to_dict"):
        try:
            return obj.to_dict()
        except Exception:
            pass
    if is_dataclass(obj):
        return asdict(obj)
    return vars(obj)


def _finding_dicts(summary: Any) -> list[dict[str, Any]]:
    """Normalise the scan result into a list of finding dictionaries."""
    if summary is None:
        return []

    findings: Any = None
    if isinstance(summary, (list, tuple)):
        findings = list(summary)
    elif isinstance(summary, dict):
        findings = summary.get("findings")
    else:
        findings = getattr(summary, "findings", None)

    if findings is None:
        try:
            findings = _to_dict(summary).get("findings", [])
        except Exception:
            findings = []

    out: list[dict[str, Any]] = []
    for finding in findings or []:
        if isinstance(finding, dict):
            out.append(dict(finding))
        elif hasattr(finding, "to_dict"):
            out.append(finding.to_dict())
        elif is_dataclass(finding):
            out.append(asdict(finding))
        else:
            out.append(vars(finding))
    return out


def _looks_like_cap_filter(reason: Any) -> bool:
    if not reason:
        return False
    text = str(reason).lower()
    return any(
        marker in text
        for marker in ("cap", "limit", "truncat", "max_findings", "result_cap")
    )


def _extract_coverage(summary: Any, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build the check-coverage list (executed / skipped / error)."""
    data: dict[str, Any] = {}
    if summary is not None:
        try:
            data = _to_dict(summary)
        except Exception:
            data = {}

    raw = (
        data.get("check_coverage")
        or data.get("coverage")
        or data.get("checks")
        or []
    )
    coverage: list[dict[str, Any]] = []
    for item in raw or []:
        if isinstance(item, dict):
            coverage.append(
                {
                    "check": str(
                        item.get("check")
                        or item.get("name")
                        or item.get("rule_id")
                        or "unknown"
                    ),
                    "status": str(item.get("status", "unknown")),
                    "reason": item.get("reason"),
                }
            )
        else:
            coverage.append({"check": str(item), "status": "executed", "reason": None})

    if not coverage:
        # Fallback: a finding's rule_id proves that its check executed.
        seen: set[str] = set()
        for finding in findings:
            rule_id = finding.get("rule_id") or finding.get("check_id")
            if rule_id and rule_id not in seen:
                seen.add(rule_id)
                coverage.append(
                    {"check": rule_id, "status": "executed", "reason": None}
                )
    return coverage


def _check_integrity(summary: Any, findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Verify no finding was downgraded or dropped by a legacy result cap."""
    downgraded: list[dict[str, Any]] = []
    for finding in findings:
        original = finding.get("original_severity") or finding.get(
            "severity_before_caps"
        )
        if original and str(original).lower() != str(finding.get("severity", "")).lower():
            downgraded.append(
                {
                    "rule_id": finding.get("rule_id", ""),
                    "original_severity": original,
                    "reported_severity": finding.get("severity"),
                }
            )

    data: dict[str, Any] = {}
    if summary is not None:
        try:
            data = _to_dict(summary)
        except Exception:
            data = {}

    dropped = list(
        data.get("dropped_findings") or data.get("truncated_findings") or []
    )
    cap_filtered = [
        {
            "rule_id": finding.get("rule_id", ""),
            "filter_reason": finding.get("filter_reason"),
        }
        for finding in findings
        if _looks_like_cap_filter(finding.get("filter_reason"))
    ]

    return {
        "clean": not (downgraded or dropped or cap_filtered),
        "downgraded_findings": downgraded,
        "dropped_findings": dropped,
        "cap_filtered_findings": cap_filtered,
        "notes": [
            "Compares original_severity/severity_before_caps with reported severity.",
            "Checks summary dropped_findings/truncated_findings metadata.",
            "Flags filter_reason values that indicate a cap or truncation.",
        ],
    }


def build_report(
    target: str,
    profile: str,
    summary: Any,
    scanner_label: str | None,
    error: str | None = None,
) -> dict[str, Any]:
    """Assemble the complete, serialisable benchmark report."""
    findings = _finding_dicts(summary)
    severity_counts = Counter(
        str(f.get("severity", "unknown")).lower() for f in findings
    )
    verdict_counts = Counter(
        str(f.get("verdict", "unknown")).lower() for f in findings
    )
    filter_reasons = Counter(
        str(f["filter_reason"]) for f in findings if f.get("filter_reason")
    )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "profile": profile,
        "scanner": scanner_label,
        "scanner_available": error is None,
        "error": error,
        "total_findings": len(findings),
        "counts_by_severity": dict(sorted(severity_counts.items())),
        "counts_by_verdict": dict(sorted(verdict_counts.items())),
        "filter_reasons": [
            {"reason": reason, "count": count}
            for reason, count in sorted(filter_reasons.items())
        ],
        "check_coverage": _extract_coverage(summary, findings),
        "result_integrity": _check_integrity(summary, findings),
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run the security scanner against a local vulnerable target and "
            "write a JSON benchmark report."
        )
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target URL, e.g. http://localhost:3000",
    )
    parser.add_argument(
        "--profile",
        default="full",
        help="Scan profile passed through to the scanner (default: full)",
    )
    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT,
        help=f"Where to write the JSON report (default: {DEFAULT_OUTPUT})",
    )
    args = parser.parse_args(argv)

    summary: Any = None
    scanner_label: str | None = None
    error: str | None = None

    try:
        summary, scanner_label = _run_scan(args.target, args.profile)
    except ScannerUnavailable as exc:
        error = str(exc)
        print(f"[engine-bench] {exc}", file=sys.stderr)

    report = build_report(args.target, args.profile, summary, scanner_label, error)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False, default=str) + "\n",
        encoding="utf-8",
    )
    print(f"[engine-bench] wrote {output}")
    print(
        "[engine-bench] findings={0} severities={1} verdicts={2}".format(
            report["total_findings"],
            report["counts_by_severity"],
            report["counts_by_verdict"],
        )
    )
    return 0 if error is None else 2


if __name__ == "__main__":
    raise SystemExit(main())
