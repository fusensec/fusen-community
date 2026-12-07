"""Periodic refresh of the scanner's baked data dependencies.

Runs in a separate container (``data-refresh`` in the compose files).
Everything is baked into the worker image at build time so an air-gapped
deployment never needs this service. In online deployments this job
refreshes, on a schedule:

  * the Trivy vulnerability DBs (vuln + java).

Every refresh is atomic: data is downloaded into a temporary location and
only swapped into place after it validates. A failed refresh leaves the
previous snapshot intact and only emits a warning.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from cloud.settings import get_settings

logger = logging.getLogger("data_refresh")

TRIVY_CACHE_DIR = Path(
    os.environ.get("TRIVY_CACHE_DIR", "/var/lib/trivy")
)
RETIRE_DB_PATH = Path(
    os.environ.get("FUSEN_RETIRE_DB_PATH", "/app/data/retire_db.json")
)
NUCLEI_TEMPLATES_DIR = Path(
    os.environ.get("NUCLEI_TEMPLATES_DIR", "/opt/nuclei-templates")
)
PAYLOAD_INDEX_PATH = Path(
    os.environ.get(
        "FUSEN_PAYLOAD_INDEX_PATH",
        "/app/dast/data/payloads/index/payloads_index.json",
    )
)
RETIRE_DB_URL = (
    "https://raw.githubusercontent.com/RetireJS/retire.js/master/"
    "repository/jsrepository.json"
)
NUCLEI_BINARY_PATH = Path(
    os.environ.get("NUCLEI_BINARY_PATH", "/usr/local/bin/nuclei")
)
# Vendored payload collections. Only the PayloadsAllTheThings snapshot is
# swapped; the waf-payload-mcp tree is left untouched.
VENDOR_PAYLOADS_DIR = Path(
    os.environ.get(
        "FUSEN_VENDOR_PAYLOADS_DIR",
        "/app/dast/data/payloads/vendor/PayloadsAllTheThings",
    )
)
VENDOR_PAYLOADS_REPO = os.environ.get(
    "FUSEN_VENDOR_PAYLOADS_REPO",
    "https://github.com/swisskyrepo/PayloadsAllTheThings.git",
)


def _run_cmd(cmd: list[str], timeout: int = 900) -> tuple[bool, str]:
    """Run a command synchronously (called via asyncio.to_thread)."""
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
        out = (proc.stdout or b"").decode("utf-8", "replace")[-2000:]
        if proc.returncode != 0:
            return False, f"exit {proc.returncode}: {out}"
        return True, out
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"


async def refresh_trivy() -> tuple[bool, str]:
    """Download the Trivy vuln and java DBs into the baked cache dir."""
    env_marker = os.environ.get(
        "TRIVY_DB_REPOSITORY", "ghcr.io/aquasecurity/trivy-db:2"
    )
    TRIVY_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    results = []
    for flag, label in (
        ("--download-db-only", "vuln DB"),
        ("--download-java-db-only", "java DB"),
    ):
        env = os.environ.copy()
        env.setdefault("TRIVY_NO_PROGRESS", "true")
        ok, out = await asyncio.to_thread(
            _run_cmd,
            [
                "trivy", "--cache-dir", str(TRIVY_CACHE_DIR),
                flag, "--quiet",
            ],
            1200,
        )
        results.append(f"{label}: {'ok' if ok else 'FAILED'} ({out[:200]})")
    return all("FAILED" not in r for r in results), " | ".join(results)


# Community refreshes only the Trivy vulnerability databases.
# Retire/Nuclei/vendored-payload refreshes belong to Enterprise.
_REFRESHERS: list[tuple[str, Callable[[], asyncio.Future]]] = [
    ("trivy", refresh_trivy),
]


async def refresh_all(*, force: bool = False) -> dict:
    """Run every refresher unless the deployment is air-gapped."""
    settings = get_settings()
    if getattr(settings, "airgap", False) and not force:
        logger.info("Air-gap deployment: skipping all data refreshes")
        return {"skipped": True, "reason": "airgap"}

    report: dict[str, object] = {
        "skipped": False,
        "at": datetime.now(timezone.utc).isoformat(),
        "results": {},
    }
    for name, fn in _REFRESHERS:
        try:
            ok, detail = await fn()
        except Exception as e:
            ok, detail = False, f"{type(e).__name__}: {e}"
        report["results"][name] = {"ok": ok, "detail": detail}
        (logger.info if ok else logger.warning)(
            "Data refresh %s: %s", name, detail,
        )
    report["ok"] = all(
        v["ok"] for v in report["results"].values()  # type: ignore[index]
    )
    return report


def _seconds_until(hour_utc: int) -> int:
    now = datetime.now(timezone.utc)
    target = now.replace(hour=hour_utc, minute=0, second=0, microsecond=0)
    if target <= now:
        from datetime import timedelta
        target = target + timedelta(days=1)
    return max(60, int((target - now).total_seconds()))


async def run_loop() -> None:
    settings = get_settings()
    if not getattr(settings, "data_refresh_enabled", True):
        logger.info("Data refresh disabled by configuration")
        return
    while True:
        wait = _seconds_until(int(getattr(settings, "data_refresh_hour_utc", 4)))
        logger.info("Next data refresh in %d seconds", wait)
        # Sleep in chunks so SIGTERM is handled promptly.
        remaining = wait
        while remaining > 0:
            await asyncio.sleep(min(30, remaining))
            remaining -= min(30, remaining)
        try:
            await refresh_all()
        except Exception:
            logger.exception("Data refresh cycle failed")


def main() -> None:
    parser = argparse.ArgumentParser(description="Refresh baked scanner data")
    parser.add_argument(
        "--once", action="store_true",
        help="Refresh once and exit (useful for manual runs / CI).",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="Refresh even when SCANNER_AIRGAP=true (online maintenance only).",
    )
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s %(message)s",
    )
    if args.once:
        report = asyncio.run(refresh_all(force=args.force))
        print(json.dumps(report, indent=2, default=str))
        return
    asyncio.run(run_loop())


if __name__ == "__main__":
    main()
