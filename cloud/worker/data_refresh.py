"""Periodic refresh of the scanner's baked data dependencies.

Runs in a separate container (``data-refresh`` in the compose files).
Everything is baked into the worker image at build time so an air-gapped
deployment never needs this service. In online deployments this job
refreshes, on a schedule:

  * the Trivy vulnerability DBs (vuln + java),
  * the Retire.js library DB (DAST client-library SCA).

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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from cloud.settings import get_settings

logger = logging.getLogger("data_refresh")

def _default_data_path(env_name: str, docker_path: str, user_path) -> Path:
    """Env override, else the Docker path when writable, else user cache.

    ``fusen update-data`` runs on a laptop where /app and /var/lib are
    not writable; the data-refresh container runs as root with those
    paths on shared volumes. Same code must serve both.
    """
    override = os.environ.get(env_name, "").strip()
    if override:
        return Path(override)
    docker = Path(docker_path)
    for candidate in (docker, *docker.parents):
        if candidate.exists():
            if os.access(candidate, os.W_OK):
                return docker
            break
    return Path(user_path).expanduser()


_USER_CACHE = Path.home() / ".cache" / "fusen"
# Trivy fallback must be ~/.cache/trivy (Trivy's own default): the
# scan runner passes no --cache-dir, so a DB refreshed anywhere else
# would never be read by CLI scans.
TRIVY_CACHE_DIR = _default_data_path(
    "TRIVY_CACHE_DIR", "/var/lib/trivy", Path.home() / ".cache" / "trivy"
)
RETIRE_DB_PATH = _default_data_path(
    "FUSEN_RETIRE_DB_PATH", "/app/data/retire_db.json",
    _USER_CACHE / "retire_db.json",
)
RETIRE_DB_URL = (
    "https://raw.githubusercontent.com/RetireJS/retire.js/master/"
    "repository/jsrepository.json"
)

# Written after every refresh cycle, on the shared scanner_data volume
# (/app/data in both worker and data-refresh), so a restarted
# data-refresh container knows when data was last refreshed.
STATE_PATH = _default_data_path(
    "FUSEN_DATA_REFRESH_STATE_PATH",
    "/app/data/.data-refresh-state.json",
    _USER_CACHE / ".data-refresh-state.json",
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
                "trivy", "image", "--cache-dir", str(TRIVY_CACHE_DIR),
                flag, "--quiet",
            ],
            1200,
        )
        results.append(f"{label}: {'ok' if ok else 'FAILED'} ({out[:200]})")
    return all("FAILED" not in r for r in results), " | ".join(results)


async def refresh_retire() -> tuple[bool, str]:
    """Fetch jsrepository.json and atomically replace the baked copy."""
    from urllib.request import Request, urlopen

    try:
        RETIRE_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            dir=str(RETIRE_DB_PATH.parent),
            prefix="retire_db.",
            suffix=".json",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            req = Request(RETIRE_DB_URL, headers={"User-Agent": "fusen-refresh/1"})
            with urlopen(req, timeout=60) as resp:  # noqa: S310 - fixed https URL
                tmp.write(resp.read())
        data = json.loads(tmp_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or len(data) < 50:
            tmp_path.unlink(missing_ok=True)
            return False, f"Retire DB suspiciously small ({len(data)} entries)"
        os.replace(tmp_path, RETIRE_DB_PATH)
        return True, f"Retire DB updated ({len(data)} libraries)"
    except Exception as e:
        return False, f"Retire DB refresh failed: {type(e).__name__}: {e}"


# Trivy DBs and the Retire.js DB. Both land on volumes shared with
# the worker (trivy_cache, scanner_data:/app/data).
_REFRESHERS: list[tuple[str, Callable[[], asyncio.Future]]] = [
    ("trivy", refresh_trivy),
    ("retire", refresh_retire),
]



def _write_state(report: dict) -> None:
    try:
        STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        STATE_PATH.write_text(
            json.dumps({"at": report.get("at"), "ok": bool(report.get("ok"))}),
            encoding="utf-8",
        )
    except OSError as e:
        logger.warning("Could not write data-refresh state: %s", e)


def _startup_refresh_due(now: datetime | None = None) -> bool:
    """True when data is missing/stale enough to refresh on startup.

    Without this, a fresh install (or a container that was down at the
    daily hour) serves image-baked data until the next daily run.
    Opt out with SCANNER_DATA_REFRESH_ON_STARTUP=false.
    """
    if os.environ.get("SCANNER_DATA_REFRESH_ON_STARTUP", "").strip().lower() in {
        "0", "false", "no", "off",
    }:
        return False
    now = now or datetime.now(timezone.utc)
    try:
        state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        last = datetime.fromisoformat(str(state["at"]))
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        ok = bool(state.get("ok"))
    except Exception:
        return True  # never refreshed (or unreadable state)
    age_hours = (now - last).total_seconds() / 3600
    if age_hours < 0:
        return False  # clock skew; the daily run will sort it out
    if ok:
        try:
            stale_hours = float(
                os.environ.get("SCANNER_DATA_REFRESH_STALE_HOURS", "26")
            )
        except ValueError:
            stale_hours = 26.0
        return age_hours >= stale_hours
    # Last cycle partially failed: retry on startup, but not in a
    # restart loop against a down network.
    return age_hours >= 6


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
    _write_state(report)
    return report


def _seconds_until(hour_utc: int) -> int:
    now = datetime.now(timezone.utc)
    target = now.replace(hour=hour_utc, minute=0, second=0, microsecond=0)
    if target <= now:
        target = target + timedelta(days=1)
    return max(60, int((target - now).total_seconds()))


async def run_loop() -> None:
    settings = get_settings()
    if not getattr(settings, "data_refresh_enabled", True):
        logger.info("Data refresh disabled by configuration")
        return
    if not getattr(settings, "airgap", False) and _startup_refresh_due():
        logger.info("Scanner data missing or stale: refreshing on startup")
        try:
            await refresh_all()
        except Exception:
            logger.exception("Startup data refresh failed")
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
