"""Thin adapters that call the scanner-core orchestrators.

Config loading
--------------
The worker loads ``sastconfig.yaml`` and ``dastconfig.yaml`` from
``/app/config/`` (mounted by docker-compose) so cloud scans honor
the same settings as CLI runs. When the file is missing or
malformed, the dataclass defaults in ``config.settings`` are used
and a warning is logged. Cloud-specific overrides — the report
output directory, the Ollama host from ``SCANNER_OLLAMA_HOST``,
and headless mode — are applied on top of whatever the yaml
provided, so they always win.

This replaces a previous version that called ``SastConfig()`` and
``DastConfig()`` directly, silently ignoring every yaml setting.

OOB collaborator
----------------
``_build_dast_config`` copies the six ``SCANNER_OOB_*`` settings
from ``cloud.settings`` into ``cfg.oob``. All six default off in
``cloud/settings.py``, so a deployment that never sets them gets
``cfg.oob.enabled == False`` and the DAST scanner behaves exactly
as it did before OOB support existed.

``run_dast`` and ``run_combined`` accept an optional ``scan_id``
that is set on the ``DastConfig`` as ``_scan_id``. The DAST
correlator reads it via ``getattr(self.config, "_scan_id",
"unknown")`` to key the OOB store by scan. When ``scan_id`` is
empty (e.g. an ad-hoc run), the correlator falls back to
``"unknown"`` — OOB still works within the process, but the store
record is not scan-scoped.
"""
from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Optional

from core.models import ScanSummary
from cloud.settings import get_settings
from shared.llm_factory import build_llm_client

logger = logging.getLogger(__name__)


_CONFIG_DIR_CANDIDATES = (
    "/app/config",
    "./config",
    "config",
)


def _find_config_file(name: str) -> Optional[Path]:
    """Return the first existing config file under the candidates."""
    for base in _CONFIG_DIR_CANDIDATES:
        p = Path(base) / name
        if p.exists():
            return p
    return None


def _build_sast_config(output_dir: Path):
    """Build a SastConfig, preferring sastconfig.yaml over defaults."""
    from config.settings import SastConfig, load_sast_config

    cfg: SastConfig
    yaml_path = _find_config_file("sastconfig.yaml")
    if yaml_path is not None:
        try:
            cfg = load_sast_config(yaml_path)
            logger.info("SAST config loaded from %s", yaml_path)
        except Exception as e:
            logger.warning(
                "Could not load %s (%s); using dataclass defaults",
                yaml_path, e,
            )
            cfg = SastConfig()
    else:
        logger.warning(
            "sastconfig.yaml not found in %s; using dataclass defaults",
            ", ".join(_CONFIG_DIR_CANDIDATES),
        )
        cfg = SastConfig()

    s = get_settings()
    cfg.report_output_dir = str(output_dir)
    cfg.ollama_host = s.ollama_host
    return cfg


def _build_dast_config(
    output_dir: Path, scan_config: Optional[dict] = None,
):
    """Build a DastConfig, preferring dastconfig.yaml over defaults.

    Two cloud-specific overrides that always win over the yaml:
    the report output directory and ``headless_mode`` (the cloud
    worker has no display, so headless is mandatory).

    OOB settings are copied from ``cloud.settings`` when
    ``oob_enabled`` is True. Every field defaults off in
    ``cloud/settings.py``, so a deployment without ``SCANNER_OOB_*``
    in its env gets ``cfg.oob.enabled == False``.
    """
    from config.settings import DastConfig, load_dast_config

    cfg: DastConfig
    # A per-scan choice from the GUI wins over the deployment default.
    per_scan = scan_config or {}
    requested = str(per_scan.get("profile", "")).strip().lower()
    if requested in {"quick", "normal"}:
        profile = requested
        logger.info("Using per-scan DAST profile %s", profile)
    else:
        profile = str(
            get_settings().dast_profile or "normal",
        ).strip().lower()
    if profile not in {"quick", "normal"}:
        logger.warning(
            "Unknown DAST profile %r; falling back to normal", profile,
        )
        profile = "normal"
    config_name = (
        "dastconfig.yaml" if profile == "normal"
        else f"dastconfig_{profile}.yaml"
    )
    yaml_path = _find_config_file(config_name)
    if yaml_path is not None:
        try:
            cfg = load_dast_config(yaml_path)
            logger.info("DAST config loaded from %s", yaml_path)
        except Exception as e:
            logger.warning(
                "Could not load %s (%s); using dataclass defaults",
                yaml_path, e,
            )
            cfg = DastConfig()
    else:
        logger.warning(
            "dastconfig.yaml not found in %s; using dataclass defaults",
            ", ".join(_CONFIG_DIR_CANDIDATES),
        )
        cfg = DastConfig()

    s = get_settings()
    cfg.profile = profile
    # Custom check selection from the GUI (grouped categories or raw
    # check names). Only applied when the user actually picked any.
    if per_scan.get("enabled_checks"):
        cfg.profile_enabled_checks = list(
            per_scan.get("enabled_checks") or
            getattr(cfg, "profile_enabled_checks", []) or []
        )
    if per_scan.get("disabled_checks"):
        cfg.profile_disabled_checks = list(
            per_scan.get("disabled_checks")
        )
    cfg.report_output_dir = str(output_dir)
    cfg.ollama_host = s.ollama_host
    cfg.ollama_api_url = (
        s.ollama_host.rstrip("/") + "/api/generate"
        if s.ollama_host else ""
    )
    cfg.headless_mode = True

    # --- OOB collaborator ---------------------------------------
    # Cloud settings override whatever the yaml set. All six
    # default off in cloud/settings.py, so a deployment without
    # SCANNER_OOB_* in its env gets cfg.oob.enabled == False and
    # the DAST scanner stays OOB-off.
    # OOB/blind checks are comprehensive-only regardless of env/YAML:
    # quick and normal profiles must stay fast and in-band only.
    cfg.oob.enabled = False  # no collaborator bundled in Community
    if cfg.oob.enabled:
        cfg.oob.server_url = s.oob_server_url
        cfg.oob.auth_token = s.oob_auth_token
        cfg.oob.oob_domain = s.oob_domain
        cfg.oob.poll_interval_seconds = s.oob_poll_interval_seconds
        cfg.oob.poll_timeout_seconds = s.oob_poll_timeout_seconds
        cfg.oob.store_path = s.oob_store_path
        cfg.oob.classes = s.oob_classes_list
        logger.info(
            "OOB enabled for cloud DAST: collaborator=%s domain=%s",
            cfg.oob.server_url, cfg.oob.oob_domain,
        )
    # Pass through optional DAST toggles from env to the DAST config
    cfg.enable_wappalyzer = bool(
        getattr(s, "enable_wappalyzer", True)
    )
    cfg.enable_bruteforce_params = bool(
        getattr(s, "enable_bruteforce_params", False)
    )
    cfg.waf_evasion.enable_sqli_tamper = bool(
        getattr(s, "enable_sqli_tamper", True)
    )
    cfg.waf_evasion.enable_xss_waf_payloads = bool(
        getattr(s, "enable_xss_waf_payloads", True)
    )
    cfg.exploit_db_enabled = bool(
        getattr(s, "exploit_db_enabled", True)
    )
    cfg.exploit_db_rate_limit = int(
        getattr(s, "exploit_db_rate_limit", 50)
    )
    cfg.exploit_db_timeout_seconds = int(
        getattr(s, "exploit_db_timeout_seconds", 300)
    )
    # --- Vendored payloads (Phase 6) ---------------------------
    # Propagate the cloud setting into the DAST config so the
    # scanner's build_payload_set can pick it up in scan().
    cfg.enable_vendored_payloads = bool(
        getattr(s, "enable_vendored_payloads", True)
    )
    cfg.vendored_payloads_max_per_attack = int(
        getattr(s, "vendored_payloads_max_per_attack", 200)
    )

    # --- Air-gap / runtime network isolation ------------------
    # In air-gap mode scanner data must come only from baked/local
    # files. Trivy must not refresh its DB, and Retire.js must never
    # attempt a download (the latter is also enforced downstream by
    # passing cfg.airgap as RetireClient(offline=...)).
    cfg.airgap = bool(s.airgap)
    if cfg.airgap:
        cfg.sca_offline_scan = True
        cfg.client_library_retire_enabled = False

    # --- Nuclei OAST routing -----------------------------------
    # Cloud env overrides the YAML so we can point every blind
    # template at a self-hosted Interactsh-compatible server.
        logger.info(
            "Air-gap enabled for cloud DAST: Trivy offline, "
            "Retire.js downloads disabled",
        )
    return cfg


def _llm_display_label(s) -> str:
    """Return a report-friendly engine label matching the config."""
    if not s.llm_enabled:
        return "none (evidence-only)"
    if s.llm_provider == "openai":
        base = (s.llm_base_url or "").lower()
        if "openrouter" in base:
            return f"openrouter ({s.llm_model})"
        if "groq" in base:
            return f"groq ({s.llm_model})"
        if "openai" in base:
            return f"openai ({s.llm_model})"
        return f"openai-compatible ({s.llm_model})"
    return f"ollama ({s.llm_model})"


def _build_client():
    """Build the LLM client from current settings."""
    s = get_settings()
    return build_llm_client(
        provider=s.llm_provider,
        ollama_host=s.ollama_host,
        ollama_model=s.llm_model,
        openai_base_url=s.llm_base_url,
        openai_api_key=s.llm_api_key,
        openai_model=s.llm_model,
        model_triage=s.llm_model_triage,
        model_patch=s.llm_model_patch,
        model_summary=s.llm_model_summary,
        model_dast=s.llm_model_dast,
        context_window=s.llm_context_window,
        temperature=s.llm_temperature,
        timeout=max(30, s.llm_timeout_ms // 1000),
        max_retries=s.llm_max_retries,
    )


class _NoopProgress:
    def __init__(self, *a, **kw): pass
    def start(self, *a, **kw): pass
    def update(self, *a, **kw): pass
    def finish(self, *a, **kw): pass
    def banner(self, *a, **kw): pass
    def stop(self, *a, **kw): pass


async def run_sast(
    target_dir: Path,
    output_dir: Path,
    progress_cb=None,
    display_name: str = "",
) -> ScanSummary:
    """Run SAST against an extracted source tree.

    SAST has no OOB path. This function is unchanged from the
    pre-OOB version except for docstring.
    """
    from sast.orchestrator import SastOrchestrator

    cfg = _build_sast_config(output_dir)
    s = get_settings()

    display_target = (display_name or "").strip()
    if not display_target:
        display_target = getattr(target_dir, "name", "") or "src"
    cfg.report_display_target = display_target
    cfg.report_llm_display = _llm_display_label(s)

    llm = None
    if s.llm_enabled:
        try:
            llm = _build_client()
            ok, msg = llm.health_check()
            if ok:
                logger.info("SAST LLM ready: %s", msg)
            else:
                logger.info(
                    "SAST LLM unavailable: %s — evidence-only", msg,
                )
                llm = None
        except Exception as e:
            logger.warning("SAST LLM init failed: %s", e)
            llm = None

    orch = SastOrchestrator(
        config=cfg,
        llm_client=llm,
        enable_llm=True,
        progress=progress_cb or _NoopProgress(),
    )
    return await asyncio.to_thread(
        orch.run, str(target_dir), None, True,
    )


def _load_auth_config(scan_config: Optional[dict] = None):
    """Return an AuthConfig for this scan, or None.

    A per-scan auth block submitted through the GUI takes priority.
    Otherwise a deployment-wide SCANNER_AUTH_CONFIG_PATH may point at
    a mounted YAML. Both work in every deployment mode — authentication
    is a scanning capability, not an enterprise-only feature. A failure
    logs clearly and degrades to an anonymous scan.
    """
    from dast.auth import auth_config_from_dict
    from cloud.services.scan_config import unseal_auth

    auth_dict = unseal_auth(scan_config)
    if auth_dict:
        try:
            auth = auth_config_from_dict(auth_dict)
            logger.info(
                "Per-scan auth config loaded (type=%s)", auth.type,
            )
            return auth
        except Exception as e:
            logger.warning(
                "Invalid per-scan auth config: %s — anonymous scan", e,
            )
            return None

    path = str(
        getattr(get_settings(), "auth_config_path", "") or "",
    ).strip()
    if not path:
        logger.debug("No auth config supplied; DAST scan is anonymous.")
        return None

    try:
        from dast.auth import load_auth_config
        auth = load_auth_config(path)
        logger.info(
            "Auth config loaded from %s (type=%s)", path, auth.type,
        )
        return auth
    except Exception as e:
        logger.warning(
            "Could not load auth config %s: %s — "
            "continuing unauthenticated.", path, e,
        )
        return None


async def run_dast(
    target_url: str,
    output_dir: Path,
    progress_cb=None,
    scan_id: str = "",
    scan_config: Optional[dict] = None,
) -> ScanSummary:
    """Run DAST against a live target.

    ``scan_id`` is optional. When supplied, it is set on the
    ``DastConfig`` as ``_scan_id`` so the OOB correlator can key
    its store by scan. When omitted (ad-hoc CLI-style calls), the
    correlator falls back to ``"unknown"`` and OOB still works
    within the process — the store just isn't scan-scoped.
    """
    from dast.scanner import DastScanner

    cfg = _build_dast_config(output_dir, scan_config=scan_config)

    # Explicitly assign the scan_id so the OOB correlator
    # correctly scopes its storage.
    if scan_id:
        cfg._scan_id = scan_id
        
    s = get_settings()
    cfg.report_llm_display = _llm_display_label(s)

    llm = None
    if s.llm_enabled:
        try:
            llm = _build_client()
            ok, msg = llm.health_check()
            if ok:
                logger.info("DAST LLM ready: %s", msg)
            else:
                logger.info(
                    "DAST LLM unavailable: %s — evidence-only", msg,
                )
                llm = None
        except Exception as e:
            logger.warning("DAST LLM init failed: %s", e)
            llm = None

    scanner = DastScanner(
        config=cfg,
        llm_client=llm,
        auth=_load_auth_config(scan_config),
        progress=progress_cb or _NoopProgress(),
    )
    return await scanner.scan(
        target_url=target_url,
        scan_type="all",
        output_pdf=None,
        write_html=False,
        write_json=True,
        write_pdf=True,
    )


async def run_combined(
    target_dir: Path,
    target_url: str,
    output_dir: Path,
    progress_cb=None,
    display_name: str = "",
    scan_id: str = "",
    scan_config: Optional[dict] = None,
) -> ScanSummary:
    """Run SAST on source and DAST on URL, then merge.

    ``scan_id`` is passed through to ``run_dast`` only. The SAST
    leg has no OOB path, so it does not need the ID.
    """
    logger.info("Combined: running SAST on %s", target_dir)
    sast_summary = await run_sast(
        target_dir, output_dir,
        progress_cb=progress_cb,
        display_name=display_name,
    )

    logger.info("Combined: running DAST against %s", target_url)
    try:
        dast_summary = await run_dast(
            target_url, output_dir,
            progress_cb=progress_cb,
            scan_id=scan_id,
            scan_config=scan_config,
        )
    except Exception as e:
        logger.exception("DAST leg failed; returning SAST-only: %s", e)
        return sast_summary

    merged = _merge_summaries(sast_summary, dast_summary)
    logger.info(
        "Combined: merged %d SAST + %d DAST = %d findings",
        len(sast_summary.findings or []),
        len(dast_summary.findings or []),
        len(merged.findings or []),
    )
    return merged


def _merge_summaries(sast: ScanSummary, dast: ScanSummary) -> ScanSummary:
    from datetime import datetime

    findings = list(sast.findings or []) + list(dast.findings or [])

    merged = ScanSummary(
        target=f"{sast.target} + {dast.target}",
        scan_type="COMBINED",
        scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        duration_seconds=(
            (sast.duration_seconds or 0) + (dast.duration_seconds or 0)
        ),
        total_findings=len(findings),
        findings=findings,
        pages_scanned=getattr(dast, "pages_scanned", 0),
        files_scanned=getattr(sast, "files_scanned", 0),
        warnings=list(sast.warnings or []) + list(dast.warnings or []),
        llm_provider=sast.llm_provider,
    )
    merged.recompute_counts()
    return merged