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


``run_dast`` and ``run_combined`` accept an optional ``scan_id``,
which is set on the ``DastConfig`` as ``_scan_id``.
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
    cfg.ollama_host = (getattr(s, "llm_base_url", "") or s.ollama_host)
    return cfg


def _build_dast_config(
    output_dir: Path, scan_config: Optional[dict] = None,
):
    """Build a DastConfig, preferring dastconfig.yaml over defaults.

    Two cloud-specific overrides that always win over the yaml:
    the report output directory and ``headless_mode`` (the cloud
    worker has no display, so headless is mandatory).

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
    cfg.ollama_host = (getattr(s, "llm_base_url", "") or s.ollama_host)
    cfg.ollama_api_url = (
        (getattr(s, "llm_base_url", "") or s.ollama_host).rstrip("/") + "/api/generate"
        if (getattr(s, "llm_base_url", "") or s.ollama_host) else ""
    )
    cfg.headless_mode = True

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
    # --- Air-gap / runtime network isolation ------------------
    # In air-gap mode scanner data must come only from baked/local
    # files. Trivy must not refresh its DB, and Retire.js must never
    # attempt a download (the latter is also enforced downstream by
    # passing cfg.airgap as RetireClient(offline=...)).
    cfg.airgap = bool(s.airgap)
    if cfg.airgap:
        cfg.sca_offline_scan = True
        cfg.client_library_retire_enabled = False

        logger.info(
            "Air-gap enabled for cloud DAST: Trivy offline, "
            "Retire.js downloads disabled",
        )
    return cfg


def _default_model_cfg():
    """Load sastconfig.yaml for callers that have no active config."""
    yaml_path = _find_config_file("sastconfig.yaml")
    if yaml_path is None:
        return None
    try:
        from config.settings import load_sast_config
        return load_sast_config(yaml_path)
    except Exception as e:
        logger.warning("Could not load %s for LLM models: %s", yaml_path, e)
        return None


def _explicit_llm_setting(s, name: str):
    """Return a settings value only when it was explicitly configured.

    Pydantic fills every field with a default, so a plain ``getattr``
    cannot tell "user set SCANNER_LLM_MODEL" from "built-in default".
    Config files own the model names by default; an explicit .env /
    environment value wins.
    """
    from cloud.settings import Settings
    value = getattr(s, name, None)
    default = Settings.model_fields[name].default
    return value if value not in (None, "", default) else None


def _model_for(s, cfg=None, purpose: str | None = None) -> str:
    """Resolve a model name: explicit .env first, then config file."""
    env_name = "llm_model" if not purpose else f"llm_model_{purpose}"
    explicit = _explicit_llm_setting(s, env_name)
    if explicit:
        return explicit
    cfg_name = "ollama_model" if not purpose else f"ollama_model_{purpose}"
    if cfg is not None:
        value = getattr(cfg, cfg_name, "") or ""
        if value:
            return value
    return getattr(s, env_name, "") or "deepseek-coder-v2:16b"


def _llm_display_label(s, cfg=None, purpose: str | None = None) -> str:
    """Return a report-friendly engine label matching the resolved model."""
    if not s.llm_enabled:
        return "none (evidence-only)"
    model = _model_for(s, cfg, purpose)
    if s.llm_provider == "openai":
        base = (s.llm_base_url or "").lower()
        if "openrouter" in base:
            return f"openrouter ({model})"
        if "groq" in base:
            return f"groq ({model})"
        if "openai" in base:
            return f"openai ({model})"
        return f"openai-compatible ({model})"
    return f"ollama ({model})"


def _build_client(cfg=None):
    """Build the LLM client from settings + the active config file.

    Model names come from sastconfig.yaml / dastconfig.yaml by default;
    an explicit SCANNER_LLM_MODEL* value in .env overrides them.
    """
    s = get_settings()
    return build_llm_client(
        provider=s.llm_provider,
        ollama_host=(getattr(s, "llm_base_url", "") or s.ollama_host),
        ollama_model=_model_for(s, cfg),
        openai_base_url=s.llm_base_url,
        openai_api_key=s.llm_api_key,
        openai_model=_model_for(s, cfg),
        model_triage=_model_for(s, cfg, "triage"),
        model_patch=_model_for(s, cfg, "patch"),
        model_summary=_model_for(s, cfg, "summary"),
        model_dast=_model_for(s, cfg, "dast"),
        context_window=s.llm_context_window,
        temperature=s.llm_temperature,
        timeout=max(30, (
            int(getattr(cfg, "ollama_timeout_ms", 0) or s.llm_timeout_ms)
            if cfg else s.llm_timeout_ms
        ) // 1000),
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
    only: Optional[str] = None,
) -> ScanSummary:
    """Run SAST against an extracted source tree.

    """
    from sast.orchestrator import SastOrchestrator

    cfg = _build_sast_config(output_dir)
    s = get_settings()

    display_target = (display_name or "").strip()
    if not display_target:
        display_target = getattr(target_dir, "name", "") or "src"
    cfg.report_display_target = display_target
    cfg.report_llm_display = _llm_display_label(s, cfg, purpose="triage")

    # Standalone SCA/secrets rely on scanner signatures; LLM
    # triage (SAST-oriented code analysis) adds delay and no value.
    standalone = only in ("sca", "secrets")
    llm = None
    if s.llm_enabled and not standalone:
        try:
            llm = _build_client(cfg)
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

    # Standalone SCA / secrets scans run only their own engine.
    no_sast = standalone
    no_sca = only == "secrets"
    no_secrets = only == "sca"
    if only == "sca":
        cfg.sca_scanners = ["vuln"]

    orch = SastOrchestrator(
        config=cfg,
        no_sast=no_sast,
        no_sca=no_sca,
        no_secrets=no_secrets,
        llm_client=llm,
        enable_llm=not standalone,
        progress=progress_cb or _NoopProgress(),
    )
    # standalone_llm
    report_title = None
    if only == "sca":
        report_title = "Software Composition Analysis Report"
    elif only == "secrets":
        report_title = "Secrets Detection Report"
    summary = await asyncio.to_thread(
        lambda: orch.run(
            str(target_dir), output_pdf=None, write_json=True,
            write_sarif=True, write_pdf=True,
            report_title=report_title,
        ),
    )
    if only:
        summary.scan_type = only.upper()
    return summary


async def run_image(
    target: str,
    output_dir: Path,
    progress_cb=None,
    scan_id: str = "",
    scan_config: Optional[dict] = None,
) -> ScanSummary:
    """Scan a container image reference with Trivy and write reports."""
    from datetime import datetime, timezone

    from core.models import ScanSummary
    from sast.orchestrator import SastOrchestrator
    from sast.runners.image_runner import ImageRunner

    progress = progress_cb or _NoopProgress()
    progress.start("Container image scan")
    if scan_id:
        # keep signature symmetric with other runners
        pass
    cfg = _build_sast_config(output_dir)
    cfg.report_llm_display = _llm_display_label(get_settings(), cfg)
    if not ImageRunner.is_available():
        raise RuntimeError("Trivy is required for image scanning")
    _img = ImageRunner(scan_timeout=int(getattr(cfg, "sca_scan_timeout", 1800)))
    findings = await asyncio.to_thread(_img.run, target)
    summary = ScanSummary(
        target=target,
        scan_type="image",
        scan_date=datetime.now(timezone.utc).isoformat(),
        findings=findings,
        raw_findings_count=len(findings),
        llm_provider="none",
    )
    summary.sbom_components = list(getattr(_img, 'last_components', []) or [])
    summary.recompute_counts()
    progress.finish(f"{len(findings)} finding(s)")

    orch = SastOrchestrator(
        config=cfg, llm_client=None, enable_llm=False, progress=progress,
    )
    pdf = output_dir / "report-image.pdf"
    orch._write_pdf(summary, str(pdf),
                    title="Container Image Security Report")
    orch._write_json(summary, str(pdf))
    orch._write_sarif(summary, str(pdf))
    return summary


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

    ``scan_id`` is optional; when supplied it is set on the
    ``DastConfig`` as ``_scan_id``.
    """
    from dast.scanner import DastScanner

    cfg = _build_dast_config(output_dir, scan_config=scan_config)

    if scan_id:
        cfg._scan_id = scan_id
        
    s = get_settings()
    cfg.report_llm_display = _llm_display_label(s, cfg, purpose="dast")

    llm = None
    if s.llm_enabled:
        try:
            llm = _build_client(cfg)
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

    ``scan_id`` is passed through to ``run_dast`` only.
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
    merged.sbom_components = list(getattr(sast, 'sbom_components', []) or [])
    merged.recompute_counts()
    return merged

async def run_iac(
    target_dir: Path,
    output_dir: Path,
    progress_cb=None,
    display_name: str = "",
) -> ScanSummary:
    """Scan infrastructure-as-code files with Checkov."""
    from datetime import datetime, timezone
    from core.models import ScanSummary
    from sast.runners.checkov_runner import CheckovRunner

    progress = progress_cb or _NoopProgress()
    progress.start("Checkov (IaC)")
    if not CheckovRunner.is_available():
        raise RuntimeError("Checkov is required for IaC scanning (pip install checkov)")
    cfg = _build_sast_config(output_dir)
    findings = await asyncio.to_thread(
        CheckovRunner(
            scan_timeout=int(getattr(cfg, "sca_scan_timeout", 1800)),
        ).run,
        str(target_dir),
    )
    summary = ScanSummary(
        target=display_name or str(target_dir),
        scan_type="iac",
        scan_date=datetime.now(timezone.utc).isoformat(),
        findings=findings,
        raw_findings_count=len(findings),
        llm_provider="none",
    )
    summary.recompute_counts()
    progress.finish(f"{len(findings)} finding(s)")
    orch = SastOrchestrator(config=cfg, llm_client=None, enable_llm=False, progress=progress)
    pdf = output_dir / "report-iac.pdf"
    orch._write_pdf(summary, str(pdf), title="Infrastructure as Code Security Report")
    orch._write_json(summary, str(pdf))
    orch._write_sarif(summary, str(pdf))
    return summary

