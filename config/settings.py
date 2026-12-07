"""Typed configuration loaders.

Both SAST and DAST configs are YAML. Filenames are sastconfig.yaml
and dastconfig.yaml.

Display overrides
-----------------
``report_display_target`` and ``report_llm_display`` are optional
strings the worker sets before running a scan.

Semgrep config strategy
-----------------------
``semgrep_configs`` is the *universal* pack list — always loaded.

``semgrep_language_packs`` maps a detected source language to its
Semgrep registry pack (``"python" -> "p/python"``). The
orchestrator loads only the packs whose language appears in the
target.

LLM provider selection
----------------------
``llm_provider`` selects the client implementation:

  * ``"ollama"`` (default) — local Ollama.
  * ``"openai"`` — any OpenAI-compatible endpoint.

Per-purpose model overrides are shared by both providers.

Secrets
-------
Any string value can use ``${env:NAME}`` to read from the process
environment. Missing variables expand to an empty string.

DAST request rate
-----------------
``requests_per_second`` and ``request_burst`` configure the shared
token-bucket limiter that throttles every outbound request.

OOB collaborator (out-of-band testing)
-------------------------------------
``OobConfig`` describes the collaborator integration. Disabled by
default. When ``enabled`` is False, the DAST scanner never imports
``dast.oob`` and never makes outbound calls to a collaborator.
"""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from core.exceptions import ConfigError

logger = logging.getLogger(__name__)


# ====================================================================
# Environment expansion
# ====================================================================
_ENV_RE = re.compile(r"\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_env(value: Any) -> str:
    """Expand ``${env:NAME}`` in a config string."""
    if value is None:
        return ""
    text = str(value)
    if "${env:" not in text:
        return text
    return _ENV_RE.sub(
        lambda m: os.environ.get(m.group(1), ""),
        text,
    )


# ====================================================================
# Defaults
# ====================================================================
_DEFAULT_UNIVERSAL_PACKS: List[str] = [
    "p/default",
    "p/ci",
    "p/secrets",
    "p/owasp-top-ten",
    "p/cwe-top-25",
]

_DEFAULT_LANGUAGE_PACKS: Dict[str, str] = {
    "python":     "p/python",
    "java":       "p/java",
    "csharp":     "p/csharp",
    "go":         "p/golang",
    "javascript": "p/javascript",
    "typescript": "p/typescript",
    "php":        "p/php",
    "ruby":       "p/ruby",
    "rust":       "p/rust",
    "kotlin":     "p/kotlin",
    "scala":      "p/scala",
    "swift":      "p/swift",
}


# ====================================================================
# Shared sub-configs
# ====================================================================
@dataclass
class OllamaFallbackConfig:
    host: str = ""
    model: str = ""
    model_triage: str = ""
    model_patch: str = ""
    model_summary: str = ""
    model_dast: str = ""


@dataclass
class ReachabilityConfig:
    """Static reachability filter for SAST findings."""
    enabled: bool = True
    languages: List[str] = field(default_factory=lambda: ["python"])


@dataclass
class BaselineConfig:
    """Diff-against-baseline support."""
    enabled: bool = True
    path: str = ""


@dataclass
class SuppressionConfig:
    """Per-project suppression file."""
    enabled: bool = True
    path: str = "sast-suppressions.yaml"


# ====================================================================
# SAST
# ====================================================================
@dataclass
class SastConfig:
    semgrep_configs: List[str] = field(
        default_factory=lambda: list(_DEFAULT_UNIVERSAL_PACKS)
    )
    semgrep_language_packs_enabled: bool = True
    semgrep_language_packs: Dict[str, str] = field(
        default_factory=lambda: dict(_DEFAULT_LANGUAGE_PACKS)
    )
    semgrep_use_pro: bool = True
    semgrep_auto_login: bool = True
    semgrep_install_pro: bool = True
    semgrep_fallback_to_oss: bool = True
    semgrep_timeout: int = 300
    semgrep_scan_timeout: int = 3600
    semgrep_max_target_bytes: int = 5_000_000
    semgrep_custom_rules_enabled: bool = True
    semgrep_jobs: int = 0
    semgrep_max_memory_mb: int = 0

    sca_enabled: bool = True
    sca_scanners: List[str] = field(
        default_factory=lambda: ["vuln", "secret"]
    )
    sca_severity: List[str] = field(
        default_factory=lambda: ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    )
    sca_ignore_unfixed: bool = False
    sca_scan_timeout: int = 1800
    sca_db_repository: str = "ghcr.io/aquasecurity/trivy-db:2"
    sca_java_db_repository: str = "ghcr.io/aquasecurity/trivy-java-db:1"
    sca_offline_scan: bool = False
    sca_extra_skip_dirs: List[str] = field(default_factory=list)
    sca_detection_priority: str = "precise"

    gitleaks_enabled: bool = True
    gitleaks_scan_timeout: int = 900
    gitleaks_config_path: str = ""
    gitleaks_scan_git_history: bool = False
    gitleaks_max_history_depth: int = 100
    gitleaks_skip_dirs: List[str] = field(default_factory=list)
    gitleaks_baseline_path: str = ""

    enable_bandit: bool = False
    enable_gosec: bool = False
    enable_brakeman: bool = False

    llm_provider: str = "ollama"
    llm_base_url: str = ""
    llm_api_key: str = ""

    ollama_model: str = "deepseek-coder-v2:16b"
    ollama_host: str = "http://localhost:11434"
    ollama_model_triage: str = ""
    ollama_model_patch: str = ""
    ollama_model_summary: str = ""
    ollama_model_dast: str = ""
    ollama_fallback_hosts: List[OllamaFallbackConfig] = field(
        default_factory=list
    )
    ollama_max_fallback_attempts: int = -1
    ollama_context_window: int = 16384
    ollama_temperature: float = 0.0
    ollama_timeout_ms: int = 600_000
    ollama_code_context_lines: int = 20
    ollama_max_retries: int = 3
    ollama_max_workers: int = 1
    ollama_cache_dir: str = "./.sast_cache"
    llm_min_severity_for_triage: str = "MEDIUM"
    llm_evidence_first: bool = False

    report_title: str = "Static Application Security Testing Report"
    report_company: str = ""
    report_author: str = "Fusen"
    report_output_dir: str = "./reports"
    report_include_false_positives: bool = False
    report_display_target: str = ""
    report_llm_display: str = ""

    scan_exclude_paths: List[str] = field(default_factory=list)

    reachability: ReachabilityConfig = field(
        default_factory=ReachabilityConfig
    )
    baseline: BaselineConfig = field(
        default_factory=BaselineConfig
    )
    suppression: SuppressionConfig = field(
        default_factory=SuppressionConfig
    )

    raw: Dict[str, Any] = field(default_factory=dict)


# ====================================================================
# DAST sub-configs
# ====================================================================
@dataclass
class WafEvasionConfig:
    enabled: bool = False
    level: str = "moderate"
    max_evasion_payloads_per_input: int = 6
    skip_destructive: bool = True
    force: bool = False
    detected_waf: str = ""

    # --- SQLi tamper (Phase 2) ---
    enable_sqli_tamper: bool = True

    # --- XSS WAF payloads (Phase 2) ---
    enable_xss_waf_payloads: bool = True

    # --- NEW: per-class level overrides ---
    # e.g. {"sqli": "aggressive", "xss": "aggressive",
    #       "ssrf": "light"}
    level_overrides: Dict[str, str] = field(default_factory=dict)

    # --- NEW: escalation threshold ---
    # How many independent WAF signals (header + cookie +
    # block-page + tech-stack) count as "confirmed" enough to
    # escalate the level to "aggressive". Default 2 means two of
    # four signals, which is the practical confidence floor.
    escalate_to_aggressive_at: int = 2


@dataclass
class OobConfig:
    """Out-of-band collaborator integration."""
    enabled: bool = False
    server_url: str = ""
    auth_token: str = ""
    oob_domain: str = ""
    poll_interval_seconds: int = 60
    poll_timeout_seconds: int = 1800
    store_path: str = "./.dast_oob_cache"
    classes: List[str] = field(
        default_factory=lambda: [
            "log4shell", "blind_xxe", "blind_ssrf",
            "blind_rce", "blind_sqli",
        ]
    )


# ====================================================================
# DAST
# ====================================================================
@dataclass
class DastConfig:
    # Profile selects which YAML preset was loaded (quick/normal/
    # deeper tiers). It drives the check-tier filter in the scanner;
    # every other knob still comes from the selected YAML file.
    profile: str = "normal"
    # Optional per-check overrides on top of the profile tier. Both are
    # lists of BaseCheck.name values, e.g. ["request-smuggling"].
    profile_enabled_checks: List[str] = field(default_factory=list)
    profile_disabled_checks: List[str] = field(default_factory=list)

    # Runtime air-gap switch. When True, scanner data is never fetched
    # from the network: Trivy uses its baked DB and Retire.js its baked
    # file. Cloud workers override this from SCANNER_AIRGAP.
    airgap: bool = False

    target_max_pages: int = 0
    target_max_depth: int = 4
    max_per_template: int = 1
    # Visit high-value pages first so a page-capped crawl spends its
    # budget on the most useful attack surface.
    prioritize_pages: bool = True
    navigation_timeout: int = 60000
    form_submit_timeout: int = 15000
    baseline_timeout: int = 12000
    spa_render_wait_ms: int = 800
    scan_max_duration_ms: int = 2_400_000

    requests_per_second: float = 5.0
    request_burst: int = 10

    max_payloads_per_input: int = 8
    inter_request_delay_ms: int = 500
    field_budget_ms: int = 30000

    timing_min_absolute_ms: int = 4000
    timing_min_delta_ms: int = 4000
    timing_min_ratio: float = 2.0
    slow_baseline_threshold_ms: int = 5000

    enable_llm: bool = True
    # DAST LLM-enrichment floor. dast/scanner.py reads this attribute;
    # without a real field the YAML key was silently ignored.
    llm_min_severity_for_enrichment: str = "MEDIUM"

    llm_provider: str = "ollama"
    llm_base_url: str = ""
    llm_api_key: str = ""

    ollama_api_url: str = "http://localhost:11434/api/generate"
    ollama_host: str = "http://localhost:11434"
    ollama_model: str = "deepseek-coder-v2:16b"
    ollama_model_triage: str = ""
    ollama_model_patch: str = ""
    ollama_model_summary: str = ""
    ollama_model_dast: str = ""
    ollama_fallback_hosts: List[OllamaFallbackConfig] = field(
        default_factory=list
    )
    ollama_max_fallback_attempts: int = -1
    ollama_context_window: int = 16384
    ollama_temperature: float = 0.0
    ollama_timeout_ms: int = 120_000
    ollama_max_retries: int = 3
    ollama_max_workers: int = 1

    headless_mode: bool = True
    slow_mo: int = 50
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    )
    accept_language: str = "en-US,en;q=0.9"
    ignore_https_errors: bool = True

    report_output_dir: str = "./reports"
    capture_poc_screenshots: bool = True
    write_sarif: bool = True
    report_display_target: str = ""
    report_llm_display: str = ""

    enable_csrf_check: bool = True
    enable_cookie_check: bool = True
    enable_cleartext_check: bool = True
    enable_open_redirect: bool = True
    enable_dir_listing: bool = True
    enable_backup_files: bool = True
    enable_info_disclosure: bool = True
    enable_method_override: bool = True
    enable_boolean_sqli: bool = True
    enable_union_sqli: bool = True
    enable_login_sqli: bool = True
    # Tries a small set of well-known default credentials against login
    # forms and API auth endpoints. Max 2 attempts per username, with
    # early exit on any lockout/rate-limit signal.
    enable_default_credentials: bool = True

    waf_evasion: WafEvasionConfig = field(
        default_factory=WafEvasionConfig
    )

    oob: OobConfig = field(default_factory=OobConfig)

    # Retained for config compatibility; the Nuclei stage is Enterprise-only.
    exploit_db_enabled: bool = False
    exploit_db_rate_limit: int = 50
    exploit_db_timeout_seconds: int = 300
    exploit_db_severities: str = "critical,high,medium"
    # Hard cap for the Nuclei request rate once a WAF is detected.
    nuclei_waf_rate_cap: int = 50

    # --- NEW: Nuclei plan options ---
    # Run headless templates (cloud consoles, JS-rendered logins).
    # Slower and heavier; off by default.
    exploit_db_include_headless: bool = False
    # Add `dast-*` subtags for classes our own DAST found nothing in.
    exploit_db_dast_fallback: bool = True
    # Include info/low severities when the plan contains
    # exposure-class buckets.
    exploit_db_include_info_for_cloud: bool = True
    # Self-hosted Interactsh-compatible server for Nuclei OAST traffic.
    # Empty = Nuclei's public oast.* servers. This must speak the
    # Interactsh protocol, not the scanner's custom OOB /api/poll API.
    nuclei_interactsh_server: str = ""
    nuclei_interactsh_token: str = ""
    # Hidden-parameter discovery (bounded per-endpoint name guessing).
    # Phase 1 concurrency: max independent checks running at once.
    parallel_checks: int = 4
    hidden_param_max_endpoints: int = 5
    # Opt-in hidden-path enumeration using the curated path list.
    hidden_path_enum: bool = False
    hidden_path_max: int = 100

    # Retained for config compatibility; the third-party corpus is Enterprise-only.
    enable_vendored_payloads: bool = False
    vendored_payloads_max_per_attack: int = 200

    _scan_id: str = "unknown"

    sca_enabled: bool = True
    sca_scanners: List[str] = field(default_factory=lambda: ["vuln"])
    sca_severity: List[str] = field(
        default_factory=lambda: ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    )
    sca_ignore_unfixed: bool = False
    sca_scan_timeout: int = 1800
    sca_db_repository: str = "ghcr.io/aquasecurity/trivy-db:2"
    sca_java_db_repository: str = "ghcr.io/aquasecurity/trivy-java-db:1"
    sca_offline_scan: bool = False
    sca_extra_skip_dirs: List[str] = field(default_factory=list)

    client_library_enabled: bool = True
    client_library_scope: str = "third_party"
    client_library_cache_dir: str = "./.dast_sca_cache"
    client_library_cache_ttl_hours: float = 6.0
    client_library_timeout_seconds: int = 30
    client_library_max_response_bytes: int = 5_000_000
    client_library_nvd_api_key: str = ""
    client_library_nvd_cache_ttl_hours: float = 168.0
    client_library_trivy_enabled: bool = True
    client_library_retire_enabled: bool = True
    client_library_osv_enabled: bool = False
    client_library_nvd_enabled: bool = False
    client_library_retire_db_path: str = ""
    client_library_retire_ttl_hours: float = 168.0

    enable_tech_detection: bool = True
    tech_detection_timeout_ms: int = 10000

    enable_wappalyzer: bool = True

    enable_bruteforce_params: bool = False


# ====================================================================
# Parsers
# ====================================================================
def _parse_fallback_hosts(raw: Any) -> List[OllamaFallbackConfig]:
    if not isinstance(raw, list):
        return []
    out: List[OllamaFallbackConfig] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        host = str(entry.get("host", "")).strip()
        if not host:
            continue
        out.append(OllamaFallbackConfig(
            host=host,
            model=str(entry.get("model", "")).strip(),
            model_triage=str(entry.get("model_triage", "")).strip(),
            model_patch=str(entry.get("model_patch", "")).strip(),
            model_summary=str(entry.get("model_summary", "")).strip(),
            model_dast=str(entry.get("model_dast", "")).strip(),
        ))
    return out


def _parse_reachability(raw: Any) -> ReachabilityConfig:
    if not isinstance(raw, dict):
        return ReachabilityConfig()
    langs_raw = raw.get("languages")
    langs: List[str] = []
    if isinstance(langs_raw, list):
        langs = [
            str(x).strip().lower()
            for x in langs_raw if str(x).strip()
        ]
    if not langs:
        langs = ["python"]
    return ReachabilityConfig(
        enabled=bool(raw.get("enabled", True)),
        languages=langs,
    )


def _parse_baseline(raw: Any) -> BaselineConfig:
    if not isinstance(raw, dict):
        return BaselineConfig()
    return BaselineConfig(
        enabled=bool(raw.get("enabled", True)),
        path=str(raw.get("path", "")).strip(),
    )


def _parse_suppression(raw: Any) -> SuppressionConfig:
    if not isinstance(raw, dict):
        return SuppressionConfig()
    return SuppressionConfig(
        enabled=bool(raw.get("enabled", True)),
        path=str(raw.get(
            "path", "sast-suppressions.yaml",
        )).strip(),
    )


def _parse_language_packs(raw: Any) -> Optional[Dict[str, str]]:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        return None
    out: Dict[str, str] = {}
    for k, v in raw.items():
        key = str(k).strip().lower()
        val = str(v).strip()
        if key and val:
            out[key] = val
    return out


def _parse_oob(raw: Any) -> OobConfig:
    if not isinstance(raw, dict):
        return OobConfig()

    enabled = bool(raw.get("enabled", False))
    server_url = str(raw.get("server_url", "")).strip()
    auth_token = _expand_env(raw.get("auth_token", "")).strip()
    oob_domain = _expand_env(raw.get("oob_domain", "")).strip()

    store_path = str(raw.get(
        "store_path", "./.dast_oob_cache",
    )).strip()

    try:
        poll_interval = int(
            raw.get("poll_interval_seconds", 60)
        )
    except (TypeError, ValueError):
        poll_interval = 60
    try:
        poll_timeout = int(
            raw.get("poll_timeout_seconds", 1800)
        )
    except (TypeError, ValueError):
        poll_timeout = 1800

    classes_raw = raw.get("classes", None)
    if isinstance(classes_raw, list) and classes_raw:
        classes = [
            str(c).strip().lower() for c in classes_raw
            if str(c).strip()
        ]
    else:
        classes = [
            "log4shell", "blind_xxe", "blind_ssrf",
            "blind_rce", "blind_sqli",
        ]

    return OobConfig(
        enabled=enabled,
        server_url=server_url,
        auth_token=auth_token,
        oob_domain=oob_domain,
        poll_interval_seconds=poll_interval,
        poll_timeout_seconds=poll_timeout,
        store_path=store_path,
        classes=classes,
    )


# ====================================================================
# SAST loader
# ====================================================================
def load_sast_config(path: str | Path) -> SastConfig:
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"SAST config not found: {path}")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"Invalid YAML in {path}: {e}") from e

    sem = data.get("semgrep", {}) or {}
    sca = data.get("sca", {}) or {}
    gl = data.get("gitleaks", {}) or {}
    rep = data.get("report", {}) or {}
    scan = data.get("scan", {}) or {}

    oll = data.get("llm") or data.get("ollama") or {}

    universal = list(sem.get("configs", _DEFAULT_UNIVERSAL_PACKS))
    lang_packs_enabled = bool(
        sem.get("language_packs_enabled", True)
    )
    parsed_lang_packs = _parse_language_packs(
        sem.get("language_packs", None)
    )
    if parsed_lang_packs is None:
        lang_packs = dict(_DEFAULT_LANGUAGE_PACKS)
    else:
        lang_packs = parsed_lang_packs

    llm_provider = str(
        oll.get("provider", "ollama")
    ).strip().lower() or "ollama"
    llm_base_url = _expand_env(oll.get("base_url", "")).strip()
    llm_api_key = _expand_env(oll.get("api_key", "")).strip()

    return SastConfig(
        semgrep_configs=universal,
        semgrep_language_packs_enabled=lang_packs_enabled,
        semgrep_language_packs=lang_packs,
        semgrep_use_pro=bool(sem.get("use_pro", True)),
        semgrep_auto_login=bool(sem.get("auto_login", True)),
        semgrep_install_pro=bool(sem.get("install_pro", True)),
        semgrep_fallback_to_oss=bool(
            sem.get("fallback_to_oss", True)
        ),
        semgrep_timeout=int(sem.get("timeout", 300)),
        semgrep_scan_timeout=int(sem.get("scan_timeout", 3600)),
        semgrep_max_target_bytes=int(
            sem.get("max_target_bytes", 5_000_000)
        ),
        semgrep_custom_rules_enabled=bool(
            sem.get("custom_rules_enabled", True)
        ),
        semgrep_jobs=int(sem.get("jobs", 0)),
        semgrep_max_memory_mb=int(sem.get("max_memory_mb", 0)),

        sca_enabled=bool(sca.get("enabled", True)),
        sca_scanners=list(sca.get("scanners", ["vuln", "secret"])),
        sca_severity=list(sca.get("severity", [
            "CRITICAL", "HIGH", "MEDIUM", "LOW",
        ])),
        sca_ignore_unfixed=bool(sca.get("ignore_unfixed", False)),
        sca_scan_timeout=int(sca.get("scan_timeout", 1800)),
        sca_db_repository=str(sca.get("db_repository",
            "ghcr.io/aquasecurity/trivy-db:2")),
        sca_java_db_repository=str(sca.get("java_db_repository",
            "ghcr.io/aquasecurity/trivy-java-db:1")),
        sca_offline_scan=bool(sca.get("offline_scan", False)),
        sca_extra_skip_dirs=list(sca.get("extra_skip_dirs", [])),
        sca_detection_priority=str(sca.get(
            "detection_priority", "precise",
        )).strip().lower(),

        gitleaks_enabled=bool(gl.get("enabled", True)),
        gitleaks_scan_timeout=int(gl.get("scan_timeout", 900)),
        gitleaks_config_path=str(gl.get("config_path", "")),
        gitleaks_scan_git_history=bool(
            gl.get("scan_git_history", False)
        ),
        gitleaks_max_history_depth=int(
            gl.get("max_history_depth", 100)
        ),
        gitleaks_skip_dirs=list(gl.get("skip_dirs", [])),
        gitleaks_baseline_path=str(
            gl.get("baseline_path", "")
        ).strip(),

        llm_provider=llm_provider,
        llm_base_url=llm_base_url,
        llm_api_key=llm_api_key,

        ollama_model=str(oll.get(
            "model", "deepseek-coder-v2:16b",
        )),
        ollama_host=str(oll.get(
            "host", "http://localhost:11434",
        )),
        ollama_model_triage=str(
            oll.get("model_triage", "")
        ).strip(),
        ollama_model_patch=str(
            oll.get("model_patch", "")
        ).strip(),
        ollama_model_summary=str(
            oll.get("model_summary", "")
        ).strip(),
        ollama_model_dast=str(
            oll.get("model_dast", "")
        ).strip(),
        ollama_fallback_hosts=_parse_fallback_hosts(
            oll.get("fallback_hosts", [])
        ),
        ollama_max_fallback_attempts=int(
            oll.get("max_fallback_attempts", -1)
        ),
        ollama_context_window=int(
            oll.get("context_window", 16384)
        ),
        ollama_temperature=float(oll.get("temperature", 0.0)),
        ollama_timeout_ms=int(oll.get("timeout_ms", 600_000)),
        ollama_code_context_lines=int(
            oll.get("code_context_lines", 20)
        ),
        ollama_max_retries=int(oll.get("max_retries", 3)),
        ollama_max_workers=int(oll.get("max_workers", 1)),
        ollama_cache_dir=str(oll.get(
            "cache_dir", "./.sast_cache",
        )),
        llm_min_severity_for_triage=str(oll.get(
            "min_severity_for_triage", "MEDIUM",
        )).strip().upper(),
        llm_evidence_first=bool(oll.get("evidence_first", False)),

        report_title=str(rep.get(
            "title", "Static Application Security Testing Report",
        )),
        report_company=str(rep.get("company", "")),
        report_author=str(rep.get("author", "Fusen")),
        report_output_dir=str(rep.get(
            "output_dir", "./reports",
        )),
        report_include_false_positives=bool(
            rep.get("include_false_positives", False)
        ),
        scan_exclude_paths=list(scan.get("exclude_paths", [])),

        reachability=_parse_reachability(
            data.get("reachability", {})
        ),
        baseline=_parse_baseline(data.get("baseline", {})),
        suppression=_parse_suppression(
            data.get("suppression", {})
        ),
        enable_bandit=bool(
            data.get("tools", {}).get("bandit_enabled", True)
        ),
        enable_gosec=bool(
            data.get("tools", {}).get("gosec_enabled", True)
        ),
        enable_brakeman=bool(
            data.get("tools", {}).get("brakeman_enabled", True)
        ),
        raw=data,
    )


# ====================================================================
# DAST loader
# ====================================================================
def load_dast_config(path: str | Path) -> DastConfig:
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"DAST config not found: {path}")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"Invalid YAML in {path}: {e}") from e

    crawl = data.get("crawl", {}) or {}
    payloads = data.get("payloads", {}) or {}
    timing = data.get("timing", {}) or {}
    llm = data.get("llm", {}) or {}
    browser = data.get("browser", {}) or {}
    report = data.get("report", {}) or {}
    checks = data.get("checks", {}) or {}
    waf = data.get("waf_evasion", {}) or {}
    sca = data.get("sca", {}) or {}
    cl = data.get("client_libraries", {}) or {}
    # Some shipped configs nest this block under ``crawl``. Accept both
    # shapes so the YAML values are not silently replaced by defaults.
    tech = data.get("tech_detection", {}) or {}
    if not tech:
        tech = (data.get("crawl", {}) or {}).get("tech_detection", {}) or {}
    oob_raw = data.get("oob", {}) or {}

    target_max_pages = int(crawl.get("target_max_pages", 0))
    scan_max_duration_ms = int(
        crawl.get("scan_max_duration_ms", 2_400_000)
    )
    if target_max_pages == 0 and scan_max_duration_ms <= 0:
        raise ConfigError(
            "crawl.scan_max_duration_ms must be > 0 when "
            "crawl.target_max_pages is 0 (unlimited crawl)."
        )

    raw_api_url = str(llm.get("api_url", "") or "").strip()
    raw_host = str(llm.get("host", "") or "").strip()
    if raw_host:
        llm_host = raw_host
    elif raw_api_url:
        llm_host = raw_api_url
        if "/api/" in llm_host:
            llm_host = llm_host.split("/api/", 1)[0]
        if not llm_host.startswith(("http://", "https://")):
            llm_host = "http://" + llm_host
    else:
        llm_host = "http://localhost:11434"

    llm_provider = str(
        llm.get("provider", "ollama")
    ).strip().lower() or "ollama"
    llm_base_url = _expand_env(llm.get("base_url", "")).strip()
    llm_api_key = _expand_env(llm.get("api_key", "")).strip()

    profile = str(data.get("profile", "normal")).strip().lower()
    if profile not in {"quick", "normal"}:
        raise ConfigError(
            f"Unknown DAST profile {profile!r}. "
            "Expected one of: quick, normal."
        )

    return DastConfig(
        profile=profile,
        airgap=bool(data.get("airgap", False)),
        profile_enabled_checks=[
            str(x).strip() for x in (
                data.get("profile_enabled_checks", []) or []
            ) if str(x).strip()
        ],
        profile_disabled_checks=[
            str(x).strip() for x in (
                data.get("profile_disabled_checks", []) or []
            ) if str(x).strip()
        ],
        target_max_pages=target_max_pages,
        target_max_depth=int(crawl.get("target_max_depth", 4)),
        max_per_template=int(crawl.get("max_per_template", 1)),
        prioritize_pages=bool(crawl.get("prioritize_pages", True)),
        navigation_timeout=int(
            crawl.get("navigation_timeout_ms", 60000)
        ),
        form_submit_timeout=int(
            crawl.get("form_submit_timeout_ms", 15000)
        ),
        baseline_timeout=int(
            crawl.get("baseline_timeout_ms", 12000)
        ),
        spa_render_wait_ms=int(
            crawl.get("spa_render_wait_ms", 800)
        ),
        scan_max_duration_ms=scan_max_duration_ms,

        parallel_checks=int(data.get("parallel_checks", 4)),
        hidden_param_max_endpoints=int(
            data.get("hidden_param_max_endpoints", 5)
        ),
        hidden_path_enum=bool(crawl.get("hidden_path_enum", False)),
        hidden_path_max=int(crawl.get("hidden_path_max", 100)),
        requests_per_second=float(
            crawl.get("requests_per_second", 5.0)
        ),
        request_burst=int(crawl.get("request_burst", 10)),

        max_payloads_per_input=int(
            payloads.get("max_payloads_per_input", 8)
        ),
        inter_request_delay_ms=int(
            payloads.get("inter_request_delay_ms", 500)
        ),
        field_budget_ms=int(
            payloads.get("field_budget_ms", 30000)
        ),

        timing_min_absolute_ms=int(
            timing.get("timing_min_absolute_ms", 4000)
        ),
        timing_min_delta_ms=int(
            timing.get("timing_min_delta_ms", 4000)
        ),
        timing_min_ratio=float(
            timing.get("timing_min_ratio", 2.0)
        ),
        slow_baseline_threshold_ms=int(
            timing.get("slow_baseline_threshold_ms", 5000)
        ),

        enable_llm=bool(llm.get("enable", True)),
        llm_min_severity_for_enrichment=str(
            llm.get("min_severity_for_enrichment", "MEDIUM")
        ).strip().upper(),

        llm_provider=llm_provider,
        llm_base_url=llm_base_url,
        llm_api_key=llm_api_key,

        ollama_api_url=str(llm.get(
            "api_url", "http://localhost:11434/api/generate",
        )),
        ollama_host=llm_host,

        ollama_model=str(llm.get(
            "model", "deepseek-coder-v2:16b",
        )),
        ollama_model_triage=str(
            llm.get("model_triage", "")
        ).strip(),
        ollama_model_patch=str(
            llm.get("model_patch", "")
        ).strip(),
        ollama_model_summary=str(
            llm.get("model_summary", "")
        ).strip(),
        ollama_model_dast=str(
            llm.get("model_dast", "")
        ).strip(),
        ollama_fallback_hosts=_parse_fallback_hosts(
            llm.get("fallback_hosts", [])
        ),
        ollama_max_fallback_attempts=int(
            llm.get("max_fallback_attempts", -1)
        ),
        ollama_context_window=int(
            llm.get("context_window", 16384)
        ),
        ollama_temperature=float(llm.get("temperature", 0.0)),
        ollama_timeout_ms=int(llm.get("timeout_ms", 120_000)),
        ollama_max_retries=int(llm.get("max_retries", 3)),
        ollama_max_workers=int(llm.get("max_workers", 1)),

        headless_mode=bool(browser.get("headless", True)),
        slow_mo=int(browser.get("slow_mo", 50)),
        user_agent=str(browser.get(
            "user_agent", DastConfig.user_agent,
        )),
        accept_language=str(browser.get(
            "accept_language", "en-US,en;q=0.9",
        )),
        ignore_https_errors=bool(
            browser.get("ignore_https_errors", True)
        ),

        report_output_dir=str(
            report.get("output_dir", "./reports")
        ),
        capture_poc_screenshots=bool(
            report.get("capture_poc_screenshots", True)
        ),
        write_sarif=bool(report.get("write_sarif", True)),

        enable_csrf_check=bool(
            checks.get("enable_csrf_check", True)
        ),
        enable_cookie_check=bool(
            checks.get("enable_cookie_check", True)
        ),
        enable_cleartext_check=bool(
            checks.get("enable_cleartext_check", True)
        ),
        enable_open_redirect=bool(
            checks.get("enable_open_redirect", True)
        ),
        enable_dir_listing=bool(
            checks.get("enable_dir_listing", True)
        ),
        enable_backup_files=bool(
            checks.get("enable_backup_files", True)
        ),
        enable_info_disclosure=bool(
            checks.get("enable_info_disclosure", True)
        ),
        enable_method_override=bool(
            checks.get("enable_method_override", True)
        ),
        enable_boolean_sqli=bool(
            checks.get("enable_boolean_sqli", True)
        ),
        enable_union_sqli=bool(
            checks.get("enable_union_sqli", True)
        ),
        enable_login_sqli=bool(
            checks.get("enable_login_sqli", True)
        ),
        enable_default_credentials=bool(
            checks.get("enable_default_credentials", True)
        ),
        enable_wappalyzer=bool(
            checks.get("enable_wappalyzer", True)
        ),
        enable_bruteforce_params=bool(
            checks.get("enable_bruteforce_params", False)
        ),
        exploit_db_enabled=bool(
            data.get("exploit_db", {}).get("enabled", False)
        ),
        exploit_db_rate_limit=int(
            data.get("exploit_db", {}).get("rate_limit", 50)
        ),
        exploit_db_timeout_seconds=int(
            data.get("exploit_db", {}).get("timeout_seconds", 300)
        ),
        nuclei_waf_rate_cap=int(
            data.get("exploit_db", {}).get("waf_rate_cap", 50)
        ),
        exploit_db_severities=str(
            data.get("exploit_db", {}).get(
                "severities", "critical,high,medium",
            )
        ),
        # --- NEW ---
        exploit_db_include_headless=bool(
            data.get("exploit_db", {}).get("include_headless", False)
        ),
        exploit_db_dast_fallback=bool(
            data.get("exploit_db", {}).get("dast_fallback", True)
        ),
        exploit_db_include_info_for_cloud=bool(
            data.get("exploit_db", {}).get(
                "include_info_for_cloud", True,
            )
        ),
        nuclei_interactsh_server=_expand_env(str(
            data.get("exploit_db", {}).get("interactsh_server", "")
        )).strip(),
        nuclei_interactsh_token=_expand_env(str(
            data.get("exploit_db", {}).get("interactsh_token", "")
        )).strip(),
        waf_evasion=WafEvasionConfig(
            enabled=bool(waf.get("enabled", False)),
            level=str(waf.get("level", "moderate")),
            max_evasion_payloads_per_input=int(
                waf.get("max_evasion_payloads_per_input", 6)
            ),
            skip_destructive=bool(
                waf.get("skip_destructive", True)
            ),
            force=bool(waf.get("force", False)),
            enable_sqli_tamper=bool(
                waf.get("enable_sqli_tamper", True)
            ),
            enable_xss_waf_payloads=bool(
                waf.get("enable_xss_waf_payloads", True)
            ),
            # --- NEW ---
            level_overrides=dict(
                waf.get("level_overrides", {}) or {}
            ),
            escalate_to_aggressive_at=int(
                waf.get("escalate_to_aggressive_at", 2)
            ),
        ),

        oob=_parse_oob(oob_raw),

        sca_enabled=bool(sca.get("enabled", True)),
        sca_scanners=list(sca.get("scanners", ["vuln"])),
        sca_severity=list(sca.get("severity", [
            "CRITICAL", "HIGH", "MEDIUM", "LOW",
        ])),
        sca_ignore_unfixed=bool(
            sca.get("ignore_unfixed", False)
        ),
        sca_scan_timeout=int(sca.get("scan_timeout", 1800)),
        sca_db_repository=str(sca.get("db_repository",
            "ghcr.io/aquasecurity/trivy-db:2")),
        sca_java_db_repository=str(sca.get("java_db_repository",
            "ghcr.io/aquasecurity/trivy-java-db:1")),
        sca_offline_scan=bool(sca.get("offline_scan", False)),
        sca_extra_skip_dirs=list(
            sca.get("extra_skip_dirs", [])
        ),

        client_library_enabled=bool(cl.get("enabled", True)),
        client_library_scope=str(cl.get(
            "scope", "third_party",
        )),
        client_library_cache_dir=str(cl.get(
            "cache_dir", "./.dast_sca_cache",
        )),
        client_library_cache_ttl_hours=float(
            cl.get("cache_ttl_hours", 6.0)
        ),
        client_library_timeout_seconds=int(
            cl.get("timeout_seconds", 30)
        ),
        client_library_max_response_bytes=int(
            cl.get("max_response_bytes", 5_000_000)
        ),
        client_library_nvd_api_key=str(
            cl.get("nvd_api_key", "")
        ).strip(),
        client_library_nvd_cache_ttl_hours=float(
            cl.get("nvd_cache_ttl_hours", 168.0)
        ),
        client_library_trivy_enabled=bool(
            cl.get("trivy_enabled", True)
        ),
        client_library_retire_enabled=bool(
            cl.get("retire_enabled", True)
        ),
        client_library_osv_enabled=bool(
            cl.get("osv_enabled", False)
        ),
        client_library_nvd_enabled=bool(
            cl.get("nvd_enabled", False)
        ),
        client_library_retire_db_path=str(
            cl.get("retire_db_path", "")
        ).strip(),
        client_library_retire_ttl_hours=float(
            cl.get("retire_ttl_hours", 168.0)
        ),

        enable_tech_detection=bool(tech.get("enabled", True)),
        tech_detection_timeout_ms=int(tech.get("timeout_ms", 10000)),
        enable_vendored_payloads=bool(
            data.get("payloads", {}).get(
                "enable_vendored", True,
            )
        ),
        vendored_payloads_max_per_attack=int(
            data.get("payloads", {}).get(
                "vendored_max_per_attack", 200,
            )
        ),
    )