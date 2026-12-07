"""Runtime configuration for the cloud trial platform."""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="SCANNER_",
        case_sensitive=False,
        extra="ignore",
    )

    environment: Literal["dev", "staging", "prod"] = "dev"
    debug: bool = False
    app_name: str = "Fusen"
    public_url: str = "http://localhost:3000"

    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    secret_key: str = Field(
        default="dev-only-do-not-use-in-prod-change-me-32bytes",
        min_length=32,
    )
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60 * 3
    email_token_expire_minutes: int = 60 * 24
    password_reset_expire_minutes: int = 60
    password_min_length: int = 10

    database_url: str = (
        "postgresql+asyncpg://scanner:scanner@postgres:5432/scanner"
    )
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_echo: bool = False

    redis_url: str = "redis://redis:6379/0"
    rq_queue_name: str = "scanner"

    scan_timeout_sast: int = 20 * 60
    scan_timeout_dast: int = 60 * 60
    scan_timeout_combined: int = 90 * 60
    scan_max_queue_length: int = 50

    s3_endpoint: str = "http://minio:9000"
    s3_region: str = "us-east-1"
    s3_access_key: str = "minioadmin"
    s3_secret_key: str = "minioadmin"
    s3_bucket_uploads: str = "scanner-uploads"
    s3_bucket_reports: str = "scanner-reports"
    s3_use_ssl: bool = False
    s3_presign_expiry_seconds: int = 3600

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "noreply@example.com"
    smtp_use_tls: bool = True
    email_console_fallback: bool = True

    signup_rate_limit_per_hour: int = 5
    login_rate_limit_per_hour: int = 20
    # --- DAST: optional capabilities ---
    enable_wappalyzer: bool = True
    enable_bruteforce_params: bool = False
    # Phase 2: WAF-specific tamper + XSS encoding
    enable_sqli_tamper: bool = True
    enable_xss_waf_payloads: bool = True
    disposable_email_check: bool = True
    business_email_only: bool = True          # ← add this line
    admin_notify_email: str = ""
    # --- MFA enforcement ---
    # When True, users without MFA enabled are redirected to /account
    # and cannot access the authenticated app until they enable MFA.
    require_mfa: bool = False
    # --- GDPR / privacy ---
    # Require an explicit consent checkbox at signup. Should stay True
    # for any deployment serving EU users.
    require_gdpr_consent: bool = True

    # Current versions of the legal documents. Bump when the text
    # changes materially — this invalidates prior consents and users
    # will be asked to re-consent on next login.
    terms_version: str = "1.0"
    privacy_version: str = "1.0"

    # Reject signups from EU IPs. Set False to allow (default is
    # False; flip to True only if you want to defer EU users while
    # you sort out a DPA / representative).
    block_eu_signups: bool = False

    # Minimum age for signup. GDPR requires parental consent below
    # 16 in most EU member states. Reject under this value.
    minimum_signup_age: int = 16
    
    first_admin_email: str = ""
      # Recipient for support ticket notifications. If empty, support
    # tickets are stored in the DB only — nobody is emailed.
    support_notify_email: str = ""

    # Recipient for contact form / sales inquiries. If empty,
    # contact leads are stored in the DB only — nobody is emailed.
    sales_notify_email: str = ""

    # --- Retention ---
    retention_enabled: bool = True
    retention_hour_utc: int = 3

    # --- Deployment mode / authenticated DAST ---
    # Community workers are ALWAYS unauthenticated. Self-hosted workers may
    # load the auth config at auth_config_path and run authenticated
    # DAST scans.
    scanner_mode: str = "trial"            # trial | selfhosted
    auth_config_path: str = ""             # SCANNER_AUTH_CONFIG_PATH

    # --- LLM: general switch ---
    llm_enabled: bool = True

    # --- Result reporting policy ---
    # "honest" (default) reports every finding with its real severity and
    # never silently downgrades/drops; "conservative" applies the legacy
    # confidence caps and disclosures. Read by shared.verdict_policy via
    # this setting or the SCANNER_RESULT_POLICY environment variable.
    result_policy: str = "honest"

    # --- LLM: provider selection ---
    # "ollama" (default) or "openai" for any OpenAI-compatible API.
    llm_provider: str = "ollama"

    # --- LLM: Ollama settings (used when provider == "ollama") ---
    ollama_host: str = "http://localhost:11434"

    # --- LLM: OpenAI-compatible settings (used when provider == "openai") ---
    llm_base_url: str = ""
    llm_api_key: str = ""

    # --- LLM: default model + per-purpose overrides ---
    # Empty per-purpose keys fall back to llm_model.
    llm_model: str = "deepseek-coder-v2:16b"
    llm_model_triage: str = ""
    llm_model_patch: str = ""
    llm_model_summary: str = ""
    llm_model_dast: str = ""

    # --- LLM: shared generation parameters ---
    llm_context_window: int = 16384
    llm_temperature: float = 0.1
    llm_timeout_ms: int = 120_000
    llm_max_retries: int = 3

    # ================================================================
    # OOB collaborator (out-of-band DAST testing)
    # ================================================================
    # When enabled, the DAST scanner can confirm blind vulnerabilities
    # (blind XXE, blind SSRF, blind RCE, blind SQLi, Log4Shell) by
    # observing an out-of-band callback from the target to a
    # collaborator server.
    #
    # All fields default off / empty so a deployment that never sets
    # them behaves exactly as it did before OOB support existed.
    #
    # SCANNER_OOB_STORE_PATH: relative paths inside the worker
    # container resolve to /app/.dast_oob_cache, which is not on a
    # mounted volume by default. If you enable OOB in the cloud
    # worker, point this at a mounted volume (or switch the worker
    # to MemoryOOBStore in dast/oob/store.py).
    oob_enabled: bool = False
    oob_server_url: str = ""
    oob_auth_token: str = ""
    oob_domain: str = ""
    oob_poll_interval_seconds: int = 60
    oob_poll_timeout_seconds: int = 1800
    oob_store_path: str = "./.dast_oob_cache"
    oob_classes: str = (
        "log4shell,blind_xxe,blind_ssrf,blind_rce,blind_sqli"
    )
    exploit_db_enabled: bool = True
    exploit_db_rate_limit: int = 50
    exploit_db_timeout_seconds: int = 300
    # Self-hosted Interactsh-compatible server for Nuclei OAST traffic.
    nuclei_interactsh_server: str = ""
    nuclei_interactsh_token: str = ""
    # --- DAST profile (selects the YAML preset loaded by the worker) ---
    dast_profile: str = "normal"   # quick | normal
    # --- Air-gap / runtime data settings ---
    # When True the worker performs no network I/O for scanner data:
    # Trivy uses its baked DB only and Retire.js uses its baked file
    # only. Read by cloud.worker.data_refresh and scanner_runner.
    airgap: bool = False
    # Master switch for the periodic scanner-data refresh loop.
    data_refresh_enabled: bool = True
    # UTC hour at which the daily data refresh runs.
    data_refresh_hour_utc: int = 4
    # Refresh the vendored payload collections from upstream each cycle
    # (git clone into staging + atomic swap), then rebuild the index.
    refresh_vendor_payloads: bool = True
    # --- Vendored payloads (Phase 6) ---
    enable_vendored_payloads: bool = True
    vendored_payloads_max_per_attack: int = 200
    # add more checks
    #dast_severity_cap: str = "honest"     # was "trial"
    @property
    def cors_origins_list(self) -> list[str]:
        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]

    @property
    def oob_classes_list(self) -> list[str]:
        """Parse SCANNER_OOB_CLASSES into a list.

        Matches the shape ``DastConfig.oob.classes`` expects (a list
        of short class keys). Empty entries are dropped so a trailing
        comma in the env var does not produce a phantom class.
        """
        return [
            c.strip()
            for c in (self.oob_classes or "").split(",")
            if c.strip()
        ]

    @property
    def is_prod(self) -> bool:
        return self.environment == "prod"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()