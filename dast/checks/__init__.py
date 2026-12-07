"""DAST static and dynamic checks.

Two categories live here:

  * **Traditional per-page checks** — header, cookie, CSRF,
    cleartext, directory listing, backup files, info disclosure.
    These inspect the rendered page and its response headers.

  * **Page-scoped attack checks** — host header injection, CRLF,
    GraphQL introspection, JWT none, deserialization, mass
    assignment, CSV injection, prototype pollution, Log4Shell.
    These construct their own requests (via the Playwright
    request API) against the current URL and confirm the result.

Per-field injector attacks (SQLi, XSS, SSTI, RCE, LFI, SSRF,
XXE, NoSQL, XPath, LDAP, email header injection, HPP, open
redirect) live under ``dast/injectors/``.

CHANGED — added CORS and response-data checks
---------------------------------------------
``CorsCheck`` inspects the ACAO/ACAC pair for the three classic
CORS misconfigurations. ``ResponseDataCheck`` scans response
bodies for leaked credentials. Both are page-scoped, always-on,
and cheap.

Blind (OOB-confirmed) checks
----------------------------
``blind_xxe_checks``, ``blind_ssrf_checks``, ``blind_rce_checks``,
and ``blind_sqli_checks`` are only dispatched when
``config.oob.enabled`` is True. Each generates a correlation ID
per injection, registers it with the ``OOBCorrelator``, and emits
a ``pending`` finding. The poller that runs after the pipeline
confirms or downgrades it.
"""
from .base_check import BaseCheck
from .header_checks import HeaderCheck
from .cookie_checks import CookieCheck
from .csrf_checks import CsrfCheck
from .cleartext_checks import CleartextCheck
from .dir_listing_checks import DirListingCheck
from .backup_file_checks import BackupFileCheck
from .info_disclosure_checks import InfoDisclosureCheck
from .open_redirect_checks import OpenRedirectCheck
from .login_sqli_checks import LoginSqliCheck

# Page-scoped attack checks
from .host_header_checks import HostHeaderCheck
from .crlf_checks import CrlfCheck
from .graphql_checks import GraphqlCheck
from .jwt_checks import JwtCheck
from .deserialization_checks import DeserializationCheck
from .mass_assignment_checks import MassAssignmentCheck
from .csv_injection_checks import CsvInjectionCheck
from .prototype_pollution_checks import PrototypePollutionCheck
from .log4shell_checks import Log4shellCheck

# NEW — CORS + sensitive-data checks
from .cors_checks import CorsCheck
from .response_data_checks import ResponseDataCheck

# Previously unwired checks (path/auth + reset poisoning + clickjacking)
from .clickjacking_checks import ClickjackingCheck
from .path_bypass_checks import PathBypassCheck
from .password_reset_poisoning_checks import PasswordResetPoisoningCheck

# Missing-attacks priority classes
from .request_smuggling_checks import RequestSmugglingCheck
from .cache_checks import CachePoisoningCheck
from .upload_checks import FileUploadCheck
from .jwt_alg_confusion_checks import JwtAlgConfusionCheck
from .oauth_checks import OAuthMisconfigCheck
from .websocket_checks import WebSocketCheck
from .idor_checks import IdorCheck
from .api_version_checks import ApiVersionDowngradeCheck

# Blind (OOB-confirmed) checks
from .blind_xxe_checks import BlindXxeCheck
from .blind_ssrf_checks import BlindSsrfCheck
from .blind_rce_checks import BlindRceCheck
from .blind_sqli_checks import BlindSqliCheck

# Full DVWA menu + high-value gap checks
from .rate_limit_checks import RateLimitCheck
from .captcha_checks import CaptchaCheck
from .weak_session_checks import WeakSessionCheck
from .session_fixation_checks import SessionFixationCheck
from .dom_xss_checks import DomXssCheck
from .stored_xss_checks import StoredXssCheck
from .csp_checks import CspBypassCheck
from .default_credentials_checks import DefaultCredentialsCheck
from .javascript_checks import ClientValidationCheck
from .blind_sqli_inband_checks import BlindSqliInbandCheck
from .tls_checks import TlsConfigCheck
from .method_checks import MethodCheck
from .race_checks import RaceConditionCheck

__all__ = [
    "BaseCheck",
    # Traditional
    "HeaderCheck", "CookieCheck", "CsrfCheck", "CleartextCheck",
    "DirListingCheck", "BackupFileCheck", "InfoDisclosureCheck",
    "OpenRedirectCheck", "LoginSqliCheck",
    # Page-scoped attack checks
    "HostHeaderCheck", "CrlfCheck", "GraphqlCheck", "JwtCheck",
    "DeserializationCheck", "MassAssignmentCheck",
    "CsvInjectionCheck", "PrototypePollutionCheck", "Log4shellCheck",
    # NEW
    "CorsCheck", "ResponseDataCheck",
    # Previously unwired
    "ClickjackingCheck", "PathBypassCheck", "PasswordResetPoisoningCheck",
    # Missing-attacks priority classes
    "RequestSmugglingCheck", "CachePoisoningCheck", "FileUploadCheck",
    "JwtAlgConfusionCheck", "OAuthMisconfigCheck", "WebSocketCheck",
    "IdorCheck", "ApiVersionDowngradeCheck",
    # Blind (OOB-confirmed)
    "BlindXxeCheck", "BlindSsrfCheck", "BlindRceCheck",
    "BlindSqliCheck",
    # Full menu + gaps
    "RateLimitCheck", "CaptchaCheck", "WeakSessionCheck",
    "SessionFixationCheck", "DomXssCheck", "StoredXssCheck",
    "CspBypassCheck", "DefaultCredentialsCheck",
    "ClientValidationCheck", "BlindSqliInbandCheck",
    "TlsConfigCheck",
    "MethodCheck", "RaceConditionCheck",
]