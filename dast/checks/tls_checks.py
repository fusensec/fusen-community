"""TLS / certificate configuration check.

Target-scoped: the socket handshake and certificate parse are
expensive and identical for every crawled page on a host, so each
``target_host`` is inspected at most once per scan.

The check inspects the live TLS handshake with the standard-library
``ssl`` and ``socket`` modules (no third-party dependency) and reports:

  * a negotiated protocol below TLS 1.2,
  * a weak symmetric cipher (RC4 / 3DES / EXPORT / NULL / anon / MD5),
  * a certificate that is expired, expires within 14 days, or whose
    SAN/CN does not cover the requested hostname.

Missing HSTS is deliberately *not* reported here — HeaderCheck already
owns that finding. A plain GET is still issued so the page is confirmed
reachable over the inspected scheme; a missing HSTS header simply means
we skip the HSTS-specific finding.
"""
from __future__ import annotations

import asyncio
import datetime
import email.utils
import logging
import socket
import ssl
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)


_WEAK_VERSIONS = {
    "SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1",
}
_WEAK_CIPHER_TOKENS = (
    "rc4", "3des", "des-cbc3", "export", "null", "anon", "md5",
)
_EXPIRING_DAYS = 14
_CONNECT_TIMEOUT = 5
_REQUEST_TIMEOUT_MS = 8000


def _inspect_tls(host: str, port: int) -> Dict[str, Any]:
    """Perform the handshake and return version/cipher/cert metadata."""
    context = ssl.create_default_context()
    # We want the offered protocol/cipher/cert even for a self-signed
    # or hostname-mismatched peer; verification is done by the checks
    # below so those weaknesses are reported rather than aborting here.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=_CONNECT_TIMEOUT) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            version = tls.version() or ""
            cipher_tuple = tls.cipher() or ("", "", 0)
            cipher = cipher_tuple[0] or ""
            try:
                cert = tls.getpeercert() or {}
            except Exception:
                cert = {}
    return {
        "version": version,
        "cipher": cipher,
        # SSLSocket.cipher() -> (name, protocol, secret_bits)
        "bits": cipher_tuple[2] if len(cipher_tuple) > 2 else "",
        "cert": cert,
    }


def _hostname_mismatch(cert: Dict[str, Any], host: str) -> Optional[str]:
    """Return a mismatch description, or None if OK / unverifiable."""
    match_hostname = getattr(ssl, "match_hostname", None)
    if not callable(match_hostname) or not cert:
        # ssl.match_hostname was removed in Python 3.12; when it is not
        # available we cannot reliably assert a mismatch, so skip it.
        return None
    try:
        match_hostname(cert, host)
        return None
    except Exception as e:
        return f"{type(e).__name__}: {e}"


def _parse_cert_date(value: str):
    if not value:
        return None
    try:
        return email.utils.parsedate_to_datetime(value)
    except Exception:
        pass
    try:
        parsed = datetime.datetime.strptime(
            value, "%b %d %H:%M:%S %Y %Z",
        )
        return parsed.replace(tzinfo=datetime.timezone.utc)
    except Exception:
        return None


class TlsConfigCheck(BaseCheck):
    """Reports weak TLS protocol, cipher, and certificate properties."""

    name = "tls-config"

    def __init__(self, config) -> None:
        super().__init__(config)
        self._tested_hosts: set = set()

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        if target_host in self._tested_hosts:
            return out
        self._tested_hosts.add(target_host)

        try:
            parsed = urlparse(url)
            if parsed.scheme != "https" or not parsed.hostname:
                return out
            host = parsed.hostname
            port = parsed.port or 443

            # Plain GET: confirm reachability and inspect HSTS. Missing
            # HSTS is intentionally not emitted (HeaderCheck owns it).
            try:
                resp = await context.request.get(
                    url, timeout=_REQUEST_TIMEOUT_MS, max_redirects=0,
                )
                headers = resp.headers or {}
                hsts = headers.get("strict-transport-security")
                if not hsts:
                    logger.debug(
                        "tls-config: HSTS absent on %s "
                        "(left to HeaderCheck)", url,
                    )
            except Exception as e:
                logger.debug("tls-config: GET %s failed: %s", url, e)

            loop = asyncio.get_running_loop()
            info = await loop.run_in_executor(
                None, _inspect_tls, host, port,
            )
            version = info.get("version") or ""
            cipher = info.get("cipher") or ""
            cert = info.get("cert") or {}

            vt = get_vuln_type("tls_config")
            base = dict(
                source=FindingSource.DAST.value,
                category=vt.label,
                url=url,
                severity=vt.default_severity,
                confidence="HIGH",
                confidence_score=85,
                cwe=[vt.cwe], owasp=[vt.owasp],
                evidence_type=EvidenceType.STATIC.value,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
            )

            # --- 1. Protocol version ---------------------------------
            if version in _WEAK_VERSIONS:
                out.append(Finding(
                    **base,
                    rule_id="DAST:TLS-WEAK-VERSION",
                    description=(
                        "The target negotiated a TLS protocol version "
                        "below 1.2, which is affected by known weaknesses "
                        "(e.g. BEAST, POODLE) and is no longer considered "
                        "secure."
                    ),
                    evidence=(
                        f"Handshake to {host}:{port} negotiated "
                        f"protocol {version!r} (minimum accepted: "
                        f"TLSv1.2)."
                    ),
                ))

            # --- 2. Cipher strength ----------------------------------
            cipher_low = cipher.lower()
            weak_tokens = [
                token for token in _WEAK_CIPHER_TOKENS
                if token in cipher_low
            ]
            if weak_tokens:
                out.append(Finding(
                    **base,
                    rule_id="DAST:TLS-WEAK-CIPHER",
                    description=(
                        "The negotiated TLS cipher suite uses a broken "
                        "or deprecated primitive and must be disabled."
                    ),
                    evidence=(
                        f"Handshake to {host}:{port} negotiated cipher "
                        f"{cipher!r} (bits={info.get('bits')!r}); "
                        f"weak marker(s): {', '.join(weak_tokens)}."
                    ),
                ))

            # --- 3. Certificate validity / identity ------------------
            cert_issues: List[str] = []
            not_before = _parse_cert_date(cert.get("notBefore", ""))
            not_after = _parse_cert_date(cert.get("notAfter", ""))
            now = datetime.datetime.now(datetime.timezone.utc)
            if not_after is not None:
                if not_after < now:
                    cert_issues.append(
                        f"certificate expired at {not_after.isoformat()}"
                    )
                else:
                    remaining = (not_after - now).days
                    if remaining < _EXPIRING_DAYS:
                        cert_issues.append(
                            f"certificate expires in {remaining} day(s) "
                            f"on {not_after.isoformat()}"
                        )
            if not_before is not None and not_before > now:
                cert_issues.append(
                    f"certificate not valid until "
                    f"{not_before.isoformat()}"
                )

            mismatch = _hostname_mismatch(cert, host)
            if mismatch:
                cert_issues.append(
                    f"hostname mismatch for {host!r}: {mismatch}"
                )

            if cert_issues:
                subject = cert.get("subject", "")
                issuer = cert.get("issuer", "")
                out.append(Finding(
                    **base,
                    rule_id="DAST:TLS-CERT-WEAKNESS",
                    description=(
                        "The presented TLS certificate has validity or "
                        "identity problems that prevent clients from "
                        "trusting the endpoint."
                    ),
                    evidence=(
                        f"Peer certificate for {host}:{port}:\n"
                        f"  subject: {subject}\n"
                        f"  issuer:  {issuer}\n"
                        f"  notBefore: {cert.get('notBefore', 'n/a')}\n"
                        f"  notAfter:  {cert.get('notAfter', 'n/a')}\n"
                        f"  issues: {'; '.join(cert_issues)}"
                    ),
                ))

            return out[:3]
        except Exception as e:
            logger.debug("TLS config check failed for %s: %s", url, e)
            return out
