"""Log4Shell / JNDI injection check.

Dual-mode.

In-band mode (``config.oob.enabled == False``)
-----------------------------------------------
Unchanged from the current implementation. Submits static JNDI
payloads via common headers (User-Agent, X-Forwarded-For, Referer)
and compares the response body to a benign baseline. Any
difference yields a ``-PROBABLE`` finding at MEDIUM confidence.
This is the best that can be done without an OOB callback: the
response-diff signal is weak but non-zero, and it is what shipped
before OOB support existed.

OOB mode (``config.oob.enabled == True``)
-----------------------------------------
Replaces the baseline-diff heuristic with correlation-ID JNDI
payloads. Each header gets a payload that embeds a unique
correlation ID. The finding is emitted with
``oob_poll_status="pending"`` and ``evidence_type="oob"``. The
scanner's OOB poller resolves the finding:

  * Callback received → ``oob_poll_status="confirmed"``,
    ``verdict="TRUE_POSITIVE"``, ``confidence_score=95``,
    ``rule_id="DAST:LOG4SHELL-CONFIRMED"``.
  * No callback → ``oob_poll_status="no_callback"``. The finding
    stays at MEDIUM confidence with the ``-PROBABLE`` rule ID —
    which is the same state in-band mode produces. Users who
    enable OOB and disable in-band still get *some* signal on a
    Log4Shell-positive target, just at a lower confidence than
    the callback would have produced.

The check consults ``_oob_payloads_for(log4shell)`` from
``dast/oob/payloads.py`` so the templates live in one place.
"""
from __future__ import annotations

import logging
from typing import List, Optional

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.browser.poc_capture import capture_poc_if_enabled
from dast.injectors.payloads import build_payload_set
from dast.injectors.vuln_types import get as get_vuln_type
from dast.oob.payloads import all_payloads_for_class

from .base_check import BaseCheck

from ..injectors.waf_context import detected_waf

logger = logging.getLogger(__name__)


_INJECTION_POINTS = (
    "User-Agent",
    "X-Forwarded-For",
    "Referer",
)


class Log4shellCheck(BaseCheck):
    """Log4Shell / JNDI injection. Dual-mode."""

    name = "log4shell"

    def __init__(
        self,
        config,
        confirmer,
        oob_correlator=None,
    ):
        super().__init__(config)
        self.confirmer = confirmer
        # ``oob_correlator`` is None when OOB is disabled. The
        # check uses its presence as the mode switch, in addition
        # to ``config.oob.enabled``, so a partially-wired call
        # site fails safe to in-band mode rather than raising.
        self.oob_correlator = oob_correlator

    def _oob_steps(
        self, payload: str, url: str,
        injection_point: str, vuln_label: str,
    ) -> list:
        """Return reproduction steps for a blind OOB finding.

        Written so a pentester can re-run the finding by hand.
        The collaborator host is extracted from the payload URL
        so the steps name the exact domain the callback targets.
        """
        try:
            if "://" in payload:
                host = payload.split("://", 1)[1].split("/")[0]
            else:
                host = payload.split("/")[0]
        except Exception:
            host = payload

        return [
            (
                f"Send a request to {url} with the payload as "
                f"{injection_point}."
            ),
            (
                f"Payload: {payload}"
            ),
            (
                f"If the target processes the input as described, "
                f"its backend will resolve {host} and make an "
                f"outbound connection there."
            ),
            (
                f"Watch the collaborator server for an inbound DNS "
                f"or HTTP request to {host}. The callback, carrying "
                f"the correlation ID from the payload, confirms "
                f"{vuln_label}."
            ),
        ]

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        if (
            getattr(self.config, "oob", None) is not None
            and self.config.oob.enabled
            and self.oob_correlator is not None
        ):
            return await self._run_oob(page, context, url)
        return await self._run_inband(page, context, url)

    # =================================================================
    # In-band (existing behaviour, byte-identical)
    # =================================================================
    async def _run_inband(
        self, page: Page, context: BrowserContext, url: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        payloads = build_payload_set(
            "log4shell", include_evasion=True,
            waf_name=detected_waf(self.config),
        )

        for header_name in _INJECTION_POINTS:
            for payload in payloads[:3]:
                try:
                    resp = await context.request.get(
                        url,
                        headers={header_name: payload},
                        timeout=8000,
                        max_redirects=0,
                    )
                    body = await resp.text()
                except Exception:
                    continue

                try:
                    base_resp = await context.request.get(
                        url,
                        headers={header_name: "baseline"},
                        timeout=8000,
                        max_redirects=0,
                    )
                    base_body = await base_resp.text()
                except Exception:
                    base_body = ""

                result = self.confirmer.confirm(
                    "log4shell", payload, body, base_body, 0, 0,
                )
                if not result.confirmed:
                    continue

                poc = await capture_poc_if_enabled(
                    page, self.config, payload=payload,
                )
                vt = get_vuln_type("log4shell")
                out.append(Finding(
                    source=FindingSource.DAST.value,
                    rule_id="DAST:LOG4SHELL-PROBABLE",
                    category=vt.label,
                    url=url,
                    severity=vt.default_severity,
                    confidence="MEDIUM",
                    confidence_score=result.confidence,
                    cwe=[vt.cwe], owasp=[vt.owasp],
                    description=result.evidence,
                    evidence=(
                        f"JNDI payload submitted in {header_name} "
                        f"header; response behavior changed"
                    ),
                    evidence_type=EvidenceType.STATIC.value,
                    payload=payload,
                    mitigation=vt.default_mitigation,
                    verdict="TRUE_POSITIVE",
                    affected_urls=[url],
                    poc_screenshot=poc,
                ))
                return out

        return out

    # =================================================================
    # OOB (correlation-ID based, definitive)
    # =================================================================
    async def _run_oob(
        self, page: Page, context: BrowserContext, url: str,
    ) -> List[Finding]:
        out: List[Finding] = []
        vt = get_vuln_type("log4shell")

        # Build one correlation ID per header. A target that logs
        # User-Agent but not Referer will fire on the User-Agent
        # correlation but not the Referer one, and we want to know
        # which header logged the payload — so each header needs
        # its own ID.
        scan_id = getattr(self.config, "_scan_id", "") or "unknown"

        oob_host = self.oob_correlator.client.oob_host(
            "PLACEHOLDER"
        )
        # Extract the domain from oob_host. The oob_host() method
        # returns "<id>.<domain>" or "<id>.<server_id>.<domain>";
        # strip the first segment(s) so the payload template can
        # embed its own correlation ID.
        parts = oob_host.split(".")
        if len(parts) >= 2:
            oob_domain = ".".join(parts[1:])
        else:
            logger.debug(
                "Log4Shell OOB: cannot derive oob_domain from %r",
                oob_host,
            )
            return out

        for header_name in _INJECTION_POINTS:
            # Register with the correlator; it assigns the
            # correlation ID to the finding and returns it so we
            # can embed it in the payload.
            finding = Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:LOG4SHELL-CONFIRMED",
                category=vt.label,
                url=url,
                severity=vt.default_severity,
                confidence="LOW",
                confidence_score=0,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=(
                    f"JNDI payload submitted in {header_name} "
                    f"header. Awaiting callback."
                ),
                evidence=(
                    f"Header: {header_name}\n"
                    f"Payload template: JNDI lookup to collaborator"
                ),
                evidence_type=EvidenceType.OOB.value,
                mitigation=vt.default_mitigation,
                verdict="UNCERTAIN",
                affected_urls=[url],
            )
            correlation_id = self.oob_correlator.register_injection(
                finding, scan_id, vuln_class="log4shell",
            )

            payloads = all_payloads_for_class(
                "log4shell", correlation_id, oob_domain,
            )
            if not payloads:
                continue

            # Try every variant once per header. Log4Shell often
            # fires on the first variant; subsequent variants are
            # cheap insurance against a target with a partial
            # lookup-blocker.
            fired = False
            for payload in payloads:
                try:
                    await context.request.get(
                        url,
                        headers={header_name: payload},
                        timeout=8000,
                        max_redirects=0,
                    )
                    fired = True
                except Exception as e:
                    logger.debug(
                        "Log4Shell OOB: request with %s failed: %s",
                        header_name, e,
                    )
                    continue

            if fired:
                # Update evidence to reflect the actual payload
                # that was sent (the template that instantiated).
                finding.payload = payloads[0]
                finding.evidence = (
                    f"Header: {header_name}\n"
                    f"Payload: {payloads[0]}"
                )
                finding.exploitation_steps = self._oob_steps(
                    payload=payloads[0],
                    url=url,
                    injection_point=f"the {header_name} header",
                    vuln_label=vt.label,
                )
                out.append(finding)
                logger.info(
                    "Log4Shell OOB: submitted %d variant(s) via %s; "
                    "correlation ID assigned",
                    len(payloads), header_name,
                )

        return out