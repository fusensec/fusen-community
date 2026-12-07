"""Abstract static-check interface, with automatic PoC attachment.

Every check subclass's ``run()`` is wrapped here so that a finding which
does not already carry a screenshot gets one automatically. This closes a
long-standing gap: only a handful of check files remembered to call
``capture_poc_if_enabled``, so most findings in the report had no PoC.

The wrapper uses the payload-aware capture helper, so the screenshot shows
a banner with the exact payload (or the rule ID / evidence excerpt for
absence-of-control findings) and highlights matching DOM text. Checks that
already attached a PoC are left alone.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List

from playwright.async_api import BrowserContext, Page

from core.models import Finding


class BaseCheck(ABC):
    """Every static DAST check subclasses this."""

    name: str = "base"

    def __init__(self, config) -> None:
        self.config = config
        self._poc_cache: dict = {}

    def __init_subclass__(cls, **kwargs) -> None:
        """Wrap concrete ``run`` implementations with PoC attachment."""
        super().__init_subclass__(**kwargs)
        original = cls.__dict__.get("run")
        if original is None or getattr(original, "_fusen_poc_wrapped", False):
            return

        async def wrapped(
            self, page: Page, context: BrowserContext,
            url: str, target_host: str,
            *args, **kwargs,
        ) -> List[Finding]:
            findings = await original(
                self, page, context, url, target_host, *args, **kwargs,
            )
            if not findings or not getattr(
                self.config, "capture_poc_screenshots", True,
            ):
                return findings

            from dast.browser.poc_capture import capture_poc_if_enabled

            for finding in findings:
                if finding is None or finding.poc_screenshot:
                    continue
                # Only visual/OOB findings benefit from a screenshot. For
                # STATIC findings (headers, cookies, CSRF, PQC inventory)
                # the page state is irrelevant — often a WAF 403 — so a
                # PoC would be misleading rather than supportive.
                etype = str(
                    getattr(finding, "evidence_type", "") or "",
                ).lower()
                if etype not in ("visual", "oob"):
                    continue
                # Long enough to keep the decisive part of a finding's
                # evidence (e.g. an echoed marker or leaked prompt text)
                # visible in the PoC banner.
                payload = finding.payload or (finding.evidence or "")[:500]
                label = finding.rule_id or self.name
                key = (url, str(payload), label)
                cached = self._poc_cache.get(key)
                if cached is None:
                    try:
                        cached = await capture_poc_if_enabled(
                            page, self.config,
                            payload=payload,
                            label=label,
                        )
                    except Exception:
                        cached = None
                    self._poc_cache[key] = cached
                if cached:
                    finding.poc_screenshot = cached
            return findings

        wrapped._fusen_poc_wrapped = True  # type: ignore[attr-defined]
        cls.run = wrapped  # type: ignore[assignment]

    @abstractmethod
    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        """Return findings for this page. May return an empty list."""
        raise NotImplementedError
