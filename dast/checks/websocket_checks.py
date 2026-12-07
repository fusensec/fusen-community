"""Cross-Site WebSocket Hijacking (CSWSH) check.

Page-scoped. Discovers WebSocket endpoints from the current page's
``websocket`` events and from a short list of common paths, then opens
a fresh attacker-origin page and attempts a real handshake. A finding
is emitted only when ``onopen`` actually fires from that untrusted
origin: the server accepted the handshake without validating the
Origin header. A harmless JSON message is sent on successful
connections to gather (non-finding) evidence about message trust.
"""
from __future__ import annotations

import json
import logging
from typing import List, Optional
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)

# Common WS endpoints probed on the target origin.
_COMMON_PATHS = (
    "/ws",
    "/websocket",
    "/socket.io/?EIO=4&transport=websocket",
    "/graphql-ws",
    "/live",
)
_MAX_ENDPOINTS = 4
_MAX_FINDINGS = 2
_OPEN_WAIT_MS = 2000
_MESSAGE_WAIT_MS = 1000
_PROBE_MESSAGE = {"type": "ping", "fusen": "probe"}


def _as_ws_url(raw: str) -> str:
    """Normalize a discovered URL to a ws:// or wss:// endpoint."""
    value = (raw or "").strip()
    if value.startswith("https://"):
        return "wss://" + value[len("https://"):]
    if value.startswith("http://"):
        return "ws://" + value[len("http://"):]
    return value


def _probe_html(ws_url: str) -> str:
    """Attacker-page HTML that records handshake/message outcomes."""
    url_literal = json.dumps(ws_url)
    payload_literal = json.dumps(json.dumps(_PROBE_MESSAGE))
    return f"""<!doctype html><html><head><meta charset="utf-8"></head>
<body><script>
window.__ws_open = false;
window.__ws_msg = false;
window.__fusenProbe = {payload_literal};
try {{
  var ws = new WebSocket({url_literal});
  window.__fusenWs = ws;
  ws.onopen = function () {{
    window.__ws_open = true;
    if (window.__fusenWsMark) {{ window.__fusenWsMark('open'); }}
    try {{ ws.send(window.__fusenProbe); }} catch (e) {{}}
  }};
  ws.onmessage = function () {{
    window.__ws_msg = true;
    if (window.__fusenWsMark) {{ window.__fusenWsMark('message'); }}
  }};
  ws.onerror = function () {{
    if (window.__fusenWsMark) {{ window.__fusenWsMark('error'); }}
  }};
}} catch (e) {{
  if (window.__fusenWsMark) {{ window.__fusenWsMark('throw'); }}
}}
</script></body></html>"""


class WebSocketCheck(BaseCheck):
    """Confirms CSWSH by opening a WebSocket from an attacker origin."""

    name = "websocket-cswsh"

    def __init__(self, config) -> None:
        super().__init__(config)

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        out: List[Finding] = []

        # Graceful degradation when the websocket event API is missing.
        if not callable(getattr(page, "on", None)) or not callable(
                getattr(page, "remove_listener", None)):
            logger.debug(
                "WebSocket check: Playwright websocket event API "
                "unavailable; skipping"
            )
            return out

        parsed = urlparse(url)
        netloc = parsed.netloc or (target_host or "")
        if not netloc:
            return out
        ws_scheme = "wss" if parsed.scheme.lower() == "https" else "ws"
        origin = f"{ws_scheme}://{netloc}"

        # (1) Discover endpoints opened by the current page.
        discovered = []

        def _on_ws(ws) -> None:
            try:
                value = _as_ws_url(ws.url)
                if value:
                    discovered.append(value)
            except Exception as e:
                logger.debug("WebSocket check: ws.url read failed: %s", e)

        try:
            page.on("websocket", _on_ws)
        except Exception as e:
            logger.debug(
                "WebSocket check: cannot register websocket listener: %s", e
            )
            return out

        try:
            try:
                await page.reload(
                    wait_until="domcontentloaded", timeout=8000,
                )
            except Exception as e:
                logger.debug("WebSocket check: page reload failed: %s", e)
            try:
                await page.wait_for_timeout(_OPEN_WAIT_MS)
            except Exception:
                pass
        finally:
            try:
                page.remove_listener("websocket", _on_ws)
            except Exception as e:
                logger.debug(
                    "WebSocket check: cannot remove websocket listener: %s", e
                )

        # (2) Add common-path candidates; dedupe, then bound the work.
        candidates: List[str] = []
        for endpoint in list(discovered) + [
            origin + path for path in _COMMON_PATHS
        ]:
            if endpoint and endpoint not in candidates:
                candidates.append(endpoint)
        candidates = candidates[:_MAX_ENDPOINTS]

        for endpoint in candidates:
            if len(out) >= _MAX_FINDINGS:
                break
            finding = await self._probe(context, endpoint, url)
            if finding is not None:
                out.append(finding)

        return out

    async def _probe(
        self, context: BrowserContext, ws_url: str, url: str,
    ) -> Optional[Finding]:
        """Test one endpoint from a fresh attacker-origin page."""
        probe: Optional[Page] = None
        state = {"open": False, "message": False, "events": []}

        def _mark(kind) -> None:
            try:
                state["events"].append(str(kind))
                if kind == "open":
                    state["open"] = True
                elif kind == "message":
                    state["message"] = True
            except Exception:
                pass

        try:
            probe = await context.new_page()
            try:
                await probe.expose_function("__fusenWsMark", _mark)
            except Exception as e:
                logger.debug(
                    "WebSocket check: expose_function failed for %s: %s",
                    ws_url, e,
                )

            try:
                origin_seen = await probe.evaluate(
                    "() => { try { return location.origin; } "
                    "catch (e) { return 'null'; } }"
                )
            except Exception:
                origin_seen = "null"
            origin_label = str(origin_seen or "null")

            await probe.set_content(
                _probe_html(ws_url),
                wait_until="domcontentloaded", timeout=8000,
            )

            # Let the handshake settle, then read the success flag.
            await probe.wait_for_timeout(_OPEN_WAIT_MS)
            try:
                flags = await probe.evaluate(
                    "() => ({ open: !!window.__ws_open, "
                    "message: !!window.__ws_msg })"
                )
            except Exception as e:
                logger.debug(
                    "WebSocket check: flag read failed for %s: %s",
                    ws_url, e,
                )
                flags = {}

            accepted = bool(state["open"] or flags.get("open"))
            if not accepted:
                return None

            messaged = bool(state["message"] or flags.get("message"))
            if not messaged:
                await probe.wait_for_timeout(_MESSAGE_WAIT_MS)
                try:
                    messaged = bool(await probe.evaluate(
                        "() => !!window.__ws_msg"
                    ))
                except Exception:
                    messaged = bool(state["message"])

            note = (
                "a response to the probe was observed"
                if messaged else
                "no response to the probe was observed within the "
                "probe window"
            )
            evidence = (
                f"WebSocket endpoint {ws_url} accepted a handshake from "
                f"an attacker-controlled page with Origin: "
                f"{origin_label}. Message-trust probe: {note}."
            )
            vt = get_vuln_type("websocket_cswsh")
            return Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:WEBSOCKET_CSWSH-CONFIRMED",
                category=vt.label,
                url=url,
                severity=vt.default_severity,
                confidence="HIGH",
                confidence_score=85,
                cwe=[vt.cwe], owasp=[vt.owasp],
                description=(
                    "The server completed a WebSocket handshake from a "
                    "page on an untrusted origin without validating the "
                    "Origin header. A malicious site can silently open "
                    "a connection using the victim's cookies and read "
                    "or inject WebSocket messages."
                ),
                evidence=evidence,
                evidence_type=EvidenceType.STATIC.value,
                payload=json.dumps(_PROBE_MESSAGE),
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
                poc_screenshot=None,
            )
        except Exception as e:
            logger.debug("WebSocket check: probe failed for %s: %s", ws_url, e)
            return None
        finally:
            if probe is not None:
                try:
                    await probe.close()
                except Exception as e:
                    logger.debug(
                        "WebSocket check: probe page close failed: %s", e
                    )
