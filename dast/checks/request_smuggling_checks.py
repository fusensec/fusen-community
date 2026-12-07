"""Time-based HTTP request smuggling detection (target-scoped).

Probes CL.TE, TE.CL, TE.TE and H2.CL-style duplicate-Content-Length
desynchronization over a raw socket. An ambiguous request leaves a
partial ``X-Smuggled: `` line that a disagreeing back-end waits ~5s
on before answering. A finding is emitted only when BOTH attempts of
a probe return a real response (never a bare timeout) after >=5000ms
while a clean baseline returned within 2000ms. At most 8 requests are
sent per host, and each host is tested only once.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import time
from typing import List, Optional, Tuple
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page

from core.enums import EvidenceType, FindingSource
from core.models import Finding

from dast.injectors.vuln_types import get as get_vuln_type

from .base_check import BaseCheck

logger = logging.getLogger(__name__)

# ~8s socket timeout: long enough to observe a ~5s back-end stall.
_SOCKET_TIMEOUT = 8
_DELAY_THRESHOLD_MS = 5000
_BASELINE_MAX_MS = 2000
_MAX_PROBES = 8


def _connect(host: str, port: int, use_tls: bool) -> Optional[socket.socket]:
    """Open a raw socket, wrapping it for TLS when the URL is HTTPS."""
    sock = socket.create_connection((host, port), timeout=_SOCKET_TIMEOUT)
    if not use_tls:
        return sock
    try:
        # ssl.wrap_socket is the documented stdlib one-liner for this;
        # fall back to the modern context API on interpreters where it
        # has been removed.
        if hasattr(ssl, "wrap_socket"):
            return ssl.wrap_socket(sock)
        context = ssl.create_default_context()
        return context.wrap_socket(sock, server_hostname=host)
    except Exception as e:
        logger.debug(
            "Request smuggling: TLS handshake to %s:%s failed: %s",
            host, port, e,
        )
        try:
            sock.close()
        except Exception:
            pass
        return None


def _send_raw(
    host: str, port: int, use_tls: bool, raw: bytes,
) -> Optional[Tuple[int, str]]:
    """Send one raw request and return (elapsed_ms, first_response_line).

    Returns None on any error, on an empty response, and on a socket
    timeout. A timeout is deliberately NOT a positive detection signal.
    """
    sock = None
    try:
        sock = _connect(host, port, use_tls)
        if sock is None:
            return None
        sock.settimeout(_SOCKET_TIMEOUT)
        started = time.monotonic()
        sock.sendall(raw)
        data = sock.recv(4096)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        if not data:
            return None
        first_line = (
            data.split(b"\r\n", 1)[0].decode("latin-1", "replace").strip()
        )
        return elapsed_ms, first_line
    except socket.timeout:
        logger.debug(
            "Request smuggling: probe to %s:%s timed out (ignored)",
            host, port,
        )
        return None
    except Exception as e:
        logger.debug(
            "Request smuggling: probe to %s:%s failed: %s", host, port, e,
        )
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _baseline_raw(path: str, host_header: str) -> bytes:
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("latin-1", "replace")


def _build_probes(path: str, host_header: str) -> List[dict]:
    """Build the four ambiguous request variants."""
    # The trailing partial header (no CRLF) makes a desynchronized
    # back-end wait for the rest of what it believes is a new request.
    partial = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        "X-Smuggled: "
    ).encode("latin-1", "replace")

    # CL.TE: front-end trusts CL and forwards all bytes; back-end
    # trusts TE, stops at the zero chunk, and queues the partial line.
    clte_body = b"6\r\nSMUG=1\r\n0\r\n\r\n" + partial
    clte_headers = [
        f"Content-Length: {len(clte_body)}",
        "Transfer-Encoding: chunked",
    ]

    # TE.CL: front-end trusts TE and forwards the whole chunk; back-end
    # trusts the small CL, consumes only the chunk-size line, and reads
    # the smuggled request prefix as the start of the next message.
    size_hex = format(len(partial), "x")
    tecl_body = (
        (size_hex + "\r\n").encode("ascii") + partial + b"\r\n0\r\n\r\n"
    )
    tecl_headers = [
        f"Content-Length: {len(size_hex) + 2}",
        "Transfer-Encoding: chunked",
    ]

    # TE.TE: an obfuscated duplicate TE header makes one layer fall back
    # to CL while the other still honors chunked framing.
    tete_body = clte_body
    tete_headers = [
        f"Content-Length: {len(tete_body)}",
        "Transfer-Encoding: chunked",
        "Transfer-Encoding: xchunked",
    ]

    # H2.CL-style ambiguity: conflicting Content-Length values (as seen
    # after HTTP/2 -> HTTP/1.1 downgrade) create the same disagreement.
    pad = b"P" * 4
    h2cl_body = pad + partial
    h2cl_headers = [
        f"Content-Length: {len(h2cl_body)}",
        "Content-Length: 4",
    ]

    specs = [
        ("CL.TE", clte_headers, clte_body,
         f"Content-Length: {len(clte_body)} | Transfer-Encoding: chunked"),
        ("TE.CL", tecl_headers, tecl_body,
         f"Content-Length: {len(size_hex) + 2} | Transfer-Encoding: chunked"),
        ("TE.TE", tete_headers, tete_body,
         "Transfer-Encoding: chunked | Transfer-Encoding: xchunked"),
        ("H2.CL", h2cl_headers, h2cl_body,
         f"Content-Length: {len(h2cl_body)} | Content-Length: 4"),
    ]

    out: List[dict] = []
    for name, headers, body, pair in specs:
        lines = [f"POST {path} HTTP/1.1", f"Host: {host_header}"]
        lines.extend(headers)
        lines.append("Connection: keep-alive")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode(
            "latin-1", "replace"
        )
        display = (
            head.decode("latin-1", "replace")
            + "<body ... trailing partial 'X-Smuggled: ' line>"
        )
        out.append({
            "name": name,
            "display": display,
            "header_pair": pair,
            "raw": head + body,
        })
    return out


class RequestSmugglingCheck(BaseCheck):
    """Confirms CL.TE / TE.CL / TE.TE / H2.CL desync by timing only."""

    name = "request-smuggling"

    def __init__(self, config) -> None:
        super().__init__(config)
        self._tested_hosts: set = set()

    async def run(
        self, page: Page, context: BrowserContext,
        url: str, target_host: str,
    ) -> List[Finding]:
        try:
            key = target_host or url
            if key in self._tested_hosts:
                return []
            self._tested_hosts.add(key)

            parsed = urlparse(url)
            host = parsed.hostname
            if not host:
                return []
            use_tls = parsed.scheme == "https"
            port = parsed.port or (443 if use_tls else 80)
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
            host_header = parsed.netloc or host

            loop = asyncio.get_running_loop()
            baseline_raw = _baseline_raw(path, host_header)

            # Two clean baselines; use the fastest honest response.
            baseline_times: List[int] = []
            for _ in range(2):
                result = await loop.run_in_executor(
                    None, _send_raw, host, port, use_tls, baseline_raw,
                )
                if result is not None:
                    baseline_times.append(result[0])
            if not baseline_times:
                return []
            baseline_ms = min(baseline_times)
            if baseline_ms > _BASELINE_MAX_MS:
                logger.debug(
                    "Request smuggling: baseline to %s is slow (%s ms), "
                    "skipping timing check", host, baseline_ms,
                )
                return []

            requests_sent = 2
            confirmed = None
            for spec in _build_probes(path, host_header):
                if requests_sent >= _MAX_PROBES:
                    break
                first = await loop.run_in_executor(
                    None, _send_raw, host, port, use_tls, spec["raw"],
                )
                requests_sent += 1
                if first is None:
                    continue
                first_ms, first_line = first
                if first_ms < _DELAY_THRESHOLD_MS:
                    continue

                # Anti-FP: the same positive signal must repeat.
                if requests_sent >= _MAX_PROBES:
                    break
                second = await loop.run_in_executor(
                    None, _send_raw, host, port, use_tls, spec["raw"],
                )
                requests_sent += 1
                if second is None:
                    continue
                second_ms, _ = second
                if second_ms < _DELAY_THRESHOLD_MS:
                    continue

                confirmed = {
                    "spec": spec,
                    "first_ms": first_ms,
                    "second_ms": second_ms,
                    "first_line": first_line,
                }
                break

            if confirmed is None:
                return []

            spec = confirmed["spec"]
            vt = get_vuln_type("request_smuggling")
            evidence = (
                f"{spec['name']} ambiguous request to {host}:{port}:\n"
                f"{spec['display']}\n"
                f"Ambiguous header pair: {spec['header_pair']}\n\n"
                f"Clean baseline GET timings: "
                f"{', '.join(f'{t} ms' for t in baseline_times)}\n"
                f"{spec['name']} probe attempt 1: {confirmed['first_ms']} ms\n"
                f"{spec['name']} probe attempt 2: {confirmed['second_ms']} ms\n"
                f"Response first line: {confirmed['first_line']}\n"
                f"Requests sent: {requests_sent} (limit {_MAX_PROBES})"
            )
            finding = Finding(
                source=FindingSource.DAST.value,
                rule_id="DAST:REQUEST_SMUGGLING-CONFIRMED",
                category=vt.label,
                url=url,
                severity=vt.default_severity,
                confidence="HIGH",
                confidence_score=88,
                cwe=[vt.cwe],
                owasp=[vt.owasp],
                description=(
                    f"The front-end and back-end disagree on how to frame "
                    f"requests: the {spec['name']} probe sent conflicting "
                    f"framing headers ({spec['header_pair']}) so one layer "
                    f"treated the trailing bytes as the start of a new "
                    f"request while the other treated them as body data. "
                    f"The smuggled partial request made the desynchronized "
                    f"back-end wait ~5s on both attempts "
                    f"({confirmed['first_ms']} ms, "
                    f"{confirmed['second_ms']} ms) while a clean baseline "
                    f"returned in {baseline_ms} ms — a repeatable positive "
                    f"timing signal, not a bare timeout."
                ),
                evidence=evidence,
                evidence_type=EvidenceType.STATIC.value,
                mitigation=vt.default_mitigation,
                verdict="TRUE_POSITIVE",
                affected_urls=[url],
                payload=spec["header_pair"],
                timing_baseline_ms=baseline_ms,
                timing_payload_ms=confirmed["first_ms"],
            )
            return [finding]
        except Exception as e:
            logger.debug(
                "Request smuggling check failed for %s: %s", url, e,
            )
            return []
