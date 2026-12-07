"""Interactsh OOB client for the scanner's built-in blind checks.

Implements the Interactsh v1 client protocol directly (no extra dependency
beyond ``cryptography``):
  * generate an RSA-2048 keypair + a 20-char xid correlation ID + secret,
  * POST /register with the public key,
  * build payload hosts as <correlation-id><nonce>.<domain>,
  * GET /poll?id=<cid>&secret=<secret>, decrypt the AES key with RSA-OAEP,
    then decrypt each interaction with AES-256-CTR.

The public surface (``is_usable``, ``generate_correlation_id``, ``oob_host``,
``poll``, ``OOBInteraction``) is unchanged from the old custom client, so the
correlator, blind checks and API walkers keep working as-is.

Interactsh has ONE session per registration. To keep per-injection tracking,
``generate_correlation_id`` returns a composed ID of the session xid (20
chars) plus a random 13-char nonce. Payloads use that full 33-char label;
the server matches the 20-char xid prefix, and the correlator groups hits by
the full label, which it reads back from the interaction's ``full-id``.
"""
from __future__ import annotations

import base64
import json
import logging
import secrets
import uuid
from dataclasses import dataclass
from typing import List, Optional
from urllib.parse import urlparse

import urllib.error
import urllib.parse
import urllib.request

logger = logging.getLogger(__name__)

_XID_ALPHABET = "0123456789abcdefghijklmnopqrstuv"
_ZBASE32_ALPHABET = "ybndrfg8ejkmcpqxot1uwisza345h769"


def _zbase32(data: bytes) -> str:
    """zbase32-encode bytes (Interactsh's correlation nonce alphabet)."""
    out = []
    buffer = 0
    bits = 0
    for byte in data:
        buffer = (buffer << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(_ZBASE32_ALPHABET[(buffer >> bits) & 31])
    if bits:
        out.append(_ZBASE32_ALPHABET[(buffer << (5 - bits)) & 31])
    return "".join(out)


@dataclass
class OOBInteraction:
    unique_id: str
    protocol: str = ""
    remote_address: str = ""
    timestamp: str = ""
    raw: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "OOBInteraction":
        return cls(
            unique_id=d.get("unique_id", ""),
            protocol=d.get("protocol", ""),
            remote_address=d.get("remote_address", ""),
            timestamp=d.get("timestamp", ""),
            raw=d.get("raw", ""),
        )


def _xid() -> str:
    """Return a 20-char xid-encoded random ID (server-valid correlation ID)."""
    raw = secrets.token_bytes(12)
    out = []
    for i in range(20):
        # 12 bytes = 96 bits; 20 base32 chars = 100 bits (top 4 zero).
        value = 0
        for j in range(5):
            bit = i * 5 + j
            if bit < 96:
                value = (value << 1) | (
                    (raw[bit // 8] >> (7 - (bit % 8))) & 1
                )
        out.append(_XID_ALPHABET[value])
    return "".join(out)


def _open(url: str, data: Optional[bytes] = None, headers: Optional[dict] = None):
    """Minimal HTTP helper: no proxy env, fixed timeouts, returns a response."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=data, headers=headers or {})
    return opener.open(req, timeout=15)


class OOBClient:
    def __init__(
        self,
        server_url: str,
        auth_token: str = "",
        oob_domain: str = "",
        timeout: float = 15.0,
    ) -> None:
        if not server_url:
            raise ValueError("OOBClient requires server_url")

        self.server_url = server_url.rstrip("/")
        self.auth_token = auth_token
        # Interactsh derives payload domains from the server host. Accept the
        # legacy oob_domain argument for compatibility but prefer the URL host.
        host = urlparse(self.server_url).hostname or ""
        self.oob_domain = (oob_domain or host).strip(".")
        if not self.oob_domain:
            raise ValueError("OOBClient requires an OOB domain")
        self.timeout = timeout
        self.is_usable = False

        self._session_id = _xid()
        self._secret_key = str(uuid.uuid4())
        self._private_key = None
        self._register()

    # ------------------------------------------------------------------
    def _headers(self) -> dict:
        # Interactsh expects the raw token, not "Bearer <token>".
        headers = {"Content-Type": "application/json"}
        if self.auth_token:
            headers["Authorization"] = self.auth_token
        return headers

    def _register(self) -> None:
        """Register an Interactsh session. Sets is_usable on success."""
        try:
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.hazmat.primitives import serialization
        except ImportError:
            logger.warning(
                "OOBClient: cryptography is required for Interactsh OOB; "
                "OOB disabled",
            )
            return

        try:
            self._private_key = rsa.generate_private_key(
                public_exponent=65537, key_size=2048,
            )
            pem = self._private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            payload = json.dumps({
                "public-key": base64.b64encode(pem).decode("ascii"),
                "secret-key": self._secret_key,
                "correlation-id": self._session_id,
            }).encode("utf-8")
            r = _open(
                f"{self.server_url}/register",
                data=payload,
                headers=self._headers(),
            )
            response_body = r.read().decode("utf-8", "replace")
            status = r.status
        except urllib.error.HTTPError as e:
            status = e.code
            response_body = e.read().decode("utf-8", "replace")
        except Exception as e:
            logger.warning("OOBClient: register failed (%s); OOB disabled", e)
            return

        if status == 401:
            logger.error(
                "OOBClient: 401 from Interactsh server — check the token",
            )
            return
        if status != 200:
            logger.warning(
                "OOBClient: register returned HTTP %d; OOB disabled",
                status,
            )
            return
        if "registration successful" not in response_body:
            logger.warning(
                "OOBClient: unexpected register response %r; OOB disabled",
                response_body[:120],
            )
            return

        self.is_usable = True
        logger.info(
            "OOBClient: Interactsh session registered (server=%s, domain=%s)",
            self.server_url, self.oob_domain,
        )

    # ------------------------------------------------------------------
    def generate_correlation_id(self) -> str:
        """Return a unique per-injection ID bound to this session.

        The first 20 chars are the session xid (what the server matches);
        the trailing 13 chars are a random nonce so multiple injections can
        be told apart when interactions are polled back.
        """
        nonce = _zbase32(secrets.token_bytes(13))[:13]
        return f"{self._session_id}{nonce}"

    def oob_host(self, correlation_id: str) -> str:
        """Return the full payload host for a correlation ID."""
        return f"{correlation_id}.{self.oob_domain}"

    # ------------------------------------------------------------------
    def _decrypt_interactions(self, data: list, aes_key_b64: str) -> list:
        """Decrypt Interactsh's RSA-wrapped AES key and AES-CTR payloads."""
        if not data or not aes_key_b64 or self._private_key is None:
            return []
        try:
            from cryptography.hazmat.primitives.asymmetric import padding
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.ciphers import (
                Cipher, algorithms, modes,
            )

            aes_key = self._private_key.decrypt(
                base64.b64decode(aes_key_b64),
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            out = []
            for item in data:
                blob = base64.b64decode(item)
                iv, ciphertext = blob[:16], blob[16:]
                decryptor = Cipher(
                    algorithms.AES(aes_key), modes.CTR(iv),
                ).decryptor()
                plaintext = decryptor.update(ciphertext) + decryptor.finalize()
                out.append(json.loads(plaintext.decode("utf-8")))
            return out
        except Exception as e:
            logger.warning("OOBClient: could not decrypt interactions: %s", e)
            return []

    def poll(
        self, cids: Optional[List[str]] = None,
    ) -> List[OOBInteraction]:
        """Poll the Interactsh session and return decoded interactions.

        ``cids`` is accepted for interface compatibility but ignored:
        Interactsh has one session per registration, so all this scanner's
        correlations arrive in the same poll response.
        """
        if not self.is_usable:
            return []
        query = urllib.parse.urlencode({
            "id": self._session_id,
            "secret": self._secret_key,
        })
        try:
            r = _open(
                f"{self.server_url}/poll?{query}",
                headers=self._headers(),
            )
            raw = r.read().decode("utf-8", "replace")
            body = json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code == 401:
                logger.error("OOB poll failed: Unauthorized (401)")
            else:
                logger.error(
                    "OOB poll HTTP %d: %s",
                    e.code, e.read().decode("utf-8", "replace")[:200],
                )
            return []
        except Exception as e:
            logger.error("OOB poll exception: %s", e)
            return []

        decrypted = self._decrypt_interactions(
            body.get("data", []), body.get("aes_key", ""),
        )
        # Token-scoped 'extra' interactions are plaintext and are not
        # tied to a specific injection — ignore them here.

        results: List[OOBInteraction] = []
        for item in decrypted:
            full_id = str(item.get("full-id") or item.get("unique-id") or "")
            unique_id = full_id.split(".", 1)[0]
            if not unique_id:
                continue
            results.append(OOBInteraction(
                unique_id=unique_id,
                protocol=str(item.get("protocol", "")),
                remote_address=str(item.get("remote-address", "")),
                timestamp=str(item.get("timestamp", "")),
                raw=str(item.get("raw-request", "")),
            ))
        return results
