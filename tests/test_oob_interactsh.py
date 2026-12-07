"""Interactsh OOB client protocol tests (no live server required)."""
from __future__ import annotations

import base64
import io
import json

import dast.oob.client as client_mod
from dast.oob.client import (
    OOBClient,
    _xid,
    _XID_ALPHABET,
    _zbase32,
    _ZBASE32_ALPHABET,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class FakeResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status = status

    def read(self) -> bytes:
        return self._body


def test_id_formats():
    assert len(_xid()) == 20
    assert set(_xid()) <= set(_XID_ALPHABET)
    assert set(_zbase32(b"\x01\x02\x03")) <= set(_ZBASE32_ALPHABET)


def test_composed_correlation_id(monkeypatch):
    responses = [
        FakeResponse(b'{"message":"registration successful"}'),
    ]
    monkeypatch.setattr(
        client_mod, "_open",
        lambda *a, **kw: responses.pop(0),
    )
    c = OOBClient("https://oob.example.com", "token", "oob.example.com")
    assert c.is_usable is True
    cid = c.generate_correlation_id()
    assert len(cid) == 33
    assert cid[:20] == c._session_id
    assert c.oob_host(cid) == f"{cid}.oob.example.com"


def test_poll_decrypts_interactions(monkeypatch):
    # Build an encrypted poll response using the client's own public key.
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    responses = [
        FakeResponse(b'{"message":"registration successful"}'),
    ]
    monkeypatch.setattr(
        client_mod, "_open",
        lambda *a, **kw: responses.pop(0),
    )
    c = OOBClient("https://oob.example.com", "token", "oob.example.com")
    c._private_key = key

    aes_key = b"0" * 32
    encrypted_key = key.public_key().encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    iv = b"1" * 16
    plain = json.dumps({
        "protocol": "https",
        "full-id": "abcdefghijklmnopqrst9abc.def.oob.example.com",
        "remote-address": "1.2.3.4:1234",
        "timestamp": "2026-01-01T00:00:00Z",
        "raw-request": "GET /probe HTTP/1.1",
    }).encode()
    encryptor = Cipher(algorithms.AES(aes_key), modes.CTR(iv)).encryptor()
    encrypted = encryptor.update(plain) + encryptor.finalize()

    body = json.dumps({
        "data": [base64.b64encode(iv + encrypted).decode()],
        "aes_key": base64.b64encode(encrypted_key).decode(),
    }).encode()
    responses.append(FakeResponse(body))

    hits = c.poll()
    assert len(hits) == 1
    assert hits[0].unique_id == "abcdefghijklmnopqrst9abc"
    assert hits[0].protocol == "https"
    assert "GET /probe" in hits[0].raw
