"""LLM host fallback: informative failures and transient-outage recovery."""
from __future__ import annotations

import logging

import shared.llm_client as lc


class _FakeClient:
    behaviors: dict = {}

    def __init__(self, host, timeout=None):
        self.host = host

    def chat(self, **kwargs):
        behavior = self.behaviors.get(self.host)
        if behavior is not None:
            return behavior(**kwargs)
        return {"message": {"content": "OK"}}


def _client(monkeypatch):
    monkeypatch.setattr(lc.ollama, "Client", _FakeClient)
    _FakeClient.behaviors = {}
    return lc.OllamaClient(
        host="http://primary:11434",
        model="qwen2.5:14b",
        max_retries=0,
        fallback_hosts=[
            lc.OllamaInstance(
                host="http://fallback:11434",
                model="qwen2.5:14b",
                model_dast="qwen2.5:7b",
            ),
        ],
    )


def test_failure_warning_names_host_model_and_error(monkeypatch, caplog):
    def boom(**kwargs):
        raise ConnectionError("connection refused")

    client = _client(monkeypatch)
    _FakeClient.behaviors = {
        "http://primary:11434": boom,
        "http://fallback:11434": boom,
    }
    with caplog.at_level(logging.WARNING, logger="shared.llm_client"):
        assert client.generate("prompt", purpose="dast") is None
    warnings = [
        r.message for r in caplog.records if "all hosts exhausted" in r.message
    ]
    assert warnings, caplog.text
    text = warnings[0]
    assert "purpose=dast" in text
    assert "http://primary:11434/qwen2.5:14b" in text
    assert "http://fallback:11434/qwen2.5:7b" in text
    assert "connection refused" in text


def test_fallback_retries_after_cooldown(monkeypatch):
    def boom(**kwargs):
        raise ConnectionError("down")

    client = _client(monkeypatch)
    _FakeClient.behaviors = {
        "http://primary:11434": boom,
        "http://fallback:11434": boom,
    }
    assert client.generate("prompt", purpose="dast") is None
    assert client._get_host_health("http://fallback:11434") is False

    # Server recovers, but the fallback is still in its cooldown window.
    _FakeClient.behaviors.pop("http://fallback:11434")
    assert client.generate("prompt", purpose="dast") is None

    # After the cooldown the fallback is tried again and succeeds.
    clock = [client._host_down_since["http://fallback:11434"] + 60]
    monkeypatch.setattr(lc.time, "monotonic", lambda: clock[0])
    assert client.generate("prompt", purpose="dast") == "OK"
    assert client._get_host_health("http://fallback:11434") is True
