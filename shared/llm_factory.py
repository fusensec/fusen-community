"""Factory that builds the configured LLM client.

Both clients share the same public interface, so callers do not
need to know which provider is active. Choose with
SCANNER_LLM_PROVIDER=ollama|openai.

For OpenAI-compatible providers, fill in:
    SCANNER_LLM_BASE_URL
    SCANNER_LLM_API_KEY
    SCANNER_LLM_MODEL
    SCANNER_LLM_MODEL_TRIAGE / _PATCH / _SUMMARY / _DAST
"""
from __future__ import annotations

import logging
from typing import Any, List, Optional

logger = logging.getLogger(__name__)


def build_llm_client(
    *,
    provider: str = "ollama",
    # Ollama
    ollama_host: str = "",
    ollama_model: str = "",
    fallback_hosts: Optional[List[Any]] = None,
    max_fallback_attempts: int = -1,
    # OpenAI-compatible
    openai_base_url: str = "",
    openai_api_key: str = "",
    openai_model: str = "",
    # Shared
    model_triage: str = "",
    model_patch: str = "",
    model_summary: str = "",
    model_dast: str = "",
    context_window: int = 16384,
    temperature: float = 0.1,
    timeout: int = 120,
    max_retries: int = 3,
) -> Any:
    """Return a configured client. Does not perform a health check."""
    provider = (provider or "ollama").strip().lower()

    if provider == "openai":
        from shared.llm_openai import OpenAICompatibleClient

        if not openai_base_url:
            raise ValueError(
                "SCANNER_LLM_BASE_URL is required when "
                "SCANNER_LLM_PROVIDER=openai"
            )
        if not openai_api_key:
            raise ValueError(
                "SCANNER_LLM_API_KEY is required when "
                "SCANNER_LLM_PROVIDER=openai"
            )
        if not openai_model:
            raise ValueError(
                "SCANNER_LLM_MODEL is required when "
                "SCANNER_LLM_PROVIDER=openai"
            )

        client = OpenAICompatibleClient(
            base_url=openai_base_url,
            api_key=openai_api_key,
            model=openai_model,
            context_window=context_window,
            temperature=temperature,
            timeout=timeout,
            max_retries=max_retries,
        )
        client.primary.model_triage = model_triage
        client.primary.model_patch = model_patch
        client.primary.model_summary = model_summary
        client.primary.model_dast = model_dast
        return client

    # --- Default: Ollama ---
    from shared.llm_client import OllamaClient

    client = OllamaClient(
        host=ollama_host or "http://localhost:11434",
        model=ollama_model or "llama3.1:8b",
        context_window=context_window,
        temperature=temperature,
        timeout=timeout,
        max_retries=max_retries,
        fallback_hosts=fallback_hosts,
        max_fallback_attempts=max_fallback_attempts,
    )
    client.primary.model_triage = model_triage
    client.primary.model_patch = model_patch
    client.primary.model_summary = model_summary
    client.primary.model_dast = model_dast
    return client
