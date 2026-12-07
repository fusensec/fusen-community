"""OpenAI-compatible LLM client.

Works with any provider that implements POST /v1/chat/completions:
Groq, OpenAI, Azure OpenAI, DeepSeek, Together, Fireworks, Mistral,
Perplexity, and self-hosted vLLM / Ollama with OAI compat layer.

Public API mirrors shared.llm_client.OllamaClient exactly so both can
be dropped into the same call sites. Same per-purpose model routing
(triage / patch / summary / dast).
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import httpx

from shared.llm_client import (
    DAST_ENRICH_PROMPT,
    DAST_STEPS_PROMPT,
    DAST_SUMMARY_PROMPT,
    SAST_PROMPT_TEMPLATE,
    _dast_type_hints,
    _parse_json_object,
    _system_prompt_for,
)

logger = logging.getLogger(__name__)


@dataclass
class OpenAICompatibleInstance:
    """One OpenAI-compatible endpoint with per-purpose model names."""

    base_url: str
    api_key: str
    model: str
    model_triage: str = ""
    model_patch: str = ""
    model_summary: str = ""
    model_dast: str = ""

    def model_for(self, purpose: str) -> str:
        overrides = {
            "triage": self.model_triage,
            "patch": self.model_patch,
            "summary": self.model_summary,
            "dast": self.model_dast,
        }
        return overrides.get(purpose, "") or self.model

    def __repr__(self) -> str:
        return f"OpenAICompatibleInstance({self.base_url}, model={self.model})"


class OpenAICompatibleClient:
    """OpenAI-compatible client that mirrors OllamaClient's interface."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        context_window: int = 16384,
        temperature: float = 0.1,
        timeout: int = 120,
        max_retries: int = 3,
    ) -> None:
        self.primary = OpenAICompatibleInstance(
            base_url=base_url.rstrip("/"),
            api_key=api_key,
            model=model,
        )
        self.context_window = context_window
        self.temperature = temperature
        self.timeout = timeout
        self.max_retries = max_retries
        self._healthy: Optional[bool] = None

    @property
    def model(self) -> str:
        return self.primary.model

    @property
    def host(self) -> str:
        return self.primary.base_url

    def model_for(self, purpose: str) -> str:
        return self.primary.model_for(purpose)

    @property
    def health_checked(self) -> bool:
        return self._healthy is not None

    @property
    def available(self) -> bool:
        return self._healthy is True

    def health_check(self) -> tuple[bool, str]:
        url = f"{self.primary.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.primary.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.primary.model,
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": 4,
            "temperature": 0.0,
        }
        try:
            r = httpx.post(
                url, headers=headers, json=payload, timeout=20.0,
            )
            if r.status_code == 200:
                self._healthy = True
                return (
                    True,
                    f"primary {self.primary.base_url} "
                    f"({self.primary.model}): OK",
                )
            self._healthy = False
            return (
                False,
                f"primary {self.primary.base_url}: HTTP "
                f"{r.status_code} {r.text[:200]}",
            )
        except Exception as e:
            self._healthy = False
            return (
                False,
                f"primary {self.primary.base_url}: FAIL ({e})",
            )

    def generate(
        self,
        prompt: str,
        system: Optional[str] = None,
        json_mode: bool = True,
        max_tokens: int = 500,
        purpose: str = "triage",
    ) -> Optional[str]:
        model = self.primary.model_for(purpose)

        messages: List[Dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        payload: Dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": max_tokens,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        headers = {
            "Authorization": f"Bearer {self.primary.api_key}",
            "Content-Type": "application/json",
        }
        url = f"{self.primary.base_url}/chat/completions"

        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                r = httpx.post(
                    url,
                    headers=headers,
                    json=payload,
                    timeout=self.timeout,
                )
                if r.status_code == 429:
                    wait = min(2 ** attempt * 2, 30)
                    logger.debug(
                        "LLM rate-limited; sleeping %ds (attempt %d)",
                        wait, attempt + 1,
                    )
                    time.sleep(wait)
                    last_err = RuntimeError("rate limited")
                    continue
                r.raise_for_status()
                data = r.json()
                content = (
                    data.get("choices", [{}])[0]
                    .get("message", {})
                    .get("content", "")
                )
                if content:
                    return content
                raise ValueError("Empty response")
            except Exception as e:
                last_err = e
                logger.debug(
                    "LLM %s attempt %d/%d failed: %s",
                    model, attempt + 1, self.max_retries + 1, e,
                )
                if attempt < self.max_retries:
                    time.sleep(min(2 ** attempt, 8))

        logger.warning("LLM %s exhausted retries: %s", model, last_err)
        return None

    def enrich_sast(
        self,
        rule_id: str,
        finding_type: str,
        language: str,
        file_path: str,
        line: int,
        severity: str,
        semgrep_message: str,
        cwe: List[str],
        owasp: List[str],
        code_context: str,
    ) -> Optional[Dict[str, Any]]:
        system_prompt = _system_prompt_for(finding_type, cwe)
        prompt = SAST_PROMPT_TEMPLATE.format(
            rule_id=rule_id,
            finding_type=finding_type,
            language=language,
            file_path=file_path,
            line=line,
            severity=severity,
            semgrep_message=semgrep_message,
            cwe=", ".join(cwe) or "n/a",
            owasp=", ".join(owasp) or "n/a",
            code_context=code_context,
        )
        raw = self.generate(
            prompt, system=system_prompt, json_mode=True,
            max_tokens=2000, purpose="triage",
        )
        if not raw:
            return None
        return _parse_json_object(raw)

    def enrich_dast(
        self,
        vuln_type: str,
        evidence: str,
        payload: str,
        snippet: str,
    ) -> Optional[Dict[str, Any]]:
        hint = _dast_type_hints(vuln_type)
        prompt = DAST_ENRICH_PROMPT.format(
            vuln_type=vuln_type.upper(),
            evidence=evidence,
            payload=payload,
            snippet=snippet[:1200],
            type_hint=hint or "(no category-specific hint)",
        )
        raw = self.generate(
            prompt, json_mode=True, max_tokens=600, purpose="dast",
        )
        if not raw:
            return None
        return _parse_json_object(raw)

    def exploitation_steps(
        self,
        vuln_type: str,
        payload: str,
        evidence: str,
        url: str,
        field_name: str,
    ) -> List[str]:
        prompt = DAST_STEPS_PROMPT.format(
            url=url, field=field_name, payload=payload,
            evidence=evidence,
        )
        raw = self.generate(
            prompt, json_mode=True, max_tokens=350, purpose="dast",
        )
        if not raw:
            return []
        data = _parse_json_object(raw)
        if not data:
            return []
        steps = data.get("steps", [])
        if not isinstance(steps, list):
            return []
        return [str(s).strip() for s in steps if str(s).strip()][:2]

    def executive_summary(self, stats: Dict[str, Any]) -> str:
        prompt = DAST_SUMMARY_PROMPT.format(
            target=stats.get("target", ""),
            scan_date=stats.get("scan_date", ""),
            pages=stats.get("pages", 0),
            findings=stats.get("findings", 0),
            critical=stats.get("critical", 0),
            high=stats.get("high", 0),
            medium=stats.get("medium", 0),
            low=stats.get("low", 0),
            critical_list="; ".join(
                stats.get("critical_list", [])
            ) or "none",
            high_list="; ".join(
                stats.get("high_list", [])
            ) or "none",
        )
        raw = self.generate(
            prompt, json_mode=False, max_tokens=450,
            purpose="summary",
        )
        if not raw:
            return ""
        return raw.replace("**", "").replace("###", "").strip()