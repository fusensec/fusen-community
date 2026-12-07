"""Tiny helper so every check can retrieve the detected WAF name
without knowing about ``config.waf_evasion``.

The scanner writes ``config.waf_evasion.detected_waf`` after the WAF
probe. Every consumer can call ``detected_waf(config)`` and get a
normalized name (or an empty string if no WAF was detected).
"""
from __future__ import annotations


def detected_waf(config) -> str:
    evasion = getattr(config, "waf_evasion", None)
    if evasion is None:
        return ""
    return str(getattr(evasion, "detected_waf", "") or "")