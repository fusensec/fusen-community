"""Suppression rules for known-accepted findings.

A suppression file is YAML. Every entry requires a ``reason`` — an
entry without one is skipped at load time so nobody can hide a
finding without explaining why. Optional ``until`` dates make a
temporary suppression expire automatically.
"""
from __future__ import annotations

import fnmatch
import logging
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import List, Optional

import yaml

from core.models import Finding

logger = logging.getLogger(__name__)


@dataclass
class SuppressionRule:
    rule_id: str = ""
    file_glob: str = ""
    url_glob: str = ""
    cwe: List[str] = field(default_factory=list)
    until: str = ""
    reason: str = ""
    owner: str = ""

    def expired(self, today: Optional[date] = None) -> bool:
        if not self.until:
            return False
        try:
            deadline = datetime.fromisoformat(self.until).date()
        except ValueError:
            return False
        return (today or date.today()) > deadline

    def matches(self, f: Finding) -> bool:
        if self.expired():
            return False
        if self.rule_id and self.rule_id not in (f.rule_id or ""):
            return False
        if self.file_glob:
            if not f.file_path:
                return False
            if not fnmatch.fnmatch(
                f.file_path.replace("\\", "/"), self.file_glob,
            ):
                return False
        if self.url_glob:
            if not f.url:
                return False
            if not fnmatch.fnmatch(f.url, self.url_glob):
                return False
        if self.cwe:
            have = {c.upper() for c in (f.cwe or [])}
            want = {c.upper() for c in self.cwe}
            if not (have & want):
                return False
        return True


class SuppressionSet:
    """A loaded set of suppression rules."""

    def __init__(self, rules: List[SuppressionRule]) -> None:
        self.rules = rules

    @classmethod
    def load(cls, path: str | Path) -> "SuppressionSet":
        p = Path(path)
        if not p.exists():
            logger.debug("No suppression file at %s", p)
            return cls([])
        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as e:
            logger.warning(
                "Suppression file %s invalid YAML: %s", p, e,
            )
            return cls([])

        raw = data.get("suppressions", []) or []
        rules: List[SuppressionRule] = []
        for i, entry in enumerate(raw, 1):
            if not isinstance(entry, dict):
                continue
            if not entry.get("reason"):
                logger.warning(
                    "Suppression entry %d in %s missing 'reason'; "
                    "skipped.", i, p,
                )
                continue
            rules.append(SuppressionRule(
                rule_id=str(entry.get("rule_id", "")),
                file_glob=str(entry.get("file_glob", "")),
                url_glob=str(entry.get("url_glob", "")),
                cwe=[str(c) for c in (entry.get("cwe") or [])],
                until=str(entry.get("until", "")),
                reason=str(entry.get("reason", "")),
                owner=str(entry.get("owner", "")),
            ))

        logger.info(
            "Loaded %d suppression rule(s) from %s", len(rules), p,
        )
        return cls(rules)

    def partition(
        self, findings: List[Finding],
    ) -> tuple[List[Finding], List[Finding]]:
        kept: List[Finding] = []
        suppressed: List[Finding] = []
        for f in findings:
            hit = next(
                (r for r in self.rules if r.matches(f)), None,
            )
            if hit is not None:
                f.filter_reason = "suppressed"
                suppressed.append(f)
                logger.debug(
                    "Suppressed %s in %s — %s",
                    f.rule_id, f.file_path, hit.reason,
                )
            else:
                kept.append(f)
        if suppressed:
            logger.info(
                "Suppressed %d finding(s) via suppression file",
                len(suppressed),
            )
        return kept, suppressed