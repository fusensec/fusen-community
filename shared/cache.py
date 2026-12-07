"""Content-hashed disk cache for LLM responses.

The cache key includes the prompt version so that changing a
prompt template invalidates old entries automatically.
"""
from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


class DiskCache:
    """Persist LLM enrichment keyed by content hash.

    Parameters
    ----------
    cache_dir:
        Directory for cache files. ``None`` disables caching.
    namespace:
        Logical partition, e.g. ``"sast"`` or ``"dast"``.
    version:
        Prompt version string. Include this whenever prompt text
        changes so stale results are not served.
    """

    def __init__(
        self,
        cache_dir: Optional[str],
        namespace: str,
        version: str,
    ) -> None:
        self._dir: Optional[Path] = None
        if cache_dir:
            self._dir = Path(cache_dir) / namespace / version
            self._dir.mkdir(parents=True, exist_ok=True)
        self.namespace = namespace
        self.version = version

    @staticmethod
    def make_key(*parts: Any) -> str:
        """Stable hash from arbitrary parts."""
        joined = "|".join(str(p) for p in parts)
        return hashlib.sha256(
            joined.encode("utf-8", errors="ignore")
        ).hexdigest()[:32]

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        if not self._dir:
            return None
        p = self._dir / f"{key}.json"
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None

    def put(self, key: str, value: Dict[str, Any]) -> None:
        if not self._dir:
            return
        try:
            (self._dir / f"{key}.json").write_text(
                json.dumps(value, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except Exception as e:
            logger.debug("Cache write failed: %s", e)