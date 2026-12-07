"""DAST injection payloads, confirmation, and dynamic testing."""
from .payloads import (
    CLASSIC_PAYLOADS,
    LATEST_PAYLOADS,
    WAF_EVASION_PAYLOADS,
    build_payload_set,
)
from .confirmer import FindingConfirmer, ConfirmationResult
from .dynamic_tester import DynamicTester

# Backward-compat name. ``dast/checks/*.py`` and the API walkers
# import ``build_payload_set`` directly from ``.payloads``; the
# package ``__init__`` only needs to re-export the public surface.
PAYLOADS = CLASSIC_PAYLOADS

__all__ = [
    "PAYLOADS",
    "CLASSIC_PAYLOADS",
    "LATEST_PAYLOADS",
    "WAF_EVASION_PAYLOADS",
    "build_payload_set",
    "FindingConfirmer",
    "ConfirmationResult",
    "DynamicTester",
]