"""Out-of-band (OOB) collaborator integration.

Consumed by the DAST scanner when ``DastConfig.oob.enabled`` is
True. When disabled (the default), the scanner never imports the
machinery that reaches this package's runtime — the `enabled`
check lives at the call site in ``dast/scanner.py``.

Public API
----------
``OOBClient``      the collaborator API client (poll, generate host)
``OOBInteraction`` one callback record
``OOBStore``       abstract persistence interface
``SqliteOOBStore`` file-backed persistence for CLI mode
``MemoryOOBStore``  in-process persistence for cloud mode
``OOBCorrelator``   bridge between injection and polling
"""
from .client import OOBClient, OOBInteraction
from .correlator import OOBCorrelator
from .store import MemoryOOBStore, OOBStore, SqliteOOBStore

__all__ = [
    "OOBClient",
    "OOBInteraction",
    "OOBStore",
    "SqliteOOBStore",
    "MemoryOOBStore",
    "OOBCorrelator",
]