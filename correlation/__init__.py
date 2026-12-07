"""Fusen correlation engine — matches SAST and DAST findings.

Used by both the CLI (main.py run_all) and the cloud worker via
cloud.services.correlation_service.
"""
from .engine import CorrelationEngine
from .models import CorrelationMatch
from .correlator import Correlator

__all__ = ["CorrelationEngine", "CorrelationMatch", "Correlator"]
