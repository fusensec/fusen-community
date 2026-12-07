"""Shared ReportLab flowables and helpers.

Consumed by both ``sast/reporting/pdf_report.py`` and
``dast/reporting/pdf_report.py``. Anything here must not import
from either scanner package — it is pure ReportLab.
"""
from .charts import SeverityBarChart

__all__ = ["SeverityBarChart"]