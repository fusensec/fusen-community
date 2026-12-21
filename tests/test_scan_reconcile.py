"""Stale RUNNING reconciliation: pure helper, no DB/queue imports."""
from datetime import datetime, timedelta, timezone

from cloud.services.scan_reconcile import is_stale_running

NOW = datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc)


def test_running_past_job_timeout_is_stale():
    assert is_stale_running("running", NOW - timedelta(hours=3), NOW)


def test_running_within_job_timeout_is_not_stale():
    assert not is_stale_running("running", NOW - timedelta(hours=1), NOW)


def test_terminal_status_never_stale():
    assert not is_stale_running("completed", NOW - timedelta(days=1), NOW)
    assert not is_stale_running("timeout", NOW - timedelta(days=1), NOW)


def test_missing_started_at_not_stale():
    assert not is_stale_running("running", None, NOW)


def test_naive_started_at_treated_as_utc():
    naive = (NOW - timedelta(hours=3)).replace(tzinfo=None)
    assert is_stale_running("running", naive, NOW)
