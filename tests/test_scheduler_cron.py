"""Cron next-run tests for the minute-tick scheduler."""
from datetime import datetime, timezone

from cloud.services.cron import next_run

SAT = datetime(2026, 12, 19, 14, 24, tzinfo=timezone.utc)  # Saturday


def test_daily_time_later_today():
    assert next_run("0 15 * * *", SAT) == SAT.replace(hour=15, minute=0)


def test_daily_time_passed_rolls_to_tomorrow():
    assert next_run("0 3 * * *", SAT) == datetime(
        2026, 12, 20, 3, 0, tzinfo=timezone.utc)


def test_every_15_minutes():
    assert next_run("*/15 * * * *", SAT).minute == 30


def test_weekday_only_skips_weekend():
    # Mon-Fri 09:00 from Saturday -> Monday 2026-12-21
    assert next_run("0 9 * * 1-5", SAT) == datetime(
        2026, 12, 21, 9, 0, tzinfo=timezone.utc)


def test_monthly_day():
    assert next_run("30 2 1 * *", SAT) == datetime(
        2027, 1, 1, 2, 30, tzinfo=timezone.utc)


def test_list_and_range():
    assert next_run("0 9,17 * * *", SAT).hour == 17


def test_invalid_falls_back_daily_0300():
    assert next_run("not a cron", SAT) == datetime(
        2026, 12, 20, 3, 0, tzinfo=timezone.utc)
