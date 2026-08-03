"""Tests for output formatters."""

from __future__ import annotations

import json as json_mod
from datetime import datetime, timezone

from depwatch.formatters.csv import format_csv
from depwatch.formatters.json import format_json
from depwatch.formatters.rich import format_rich
from depwatch.models import DependencyReport, HealthStatus


def _make_reports():
    return [
        DependencyReport(
            name="requests",
            specified_version=">=2.28",
            latest_version="2.31.0",
            latest_release_date=datetime(2024, 1, 15, tzinfo=timezone.utc),
            days_since_release=30,
            vulnerabilities=[],
            health=HealthStatus.HEALTHY,
            health_reasons=[],
        ),
        DependencyReport(
            name="old-lib",
            specified_version=None,
            latest_version="0.1.0",
            latest_release_date=datetime(2020, 1, 1, tzinfo=timezone.utc),
            days_since_release=1500,
            vulnerabilities=[],
            health=HealthStatus.STALE,
            health_reasons=["No release in 1500 days"],
        ),
    ]


class TestJsonFormatter:
    def test_output_is_valid_json(self):
        reports = _make_reports()
        result = format_json(reports)
        parsed = json_mod.loads(result)
        assert len(parsed) == 2
        assert parsed[0]["name"] == "requests"
        assert parsed[0]["health"] == "HEALTHY"

    def test_empty(self):
        result = format_json([])
        assert json_mod.loads(result) == []


class TestCsvFormatter:
    def test_output_has_header(self):
        reports = _make_reports()
        result = format_csv(reports)
        lines = result.strip().split("\n")
        assert "package" in lines[0]
        assert len(lines) == 3  # header + 2 data rows

    def test_empty(self):
        result = format_csv([])
        lines = result.strip().split("\n")
        assert len(lines) == 1  # header only


class TestRichFormatter:
    def test_no_crash(self):
        """Just verify it runs without error."""
        reports = _make_reports()
        format_rich(reports)

    def test_ci_mode(self):
        reports = _make_reports()
        format_rich(reports, ci_mode=True)
