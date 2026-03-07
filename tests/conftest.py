"""Shared test fixtures."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from depwatch.models import DependencyReport, HealthStatus, PyPIInfo, Vulnerability


@pytest.fixture
def sample_pypi_info():
    return PyPIInfo(
        latest_version="2.31.0",
        latest_release_date=datetime(2026, 1, 15, tzinfo=timezone.utc),
        total_releases=50,
        project_urls={"Source": "https://github.com/example/example"},
        yanked_versions=["1.0.0"],
        license="MIT",
    )


@pytest.fixture
def stale_pypi_info():
    return PyPIInfo(
        latest_version="1.0.0",
        latest_release_date=datetime(2020, 1, 1, tzinfo=timezone.utc),
        total_releases=5,
        project_urls={},
        yanked_versions=[],
        license="MIT",
    )


@pytest.fixture
def sample_vulnerability():
    return Vulnerability(
        id="CVE-2024-1234",
        summary="A critical vulnerability",
        severity="HIGH",
        fixed_version="2.32.0",
        url="https://osv.dev/vulnerability/CVE-2024-1234",
    )


@pytest.fixture
def sample_report(sample_pypi_info):
    return DependencyReport(
        name="requests",
        specified_version=">=2.28",
        latest_version="2.31.0",
        latest_release_date=sample_pypi_info.latest_release_date,
        days_since_release=30,
        vulnerabilities=[],
        health=HealthStatus.HEALTHY,
        health_reasons=[],
    )
