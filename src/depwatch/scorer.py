"""Health scoring logic for dependencies."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from depwatch.models import DependencyReport, HealthStatus, PyPIInfo, Vulnerability

# Priority ordering: higher index = worse status.
_SEVERITY_ORDER: list[HealthStatus] = [
    HealthStatus.HEALTHY,
    HealthStatus.STALE,
    HealthStatus.AT_RISK,
    HealthStatus.CRITICAL,
]
_SEVERITY_RANK: dict[HealthStatus, int] = {s: i for i, s in enumerate(_SEVERITY_ORDER)}


def severity_rank(status: HealthStatus) -> int:
    """Return the numeric severity rank for a health status (higher = worse)."""
    return _SEVERITY_RANK[status]


def _escalate(current: HealthStatus, candidate: HealthStatus) -> HealthStatus:
    """Return whichever status is more severe."""
    if _SEVERITY_RANK[candidate] > _SEVERITY_RANK[current]:
        return candidate
    return current


def score_dependency(
    name: str,
    specified_version: str | None,
    pypi_info: PyPIInfo | None,
    vulnerabilities: list[Vulnerability],
    threshold_days: int = 365,
) -> DependencyReport:
    """Score a dependency's health based on PyPI info and vulnerabilities."""
    report = DependencyReport(
        name=name,
        specified_version=specified_version,
    )

    if pypi_info is None:
        report.health = HealthStatus.AT_RISK
        report.health_reasons.append("Package not found on PyPI")
        return report

    report.latest_version = pypi_info.latest_version
    report.latest_release_date = pypi_info.latest_release_date

    now = datetime.now(timezone.utc)
    delta = now - pypi_info.latest_release_date
    report.days_since_release = delta.days

    status = HealthStatus.HEALTHY

    # Check staleness
    if delta.days > threshold_days:
        status = _escalate(status, HealthStatus.STALE)
        report.health_reasons.append(
            f"No release in {delta.days} days (threshold: {threshold_days})"
        )

    # Check yanked versions: strip leading specifier (==, >=, etc.) for comparison
    if specified_version:
        bare_version = re.sub(r"^[!=<>~]+", "", specified_version).strip()
        if bare_version and bare_version in pypi_info.yanked_versions:
            status = _escalate(status, HealthStatus.AT_RISK)
            report.health_reasons.append(f"Installed version {bare_version} is yanked")

    # Check missing source repo
    has_repo = any(
        key.lower() in ("source", "repository", "homepage", "source code")
        for key in pypi_info.project_urls
    )
    if not has_repo:
        report.health_reasons.append("No source repository URL found")

    # Check vulnerabilities
    report.vulnerabilities = vulnerabilities
    if vulnerabilities:
        severities = {v.severity.upper() for v in vulnerabilities}
        if severities & {"HIGH", "CRITICAL"}:
            status = _escalate(status, HealthStatus.CRITICAL)
            report.health_reasons.append(
                f"Has {len(vulnerabilities)} known vulnerability(ies) with HIGH/CRITICAL severity"
            )
        else:
            status = _escalate(status, HealthStatus.AT_RISK)
            report.health_reasons.append(f"Has {len(vulnerabilities)} known vulnerability(ies)")

    report.health = status
    return report
