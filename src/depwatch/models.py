"""Data models for depwatch."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class Dependency(BaseModel):
    """A parsed dependency from a project file."""

    name: str
    specified_version: str | None = None


class PyPIInfo(BaseModel):
    """Information about a package from PyPI."""

    latest_version: str
    latest_release_date: datetime
    total_releases: int
    project_urls: dict[str, str] = Field(default_factory=dict)
    yanked_versions: list[str] = Field(default_factory=list)
    license: str | None = None


class Vulnerability(BaseModel):
    """A known vulnerability from OSV."""

    id: str
    summary: str = ""
    severity: str = "UNKNOWN"
    fixed_version: str | None = None
    url: str = ""


class HealthStatus(str, Enum):
    """Health status levels."""

    HEALTHY = "HEALTHY"
    STALE = "STALE"
    AT_RISK = "AT_RISK"
    CRITICAL = "CRITICAL"


class DependencyReport(BaseModel):
    """Full health report for a single dependency."""

    name: str
    specified_version: str | None = None
    latest_version: str | None = None
    latest_release_date: datetime | None = None
    days_since_release: int | None = None
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    health: HealthStatus = HealthStatus.HEALTHY
    health_reasons: list[str] = Field(default_factory=list)
