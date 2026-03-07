"""PyPI JSON API client."""

from __future__ import annotations

import re
from datetime import datetime, timezone

import httpx

from depwatch.cache import Cache
from depwatch.models import PyPIInfo


def _normalize(name: str) -> str:
    """Normalize a package name per PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


async def fetch_pypi_info(
    package: str,
    client: httpx.AsyncClient,
    cache: Cache | None = None,
) -> PyPIInfo | None:
    """Fetch package information from the PyPI JSON API.

    Returns None if the package is not found (404).
    """
    cache_key = _normalize(package)
    if cache is not None:
        cached = cache.get("pypi", cache_key)
        if cached is not None:
            return _parse_pypi_response(cached)

    try:
        response = await client.get(f"https://pypi.org/pypi/{package}/json")
    except httpx.HTTPError:
        return None
    if response.status_code == 404:
        return None
    if response.status_code >= 400:
        return None

    data = response.json()

    if cache is not None:
        cache.set("pypi", cache_key, data)

    return _parse_pypi_response(data)


def _parse_pypi_response(data: dict) -> PyPIInfo:
    """Parse a PyPI JSON API response into a PyPIInfo model."""
    info = data["info"]
    releases: dict[str, list[dict]] = data.get("releases", {})

    latest_version: str = info["version"]
    license_str: str | None = info.get("license") or None
    project_urls: dict[str, str] = info.get("project_urls") or {}

    # Collect yanked versions
    yanked_versions: list[str] = []
    for version, files in releases.items():
        if any(f.get("yanked", False) for f in files):
            yanked_versions.append(version)

    # Find the latest release date from the latest version's uploads
    latest_release_date = _get_latest_release_date(releases, latest_version)

    total_releases = len(releases)

    return PyPIInfo(
        latest_version=latest_version,
        latest_release_date=latest_release_date,
        total_releases=total_releases,
        project_urls=project_urls,
        yanked_versions=yanked_versions,
        license=license_str,
    )


def _get_latest_release_date(releases: dict[str, list[dict]], version: str) -> datetime:
    """Get the most recent upload timestamp for a given version."""
    version_files = releases.get(version, [])
    timestamps: list[datetime] = []
    for f in version_files:
        ts = f.get("upload_time_iso_8601")
        if ts:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            timestamps.append(dt)
    if not timestamps:
        # Fallback: use upload_time field
        for f in version_files:
            ts = f.get("upload_time")
            if ts:
                dt = datetime.fromisoformat(ts)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                timestamps.append(dt)
    if not timestamps:
        return datetime.min.replace(tzinfo=timezone.utc)
    return max(timestamps)
