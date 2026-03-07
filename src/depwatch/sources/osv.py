"""OSV vulnerability database client."""

from __future__ import annotations

import re

import httpx

from depwatch.cache import Cache
from depwatch.models import Vulnerability


def _normalize(name: str) -> str:
    """Normalize a package name per PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


async def fetch_vulnerabilities(
    package: str,
    client: httpx.AsyncClient,
    cache: Cache | None = None,
) -> list[Vulnerability]:
    """Fetch known vulnerabilities for a PyPI package from the OSV API."""
    cache_key = _normalize(package)
    if cache is not None:
        cached = cache.get("osv", cache_key)
        if cached is not None:
            return _parse_osv_response(cached)

    try:
        response = await client.post(
            "https://api.osv.dev/v1/query",
            json={"package": {"name": package, "ecosystem": "PyPI"}},
        )
    except httpx.HTTPError:
        return []
    if response.status_code >= 400:
        return []

    data = response.json()

    if cache is not None:
        cache.set("osv", cache_key, data)

    return _parse_osv_response(data)


def _parse_osv_response(data: dict) -> list[Vulnerability]:
    """Parse an OSV API response into a list of Vulnerability models."""
    vulns_raw = data.get("vulns", [])
    result: list[Vulnerability] = []

    for vuln in vulns_raw:
        vuln_id: str = vuln["id"]
        summary: str = vuln.get("summary", "")
        severity = _extract_severity(vuln)
        fixed_version = _extract_fixed_version(vuln)
        url = f"https://osv.dev/vulnerability/{vuln_id}"

        result.append(
            Vulnerability(
                id=vuln_id,
                summary=summary,
                severity=severity,
                fixed_version=fixed_version,
                url=url,
            )
        )

    return result


def _extract_severity(vuln: dict) -> str:
    """Extract severity from an OSV vulnerability entry.

    Checks database_specific.severity first, then falls back to the
    severity array (CVSS_V3 score field).
    """
    # Prefer database_specific.severity (e.g. "HIGH", "MODERATE", "CRITICAL")
    db_specific = vuln.get("database_specific", {})
    if isinstance(db_specific, dict):
        db_severity = db_specific.get("severity")
        if db_severity and isinstance(db_severity, str):
            return db_severity

    # Fall back to severity array
    severity_list = vuln.get("severity", [])
    if isinstance(severity_list, list) and severity_list:
        first = severity_list[0]
        if isinstance(first, dict):
            # Try to get a human-readable score from the CVSS vector
            score = first.get("score")
            if score:
                return str(score)
            # Return the type as a last resort
            vector_type = first.get("type", "")
            if vector_type:
                return vector_type

    return "UNKNOWN"


def _extract_fixed_version(vuln: dict) -> str | None:
    """Extract the first fixed version from an OSV vulnerability entry."""
    for affected in vuln.get("affected", []):
        for range_entry in affected.get("ranges", []):
            for event in range_entry.get("events", []):
                fixed = event.get("fixed")
                if fixed:
                    return str(fixed)
    return None
