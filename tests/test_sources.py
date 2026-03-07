"""Tests for API source clients (mocked)."""

from __future__ import annotations


import httpx
import pytest
import respx

from depwatch.sources.pypi import fetch_pypi_info
from depwatch.sources.osv import fetch_vulnerabilities


@pytest.fixture
def pypi_response():
    return {
        "info": {
            "version": "2.31.0",
            "license": "Apache-2.0",
            "project_urls": {
                "Source": "https://github.com/psf/requests",
            },
        },
        "releases": {
            "2.30.0": [{"upload_time_iso_8601": "2023-05-01T00:00:00Z", "yanked": False}],
            "2.31.0": [{"upload_time_iso_8601": "2024-01-15T12:00:00Z", "yanked": False}],
            "1.0.0": [{"upload_time_iso_8601": "2012-01-01T00:00:00Z", "yanked": True}],
        },
    }


@pytest.fixture
def osv_response():
    return {
        "vulns": [
            {
                "id": "CVE-2024-1234",
                "summary": "A vulnerability",
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                ],
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "2.32.0"},
                                ],
                            }
                        ]
                    }
                ],
            }
        ]
    }


class TestPyPIClient:
    @respx.mock
    @pytest.mark.asyncio
    async def test_fetch_success(self, pypi_response):
        respx.get("https://pypi.org/pypi/requests/json").mock(
            return_value=httpx.Response(200, json=pypi_response)
        )
        async with httpx.AsyncClient() as client:
            info = await fetch_pypi_info("requests", client)
        assert info is not None
        assert info.latest_version == "2.31.0"
        assert info.total_releases == 3
        assert "1.0.0" in info.yanked_versions

    @respx.mock
    @pytest.mark.asyncio
    async def test_fetch_not_found(self):
        respx.get("https://pypi.org/pypi/nonexistent/json").mock(return_value=httpx.Response(404))
        async with httpx.AsyncClient() as client:
            info = await fetch_pypi_info("nonexistent", client)
        assert info is None


class TestOSVClient:
    @respx.mock
    @pytest.mark.asyncio
    async def test_fetch_vulns(self, osv_response):
        respx.post("https://api.osv.dev/v1/query").mock(
            return_value=httpx.Response(200, json=osv_response)
        )
        async with httpx.AsyncClient() as client:
            vulns = await fetch_vulnerabilities("requests", client)
        assert len(vulns) == 1
        assert vulns[0].id == "CVE-2024-1234"
        assert vulns[0].severity == "HIGH"
        assert vulns[0].fixed_version == "2.32.0"

    @respx.mock
    @pytest.mark.asyncio
    async def test_fetch_no_vulns(self):
        respx.post("https://api.osv.dev/v1/query").mock(return_value=httpx.Response(200, json={}))
        async with httpx.AsyncClient() as client:
            vulns = await fetch_vulnerabilities("safe-package", client)
        assert vulns == []
