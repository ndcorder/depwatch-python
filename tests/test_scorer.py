"""Tests for health scoring."""

from __future__ import annotations


from depwatch.models import HealthStatus, Vulnerability
from depwatch.scorer import score_dependency


class TestScorer:
    def test_healthy(self, sample_pypi_info):
        report = score_dependency("requests", ">=2.28", sample_pypi_info, [])
        assert report.health == HealthStatus.HEALTHY

    def test_stale(self, stale_pypi_info):
        report = score_dependency("old-pkg", None, stale_pypi_info, [], threshold_days=365)
        assert report.health == HealthStatus.STALE
        assert any("No release" in r for r in report.health_reasons)

    def test_yanked_bare_version(self, sample_pypi_info):
        report = score_dependency("pkg", "1.0.0", sample_pypi_info, [])
        assert report.health == HealthStatus.AT_RISK
        assert any("yanked" in r for r in report.health_reasons)

    def test_yanked_with_specifier(self, sample_pypi_info):
        report = score_dependency("pkg", "==1.0.0", sample_pypi_info, [])
        assert report.health == HealthStatus.AT_RISK
        assert any("yanked" in r for r in report.health_reasons)

    def test_critical_vuln(self, sample_pypi_info, sample_vulnerability):
        report = score_dependency("pkg", ">=2.28", sample_pypi_info, [sample_vulnerability])
        assert report.health == HealthStatus.CRITICAL

    def test_low_vuln(self, sample_pypi_info):
        low_vuln = Vulnerability(
            id="CVE-2024-5678",
            summary="Minor issue",
            severity="LOW",
            url="https://osv.dev/vulnerability/CVE-2024-5678",
        )
        report = score_dependency("pkg", ">=2.28", sample_pypi_info, [low_vuln])
        assert report.health == HealthStatus.AT_RISK

    def test_not_found(self):
        report = score_dependency("nonexistent", None, None, [])
        assert report.health == HealthStatus.AT_RISK
        assert any("not found" in r.lower() for r in report.health_reasons)

    def test_critical_overrides_stale(self, stale_pypi_info, sample_vulnerability):
        report = score_dependency("pkg", None, stale_pypi_info, [sample_vulnerability])
        assert report.health == HealthStatus.CRITICAL
