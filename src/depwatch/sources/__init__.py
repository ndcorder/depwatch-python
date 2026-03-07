"""Data source clients for PyPI and OSV."""

from depwatch.sources.osv import fetch_vulnerabilities
from depwatch.sources.pypi import fetch_pypi_info

__all__ = ["fetch_pypi_info", "fetch_vulnerabilities"]
