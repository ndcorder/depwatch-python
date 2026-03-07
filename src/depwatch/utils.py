"""Shared utilities."""

from __future__ import annotations

import re

# PEP 508 dependency name + optional extras + version specifier regex
DEP_RE = re.compile(r"^([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[.*?\])?\s*(.*)?$")


def normalize_package_name(name: str) -> str:
    """Normalize a package name per PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()
