"""Parser for pyproject.toml dependency files."""

from __future__ import annotations

import re
import sys
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    try:
        import tomli as tomllib
    except ImportError as exc:
        raise ImportError("tomli is required for Python < 3.11: pip install tomli") from exc

from depwatch.models import Dependency
from depwatch.parsers.base import BaseParser

_DEP_RE = re.compile(r"^([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[.*?\])?\s*(.*)?$")


class PyprojectParser(BaseParser):
    """Parse dependencies from pyproject.toml [project.dependencies]."""

    def parse(self, path: Path) -> list[Dependency]:
        """Parse a pyproject.toml file and return a list of dependencies."""
        with open(path, "rb") as f:
            data = tomllib.load(f)

        raw_deps: list[str] = data.get("project", {}).get("dependencies", [])
        dependencies: list[Dependency] = []

        for entry in raw_deps:
            entry = entry.strip()
            if not entry:
                continue

            match = _DEP_RE.match(entry)
            if not match:
                continue

            name = match.group(1)
            version_and_markers = match.group(4).strip() if match.group(4) else ""
            # Strip PEP 508 environment markers (everything after ";")
            version = version_and_markers.split(";", 1)[0].strip() or None

            dependencies.append(Dependency(name=name, specified_version=version))

        return dependencies
