"""Parser for requirements.txt dependency files."""

from __future__ import annotations

import re
from pathlib import Path

from depwatch.models import Dependency
from depwatch.parsers.base import BaseParser

_DEP_RE = re.compile(r"^([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[.*?\])?\s*(.*)?$")


class RequirementsParser(BaseParser):
    """Parse dependencies from requirements.txt files."""

    def parse(self, path: Path) -> list[Dependency]:
        """Parse a requirements.txt file and return a list of dependencies."""
        text = path.read_text(encoding="utf-8")
        dependencies: list[Dependency] = []

        for line in text.splitlines():
            line = line.strip()

            # Skip blank lines and comments
            if not line or line.startswith("#"):
                continue

            # Skip flags and options
            if line.startswith(("-r", "-e", "-i", "-c", "--")):
                continue

            # Strip inline comments
            line = line.split("#", 1)[0].strip()
            if not line:
                continue

            match = _DEP_RE.match(line)
            if not match:
                continue

            name = match.group(1)
            version_and_markers = match.group(4).strip() if match.group(4) else ""
            # Strip PEP 508 environment markers (everything after ";")
            version = version_and_markers.split(";", 1)[0].strip() or None

            dependencies.append(Dependency(name=name, specified_version=version))

        return dependencies
