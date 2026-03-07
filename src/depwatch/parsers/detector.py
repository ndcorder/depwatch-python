"""Auto-detect dependency files and parse them."""

from __future__ import annotations

from pathlib import Path

from depwatch.models import Dependency
from depwatch.parsers.pyproject import PyprojectParser
from depwatch.parsers.requirements import RequirementsParser


def detect_and_parse(path: Path) -> list[Dependency]:
    """Auto-detect and parse dependency files from a path.

    If path is a directory, look for pyproject.toml first, then requirements.txt.
    If path is a file, parse it based on its name.
    """
    if path.is_file():
        if path.name == "pyproject.toml":
            return PyprojectParser().parse(path)
        elif path.name.endswith(".txt"):
            return RequirementsParser().parse(path)
        else:
            raise ValueError(f"Unsupported file: {path.name}")

    # Directory mode - auto-detect
    pyproject = path / "pyproject.toml"
    if pyproject.exists():
        return PyprojectParser().parse(pyproject)

    requirements = path / "requirements.txt"
    if requirements.exists():
        return RequirementsParser().parse(requirements)

    raise FileNotFoundError(f"No pyproject.toml or requirements.txt found in {path}")
