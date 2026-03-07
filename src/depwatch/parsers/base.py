"""Abstract base parser interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from depwatch.models import Dependency


class BaseParser(ABC):
    """Base class for dependency file parsers."""

    @abstractmethod
    def parse(self, path: Path) -> list[Dependency]:
        """Parse a dependency file and return a list of dependencies."""
        ...
