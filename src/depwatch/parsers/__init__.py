"""Dependency file parsers."""

from depwatch.parsers.base import BaseParser
from depwatch.parsers.detector import detect_and_parse
from depwatch.parsers.pyproject import PyprojectParser
from depwatch.parsers.requirements import RequirementsParser

__all__ = ["BaseParser", "PyprojectParser", "RequirementsParser", "detect_and_parse"]
