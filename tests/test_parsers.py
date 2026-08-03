"""Tests for dependency parsers."""

from __future__ import annotations

from pathlib import Path
from textwrap import dedent

import pytest

from depwatch.parsers.detector import detect_and_parse
from depwatch.parsers.pyproject import PyprojectParser
from depwatch.parsers.requirements import RequirementsParser


class TestPyprojectParser:
    def test_parse_basic(self, tmp_path: Path):
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text(
            dedent("""\
            [project]
            name = "myproject"
            dependencies = [
                "requests>=2.28",
                "flask==2.0.1",
                "numpy",
            ]
        """)
        )
        deps = PyprojectParser().parse(pyproject)
        assert len(deps) == 3
        assert deps[0].name == "requests"
        assert deps[0].specified_version == ">=2.28"
        assert deps[1].name == "flask"
        assert deps[1].specified_version == "==2.0.1"
        assert deps[2].name == "numpy"
        assert deps[2].specified_version is None

    def test_parse_with_extras(self, tmp_path: Path):
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text(
            dedent("""\
            [project]
            name = "myproject"
            dependencies = ["rich[jupyter]>=13.0"]
        """)
        )
        deps = PyprojectParser().parse(pyproject)
        assert len(deps) == 1
        assert deps[0].name == "rich"
        assert deps[0].specified_version == ">=13.0"

    def test_parse_with_markers(self, tmp_path: Path):
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text(
            dedent("""\
            [project]
            name = "myproject"
            dependencies = [
                "requests>=2.28; python_version>='3.8'",
                "dataclasses; python_version<'3.7'",
            ]
        """)
        )
        deps = PyprojectParser().parse(pyproject)
        assert len(deps) == 2
        assert deps[0].name == "requests"
        assert deps[0].specified_version == ">=2.28"
        assert deps[1].name == "dataclasses"
        assert deps[1].specified_version is None

    def test_parse_no_dependencies(self, tmp_path: Path):
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text(
            dedent("""\
            [project]
            name = "myproject"
        """)
        )
        deps = PyprojectParser().parse(pyproject)
        assert deps == []


class TestRequirementsParser:
    def test_parse_basic(self, tmp_path: Path):
        req = tmp_path / "requirements.txt"
        req.write_text(
            dedent("""\
            requests>=2.28
            flask==2.0.1
            numpy
        """)
        )
        deps = RequirementsParser().parse(req)
        assert len(deps) == 3
        assert deps[0].name == "requests"
        assert deps[0].specified_version == ">=2.28"

    def test_skip_comments_and_blanks(self, tmp_path: Path):
        req = tmp_path / "requirements.txt"
        req.write_text(
            dedent("""\
            # A comment
            requests>=2.28

            # Another comment
            flask
        """)
        )
        deps = RequirementsParser().parse(req)
        assert len(deps) == 2

    def test_skip_flags(self, tmp_path: Path):
        req = tmp_path / "requirements.txt"
        req.write_text(
            dedent("""\
            -r other.txt
            -e git+https://example.com
            --index-url https://pypi.org/simple
            requests>=2.28
        """)
        )
        deps = RequirementsParser().parse(req)
        assert len(deps) == 1
        assert deps[0].name == "requests"

    def test_skip_constraints(self, tmp_path: Path):
        req = tmp_path / "requirements.txt"
        req.write_text(
            dedent("""\
            -c constraints.txt
            requests>=2.28
        """)
        )
        deps = RequirementsParser().parse(req)
        assert len(deps) == 1
        assert deps[0].name == "requests"

    def test_environment_markers(self, tmp_path: Path):
        req = tmp_path / "requirements.txt"
        req.write_text('requests>=2.28; python_version>="3.8"\n')
        deps = RequirementsParser().parse(req)
        assert len(deps) == 1
        assert deps[0].specified_version == ">=2.28"

    def test_inline_comments(self, tmp_path: Path):
        req = tmp_path / "requirements.txt"
        req.write_text("requests>=2.28  # HTTP library\n")
        deps = RequirementsParser().parse(req)
        assert len(deps) == 1
        assert deps[0].specified_version == ">=2.28"


class TestDetector:
    def test_detect_pyproject(self, tmp_path: Path):
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text(
            dedent("""\
            [project]
            name = "test"
            dependencies = ["requests>=2.28"]
        """)
        )
        deps = detect_and_parse(tmp_path)
        assert len(deps) == 1

    def test_detect_requirements(self, tmp_path: Path):
        req = tmp_path / "requirements.txt"
        req.write_text("requests>=2.28\n")
        deps = detect_and_parse(tmp_path)
        assert len(deps) == 1

    def test_detect_nothing(self, tmp_path: Path):
        with pytest.raises(FileNotFoundError):
            detect_and_parse(tmp_path)

    def test_direct_file(self, tmp_path: Path):
        req = tmp_path / "requirements.txt"
        req.write_text("flask\n")
        deps = detect_and_parse(req)
        assert len(deps) == 1
