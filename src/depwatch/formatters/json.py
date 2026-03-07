"""JSON formatter for dependency reports."""

from __future__ import annotations

import json

from depwatch.models import DependencyReport


def format_json(reports: list[DependencyReport]) -> str:
    """Format dependency reports as a JSON string and print it."""
    data = [report.model_dump(mode="json") for report in reports]
    output = json.dumps(data, indent=2)
    print(output)
    return output
