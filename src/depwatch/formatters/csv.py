"""CSV formatter for dependency reports."""

from __future__ import annotations

import csv
import io

from depwatch.models import DependencyReport


def format_csv(reports: list[DependencyReport]) -> str:
    """Format dependency reports as a CSV string and print it."""
    buf = io.StringIO()
    writer = csv.writer(buf)

    writer.writerow(
        [
            "package",
            "installed_version",
            "latest_version",
            "days_since_release",
            "vulnerabilities",
            "health",
            "health_reasons",
        ]
    )

    for report in reports:
        writer.writerow(
            [
                report.name,
                report.specified_version or "",
                report.latest_version or "",
                report.days_since_release if report.days_since_release is not None else "",
                len(report.vulnerabilities),
                report.health.value,
                "; ".join(report.health_reasons),
            ]
        )

    output = buf.getvalue()
    print(output, end="")
    return output
