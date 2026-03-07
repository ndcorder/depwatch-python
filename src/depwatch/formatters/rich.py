"""Rich table formatter for dependency reports."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from depwatch.models import DependencyReport, HealthStatus

_HEALTH_STYLES: dict[HealthStatus, str] = {
    HealthStatus.HEALTHY: "green",
    HealthStatus.STALE: "yellow",
    HealthStatus.AT_RISK: "dark_orange",
    HealthStatus.CRITICAL: "bold red",
}


def format_rich(reports: list[DependencyReport], ci_mode: bool = False) -> None:
    """Print a rich-formatted table of dependency reports."""
    console = Console(force_terminal=False, no_color=True) if ci_mode else Console()

    table = Table(title="Dependency Health Report")
    table.add_column("Package", style="cyan", no_wrap=True)
    table.add_column("Installed")
    table.add_column("Latest")
    table.add_column("Last Release")
    table.add_column("Vulns", justify="right")
    table.add_column("Health")

    for report in reports:
        style = _HEALTH_STYLES.get(report.health, "")

        days_str = (
            f"{report.days_since_release} days ago"
            if report.days_since_release is not None
            else "N/A"
        )

        vuln_count = str(len(report.vulnerabilities))

        table.add_row(
            report.name,
            report.specified_version or "N/A",
            report.latest_version or "N/A",
            days_str,
            vuln_count,
            f"[{style}]{report.health.value}[/{style}]",
        )

    console.print(table)
