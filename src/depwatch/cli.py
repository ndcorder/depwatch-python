"""CLI interface for depwatch."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from depwatch import __version__
from depwatch.cache import Cache
from depwatch.formatters import format_csv, format_json, format_rich
from depwatch.models import HealthStatus
from depwatch.parsers import detect_and_parse
from depwatch.scorer import score_dependency, severity_rank
from depwatch.sources.osv import fetch_vulnerabilities
from depwatch.sources.pypi import fetch_pypi_info

app = typer.Typer(
    name="depwatch",
    help="Monitor your dependencies for staleness, abandonment, and vulnerabilities.",
    add_completion=False,
)
console = Console()

_VALID_FORMATS = ("rich", "json", "csv")


def version_callback(value: bool) -> None:
    if value:
        print(f"depwatch {__version__}")
        raise typer.Exit()


@app.command()
def main(
    path: Optional[Path] = typer.Argument(  # noqa: UP007
        None,
        help="Path to project dir or dependency file",
        exists=True,
    ),
    output_format: str = typer.Option("rich", "--format", help="Output format: rich, json, csv"),
    threshold: int = typer.Option(365, help="Staleness threshold in days"),
    severity: str = typer.Option(
        "all", help="Minimum severity to report: all, stale, at-risk, critical"
    ),
    no_cache: bool = typer.Option(False, "--no-cache", help="Bypass local cache"),
    cache_ttl: float = typer.Option(24, "--cache-ttl", help="Cache TTL in hours"),
    ci: bool = typer.Option(False, "--ci", help="CI mode: no color, exit 1 if critical deps found"),
    version: Optional[bool] = typer.Option(  # noqa: UP007
        None, "--version", callback=version_callback, is_eager=True, help="Show version"
    ),
) -> None:
    """Analyze dependencies for staleness, abandonment, and vulnerabilities."""
    target = path or Path(".")

    # Validate options
    if output_format not in _VALID_FORMATS:
        console.print(
            f"[red]Error:[/red] Invalid format '{output_format}'. "
            f"Choose from: {', '.join(_VALID_FORMATS)}"
        )
        raise typer.Exit(1)

    severity_map = {"all": 0, "stale": 1, "at-risk": 2, "critical": 3}
    if severity not in severity_map:
        console.print(
            f"[red]Error:[/red] Invalid severity '{severity}'. "
            f"Choose from: {', '.join(severity_map)}"
        )
        raise typer.Exit(1)

    try:
        deps = detect_and_parse(target)
    except (FileNotFoundError, ValueError) as e:
        console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(1)

    if not deps:
        console.print("[yellow]No dependencies found.[/yellow]")
        raise typer.Exit()

    cache = None if no_cache else Cache(ttl_hours=cache_ttl)

    reports = asyncio.run(_analyze(deps, cache, threshold))

    # Filter by severity
    min_severity = severity_map[severity]
    reports = [r for r in reports if severity_rank(r.health) >= min_severity]
    reports.sort(key=lambda r: (-severity_rank(r.health), r.name))

    if output_format == "json":
        format_json(reports)
    elif output_format == "csv":
        format_csv(reports)
    else:
        format_rich(reports, ci_mode=ci)

    # CI exit code
    if ci and any(r.health == HealthStatus.CRITICAL for r in reports):
        raise typer.Exit(1)


async def _analyze(deps, cache, threshold):
    """Fetch PyPI and OSV data concurrently and score dependencies."""
    import httpx

    sem = asyncio.Semaphore(10)

    async def process_one(dep, client):
        async with sem:
            pypi_info = await fetch_pypi_info(dep.name, client, cache)
            vulns = await fetch_vulnerabilities(dep.name, client, cache)
            return score_dependency(
                name=dep.name,
                specified_version=dep.specified_version,
                pypi_info=pypi_info,
                vulnerabilities=vulns,
                threshold_days=threshold,
            )

    async with httpx.AsyncClient(timeout=30.0) as client:
        tasks = [process_one(dep, client) for dep in deps]
        return await asyncio.gather(*tasks)
