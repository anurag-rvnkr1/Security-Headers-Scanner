"""Rich terminal presentation with accessible color-independent labels."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from security_headers_scanner.models.scan import ScanResult


def render_terminal(result: ScanResult, console: Console | None = None) -> None:
    """Display a concise assessment and actionable findings in the terminal."""
    console = console or Console()
    if result.error:
        console.print(
            Panel.fit(
                f"[bold red]{result.error.kind.replace('_', ' ').title()}[/bold red]\n{result.error.message}",
                title="Scan failed",
                border_style="red",
            )
        )
        return
    if result.score is None:
        raise ValueError("successful scan results must include a score")
    score = result.score
    score_style = "green" if score.value >= 90 else "yellow" if score.value >= 70 else "red"
    summary = (
        f"[bold]{result.final_url}[/bold]\n"
        f"Score: [{score_style}]{score.value}/100 · {score.grade.value}[/{score_style}]  "
        f"Risk: [bold]{score.risk.value.upper()}[/bold]\n"
        f"HTTP {result.http_version or 'unknown'} · Status {result.status_code} · "
        f"{result.response_time_ms or 0:.0f} ms"
    )
    console.print(Panel(summary, title="Security Headers Assessment", border_style=score_style))
    table = Table(show_header=True, header_style="bold cyan", expand=True)
    table.add_column("Header", style="bold", no_wrap=True)
    table.add_column("State")
    table.add_column("Risk")
    table.add_column("Current value", overflow="fold")
    for finding in result.assessments:
        risk = str(finding.get("risk", "info")).upper()
        style = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "green"}.get(
            risk, "cyan"
        )
        table.add_row(
            str(finding.get("header", "")),
            str(finding.get("state", "")).replace("_", " ").upper(),
            f"[{style}]{risk}[/{style}]",
            str(finding.get("current_value") or "—"),
        )
    console.print(table)
