"""Command-line interface for authorized security header assessments."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console

from security_headers_scanner import __version__
from security_headers_scanner.config import load_settings
from security_headers_scanner.models import AddressFamily, ScanOptions
from security_headers_scanner.reports import export_reports
from security_headers_scanner.reports.terminal import render_terminal
from security_headers_scanner.scanner import SecurityHeadersScanner
from security_headers_scanner.utils.logging import configure_logging

app = typer.Typer(
    name="security-headers-scanner",
    help="Assess HTTP response headers against modern browser security practices.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


def _parse_headers(values: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for value in values:
        if ":" not in value:
            raise typer.BadParameter("request headers must use 'Name: value' format")
        name, content = value.split(":", 1)
        if not name.strip() or not content.strip() or "\n" in value or "\r" in value:
            raise typer.BadParameter("request headers must be non-empty single-line values")
        parsed[name.strip()] = content.strip()
    return parsed


@app.command()
def scan(
    url: Annotated[str, typer.Argument(help="Absolute HTTP(S) URL to assess.")],
    json_report: Annotated[bool, typer.Option("--json", help="Write a JSON report.")] = False,
    html_report: Annotated[
        bool, typer.Option("--html", help="Write a print-ready HTML report.")
    ] = False,
    csv_report: Annotated[bool, typer.Option("--csv", help="Write a CSV findings report.")] = False,
    markdown_report: Annotated[
        bool, typer.Option("--markdown", help="Write a Markdown report.")
    ] = False,
    output: Annotated[
        Path, typer.Option("--output", "-o", help="Directory for generated reports.")
    ] = Path("reports"),
    config: Annotated[
        Path | None, typer.Option("--config", help="YAML or TOML settings file.")
    ] = None,
    timeout: Annotated[float | None, typer.Option("--timeout", min=0.1, max=120.0)] = None,
    retries: Annotated[int | None, typer.Option("--retries", min=0, max=5)] = None,
    proxy: Annotated[
        str | None, typer.Option("--proxy", help="HTTP(S) or SOCKS5 proxy URL.")
    ] = None,
    follow_redirects: Annotated[
        bool | None, typer.Option("--follow-redirects/--no-follow-redirects")
    ] = None,
    ignore_ssl: Annotated[
        bool, typer.Option("--ignore-ssl", help="Disable TLS certificate verification.")
    ] = False,
    address_family: Annotated[
        AddressFamily, typer.Option("--address-family", case_sensitive=False)
    ] = AddressFamily.AUTO,
    allow_private_network: Annotated[
        bool,
        typer.Option("--allow-private-network", help="Allow RFC1918, loopback, and local targets."),
    ] = False,
    user_agent: Annotated[str | None, typer.Option("--user-agent")] = None,
    header: Annotated[
        list[str] | None, typer.Option("--header", help="Additional request header; repeatable.")
    ] = None,
    threads: Annotated[
        int, typer.Option("--threads", min=1, max=32, help="Concurrent header-analysis workers.")
    ] = 1,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="Suppress terminal rendering.")
    ] = False,
) -> None:
    """Scan one authorized website and optionally write one or more reports."""
    configure_logging(verbose=verbose, quiet=quiet)
    try:
        settings = load_settings(
            config,
            {
                "timeout_seconds": timeout,
                "retries": retries,
                "follow_redirects": follow_redirects,
                "verify_tls": False if ignore_ssl else None,
                "allow_private_network": allow_private_network or None,
                "user_agent": user_agent,
            },
        )
        options = ScanOptions.model_validate(
            {
                "url": url,
                "timeout_seconds": settings.timeout_seconds,
                "retries": settings.retries,
                "follow_redirects": settings.follow_redirects,
                "max_redirects": settings.max_redirects,
                "verify_tls": settings.verify_tls,
                "proxy": proxy,
                "user_agent": settings.user_agent,
                "request_headers": _parse_headers(header or []),
                "address_family": address_family,
                "allow_private_network": settings.allow_private_network,
                "analysis_workers": threads,
            }
        )
    except (ValidationError, ValueError) as exc:
        console.print(f"[bold red]Invalid configuration:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    if ignore_ssl and not quiet:
        console.print(
            "[bold yellow]Warning:[/bold yellow] TLS certificate verification is disabled."
        )
    formats = {
        name
        for enabled, name in (
            (json_report, "json"),
            (html_report, "html"),
            (csv_report, "csv"),
            (markdown_report, "markdown"),
        )
        if enabled
    }
    scanner = SecurityHeadersScanner()
    with console.status(
        "[bold cyan]Scanning target and analyzing response headers…", spinner="dots"
    ):
        result = scanner.scan(options)
    if not quiet:
        render_terminal(result, console)
    if formats:
        paths = export_reports(result, output, formats)  # type: ignore[arg-type]
        if not quiet:
            for path in paths:
                console.print(f"[green]Report written:[/green] {path}")
    if result.error:
        raise typer.Exit(code=1)


def version_callback(value: bool) -> None:
    """Print the installed version before command dispatch."""
    if value:
        typer.echo(__version__)
        raise typer.Exit()


@app.callback()
def root(
    version: Annotated[
        bool | None, typer.Option("--version", callback=version_callback, is_eager=True)
    ] = None,
) -> None:
    """Security-Headers-Scanner command group."""


def main() -> None:
    """Console script entry point."""
    app()
