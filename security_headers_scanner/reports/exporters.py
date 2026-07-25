"""Portable JSON, CSV, Markdown, and print-ready HTML report generation."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Literal

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from security_headers_scanner.models.scan import ScanResult

ReportFormat = Literal["json", "csv", "markdown", "html"]
TEMPLATE_DIRECTORY = Path(__file__).resolve().parent.parent / "templates"


def result_payload(result: ScanResult) -> dict[str, object]:
    """Serialize a result using JSON-safe Pydantic output."""
    return result.model_dump(mode="json")


def export_reports(
    result: ScanResult, output_directory: Path, formats: set[ReportFormat]
) -> list[Path]:
    """Write selected formats atomically enough for normal CLI use and return paths."""
    output_directory.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for report_format in sorted(formats):
        path = output_directory / f"security-headers-report.{_extension(report_format)}"
        if report_format == "json":
            path.write_text(json.dumps(result_payload(result), indent=2) + "\n", encoding="utf-8")
        elif report_format == "csv":
            _write_csv(result, path)
        elif report_format == "markdown":
            path.write_text(_render_markdown(result), encoding="utf-8")
        elif report_format == "html":
            path.write_text(_render_html(result), encoding="utf-8")
        written.append(path)
    return written


def _extension(report_format: ReportFormat) -> str:
    return {"json": "json", "csv": "csv", "markdown": "md", "html": "html"}[report_format]


def _write_csv(result: ScanResult, path: Path) -> None:
    fields = [
        "header",
        "state",
        "risk",
        "current_value",
        "recommended_value",
        "explanation",
        "mitigation",
        "owasp_reference",
        "browser_compatibility",
        "weight",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(result.assessments)


def _render_markdown(result: ScanResult) -> str:
    lines = ["# Security Headers Assessment", "", f"**Target:** {result.target_url}"]
    if result.error:
        return "\n".join(
            lines + ["", f"**Error:** {result.error.kind} — {result.error.message}", ""]
        )
    score = result.score
    if score is None:
        raise ValueError("successful scan results must include a score")
    lines += [
        f"**Final URL:** {result.final_url}",
        f"**Score:** {score.value}/100 ({score.grade.value}) · **Risk:** {score.risk.value.title()}",
        "",
        "## Findings",
        "",
        "| Header | State | Risk | Current value | Recommendation |",
        "| --- | --- | --- | --- | --- |",
    ]
    for finding in result.assessments:
        lines.append(
            "| {header} | {state} | {risk} | {current} | {recommended} |".format(
                header=finding.get("header", ""),
                state=finding.get("state", ""),
                risk=finding.get("risk", ""),
                current=str(finding.get("current_value") or "—").replace("|", "\\|"),
                recommended=str(finding.get("recommended_value") or "—").replace("|", "\\|"),
            )
        )
    lines += ["", "## Recommendations", ""]
    for finding in result.assessments:
        if finding.get("state") not in {"found", "recommended"}:
            lines.append(f"- **{finding.get('header')}:** {finding.get('mitigation')}")
    return "\n".join(lines) + "\n"


def _render_html(result: ScanResult) -> str:
    environment = Environment(
        loader=FileSystemLoader(TEMPLATE_DIRECTORY),
        autoescape=select_autoescape(["html", "xml"]),
        undefined=StrictUndefined,
    )
    return environment.get_template("report.html.j2").render(
        result=result, payload=result_payload(result)
    )
