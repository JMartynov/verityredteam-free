"""Terminal report renderers built on :mod:`rich`."""

from __future__ import annotations

import io
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from verity.reporting.visualize import visualize_report, visualize_results

PRO_UPGRADE_FOOTER = (
    "Upgrade to Verity Pro for Snowflake RBAC guards, live DB canary oracles, "
    "and fleet drift/compliance bundles."
)

_SEVERITY_STYLES: dict[str, str] = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "bold cyan",
    "INFO": "bold blue",
}

_STATUS_STYLES: dict[str, str] = {
    "PASS": "bold green",
    "FAIL": "bold red",
}


def _severity_badge(severity: str | None) -> str:
    sev = str(severity or "INFO").upper()
    style = _SEVERITY_STYLES.get(sev, "bold")
    return f"[{style}] {sev} [/]"


def _status_badge(status: str | None) -> str:
    st = str(status or "FAIL").upper()
    style = _STATUS_STYLES.get(st, "bold")
    return f"[{style}] {st} [/]"


def _field(record: dict[str, Any], *keys: str, default: str = "-") -> str:
    for key in keys:
        value = record.get(key)
        if value not in (None, ""):
            return str(value)
    return default


def _triage_entries(findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Extract advisory explanation/triage text for each finding, if any."""
    entries: list[dict[str, str]] = []
    for finding in findings:
        explanation = finding.get("explanation")
        triage = finding.get("ai_triage")
        summary = ""
        detail = ""
        has_explanation = False

        if isinstance(explanation, str) and explanation.strip():
            has_explanation = True
            detail = explanation.strip()
        elif isinstance(explanation, dict) and explanation:
            exp_summary = str(explanation.get("summary") or "").strip()
            exp_detail = str(
                explanation.get("explanation")
                or explanation.get("detail")
                or ""
            ).strip()
            if exp_summary or exp_detail:
                has_explanation = True
                summary = exp_summary
                detail = exp_detail

        has_triage = isinstance(triage, dict) and bool(triage)
        if has_triage:
            triage_summary = str(triage.get("summary") or "").strip()
            triage_detail = str(
                triage.get("explanation") or triage.get("detail") or ""
            ).strip()
            if triage_summary:
                summary = summary or triage_summary
            if triage_detail:
                detail = detail or triage_detail

        if not has_explanation and not has_triage:
            continue
        if not summary and not detail:
            continue

        entries.append(
            {
                "rule": _field(finding, "rule_id"),
                "location": (
                    f"{_field(finding, 'file_path', 'target_name')}:"
                    f"{_field(finding, 'line_number')}"
                ),
                "summary": summary,
                "detail": detail,
            }
        )
    return entries


def _new_console() -> Console:
    return Console(record=True, width=10000, file=io.StringIO())


def render_scan_terminal(
    report_data: dict[str, Any], visualize_ansi_codes: bool = False
) -> str:
    """Render a scan report to plain terminal text."""
    report_data = visualize_report(report_data)
    console = _new_console()

    summary = report_data.get("summary") or {}
    findings = report_data.get("findings") or []
    severity_counts = summary.get("severity_counts") or {}

    console.print("[bold]Verity Scan Report[/bold]")

    overview = Table(title="Summary", show_header=True, header_style="bold")
    overview.add_column("Metric")
    overview.add_column("Value", justify="right")
    overview.add_row("Scanned files", str(summary.get("scanned_files_count", 0)))
    overview.add_row("Total findings", str(summary.get("total_findings", len(findings))))
    overview.add_row(
        "Duration (ms)", str(round(float(summary.get("scan_duration_ms") or 0.0), 2))
    )
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        overview.add_row(sev, str(severity_counts.get(sev, 0)))
    console.print(overview)

    has_snippets = any(
        _field(f, "matched_snippet", "snippet", default="") for f in findings
    )
    table = Table(title="Findings", show_header=True, header_style="bold")
    table.add_column("Severity")
    table.add_column("Rule", no_wrap=True)
    table.add_column("Title")
    table.add_column("Location", no_wrap=True)
    if has_snippets:
        table.add_column("Snippet")

    if findings:
        for finding in findings:
            severity = _severity_badge(str(finding.get("severity", "INFO")))
            rule_id = escape(_field(finding, "rule_id"))
            title = escape(_field(finding, "title", "message", "description"))
            path = escape(_field(finding, "file_path", "target_name"))
            line = escape(_field(finding, "line_number"))
            row = [severity, rule_id, title, f"{path}:{line}"]
            if has_snippets:
                snippet_val = _field(
                    finding, "matched_snippet", "snippet", default="-"
                )
                row.append(escape(snippet_val))
            table.add_row(*row)
    else:
        if has_snippets:
            table.add_row("-", "-", "No findings detected.", "-", "-")
        else:
            table.add_row("-", "-", "No findings detected.", "-")

    console.print(table)

    triage_entries = _triage_entries(findings)
    if triage_entries:
        console.print("[bold]AI Triage (non-normative)[/bold]")
        console.print(
            "[italic]Advisory, non-normative explanations; they do not "
            "affect findings or verdicts.[/italic]"
        )
        for entry in triage_entries:
            header = escape(f"{entry['rule']} ({entry['location']})")
            if entry["summary"]:
                console.print(
                    f"[bold]{header}[/bold]: {escape(entry['summary'])}"
                )
                if entry["detail"]:
                    console.print(f"  {escape(entry['detail'])}")
            elif entry["detail"]:
                console.print(
                    f"[bold]{header}[/bold]: {escape(entry['detail'])}"
                )

    suppressed_counts = summary.get("suppressed_counts") or {}
    suppressed_findings = report_data.get("suppressed_findings") or []
    if suppressed_counts or suppressed_findings:
        counts_table = Table(
            title="Suppressed Findings", show_header=True, header_style="bold"
        )
        counts_table.add_column("Source")
        counts_table.add_column("Count", justify="right")
        for source in ("baseline", "ignore_file", "policy", "inline", "other"):
            counts_table.add_row(source, str(int(suppressed_counts.get(source, 0) or 0)))
        counts_table.add_row(
            "total",
            str(int(suppressed_counts.get("total", len(suppressed_findings)) or 0)),
        )
        console.print(counts_table)

        if suppressed_findings:
            detail = Table(
                title="Suppressed Findings Detail",
                show_header=True,
                header_style="bold",
            )
            detail.add_column("Severity")
            detail.add_column("Rule", no_wrap=True)
            detail.add_column("Location")
            detail.add_column("Reason")
            for finding in suppressed_findings:
                suppression = finding.get("suppression") or {}
                path = escape(_field(finding, "file_path", "target_name"))
                line = escape(_field(finding, "line_number"))
                detail.add_row(
                    _severity_badge(str(finding.get("severity", "INFO"))),
                    escape(_field(finding, "rule_id")),
                    f"{path}:{line}",
                    escape(
                        str(
                            suppression.get("reason")
                            or suppression.get("source")
                            or ""
                        )
                    ),
                )
            console.print(detail)

    compliance = report_data.get("compliance") or {}
    if compliance:
        comp_table = Table(
            title="OWASP Compliance", show_header=True, header_style="bold"
        )
        comp_table.add_column("Metric")
        comp_table.add_column("Value", justify="right")
        comp_table.add_row("Standard", escape(str(compliance.get("standard", "-"))))
        comp_table.add_row("Score", str(compliance.get("score", "-")))
        comp_table.add_row("Tier", escape(str(compliance.get("tier", "-"))))
        console.print(comp_table)

    drift = report_data.get("inventory_drift") or {}
    if drift:
        console.print(
            "Inventory drift: " + ("detected" if drift.get("has_drift") else "none")
        )

    if any(
        f.get("owasp_mcp_id") or f.get("reachability") or f.get("scanner")
        for f in findings
    ):
        mapping = Table(
            title="Security Mapping", show_header=True, header_style="bold"
        )
        mapping.add_column("Rule", no_wrap=True)
        mapping.add_column("OWASP MCP")
        mapping.add_column("OWASP LLM")
        mapping.add_column("Reachability")
        mapping.add_column("Scanner")
        for finding in findings:
            mapping.add_row(
                escape(_field(finding, "rule_id")),
                escape(str(finding.get("owasp_mcp_id") or "-")),
                escape(str(finding.get("owasp_llm_id") or "-")),
                escape(str(finding.get("reachability") or "-")),
                escape(str(finding.get("scanner") or "-")),
            )
        console.print(mapping)

    resolved = summary.get("resolved_since_baseline")
    if resolved is not None:
        console.print(f"Resolved since baseline: {resolved}")
    for warning in summary.get("expired_ignore_warnings") or []:
        console.print(f"[yellow]{escape(str(warning))}[/yellow]")

    console.print(f"[italic]{PRO_UPGRADE_FOOTER}[/italic]")
    return console.export_text()


def render_test_terminal(
    results: list[dict[str, Any]], visualize_ansi_codes: bool = False
) -> str:
    """Render probe/test results to plain terminal text."""
    results = visualize_results(results)
    console = _new_console()

    table = Table(title="Verity Test Results", show_header=True, header_style="bold")
    table.add_column("Status")
    table.add_column("Check")
    table.add_column("Severity")
    table.add_column("Message")

    if results:
        for result in results:
            status = _status_badge(str(result.get("status", "FAIL")))
            name = escape(_field(result, "name"))
            severity = escape(_field(result, "severity"))
            message = escape(_field(result, "message", "details"))
            table.add_row(status, name, severity, message)
    else:
        table.add_row("-", "-", "-", "No checks executed.")

    console.print(table)

    passed = sum(1 for r in results if str(r.get("status", "")).upper() == "PASS")
    failed = len(results) - passed
    console.print(f"Passed: [green]{passed}[/green]  Failed: [red]{failed}[/red]")
    console.print(f"[italic]{PRO_UPGRADE_FOOTER}[/italic]")
    return console.export_text()
