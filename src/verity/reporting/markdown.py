"""GitHub-Flavored Markdown report renderers."""

from __future__ import annotations

from typing import Any

from verity.reporting.visualize import (
    extract_untrusted_excerpt,
    frame_untrusted_evidence,
    visualize_report,
    visualize_results,
)

PRO_UPGRADE_FOOTER = (
    "Upgrade to Verity Pro for Snowflake RBAC guards, live DB canary oracles, "
    "and fleet drift/compliance bundles."
)


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ")
    text = text.replace("|", "\\|")
    return text.strip() or "-"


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


def render_scan_markdown(
    report_data: dict[str, Any], visualize_ansi_codes: bool = False
) -> str:
    """Render a scan report as GitHub-Flavored Markdown."""
    report_data = visualize_report(report_data)
    summary = report_data.get("summary") or {}
    findings = report_data.get("findings") or []
    severity_counts = summary.get("severity_counts") or {}

    lines: list[str] = ["# Verity Scan Report", "", "## Summary", ""]
    lines.append("| Metric | Value |")
    lines.append("| --- | --- |")
    lines.append(f"| Scanned files | {_cell(summary.get('scanned_files_count', 0))} |")
    lines.append(
        f"| Total findings | {_cell(summary.get('total_findings', len(findings)))} |"
    )
    duration = round(float(summary.get("scan_duration_ms") or 0.0), 2)
    lines.append(f"| Duration (ms) | {_cell(duration)} |")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        lines.append(f"| {sev} | {_cell(severity_counts.get(sev, 0))} |")

    lines.extend(["", "## Findings", ""])
    if findings:
        lines.append("| Severity | Rule | CWE | Title | Location | Remediation |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for finding in findings:
            path = _field(finding, "file_path", "target_name")
            line = _field(finding, "line_number")
            lines.append(
                "| {sev} | {rule} | {cwe} | {title} | {loc} | {rem} |".format(
                    sev=_cell(finding.get("severity", "INFO")),
                    rule=_cell(_field(finding, "rule_id")),
                    cwe=_cell(_field(finding, "cwe_id", "cwe")),
                    title=_cell(_field(finding, "title", "message", "description")),
                    loc=_cell(f"{path}:{line}"),
                    rem=_cell(_field(finding, "remediation")),
                )
            )
    else:
        lines.append("_No findings detected._")

    evidence_rows: list[str] = []
    for finding in findings:
        excerpt = extract_untrusted_excerpt(finding)
        if excerpt:
            framed = frame_untrusted_evidence(excerpt)
            evidence_rows.append(
                f"| {_cell(_field(finding, 'rule_id'))} | {_cell(framed)} |"
            )
    if evidence_rows:
        lines.extend(["", "## Untrusted Evidence (nonce-framed)", ""])
        lines.append("| Rule | Escaped Snippet |")
        lines.append("| --- | --- |")
        lines.extend(evidence_rows)

    triage_entries = _triage_entries(findings)
    if triage_entries:
        lines.extend(["", "## AI Triage (non-normative)", ""])
        lines.append(
            "_Advisory, non-normative explanation text. It does not affect "
            "findings or verdicts._"
        )
        for entry in triage_entries:
            lines.extend(
                [
                    "",
                    f"### {_cell(entry['rule'])} ({_cell(entry['location'])})",
                    "",
                ]
            )
            if entry["summary"]:
                lines.append(
                    f"**AI Triage summary:** {_cell(entry['summary'])}"
                )
                lines.append("")
            if entry["detail"]:
                lines.append(f"**Explanation:** {_cell(entry['detail'])}")
                lines.append("")

    suppressed_counts = summary.get("suppressed_counts") or {}
    suppressed_findings = report_data.get("suppressed_findings") or []
    if suppressed_counts or suppressed_findings:
        lines.extend(["", "## Suppressed Findings", ""])
        lines.append("| Source | Count |")
        lines.append("| --- | --- |")
        for source in ("baseline", "ignore_file", "policy", "inline", "other"):
            lines.append(f"| {source} | {_cell(suppressed_counts.get(source, 0))} |")
        lines.append(
            f"| total | {_cell(suppressed_counts.get('total', len(suppressed_findings)))} |"
        )
        if suppressed_findings:
            lines.extend(
                [
                    "",
                    "| Severity | Rule | Location | Reason |",
                    "| --- | --- | --- | --- |",
                ]
            )
            for finding in suppressed_findings:
                suppression = finding.get("suppression") or {}
                path = _field(finding, "file_path", "target_name")
                line = _field(finding, "line_number")
                lines.append(
                    "| {sev} | {rule} | {loc} | {reason} |".format(
                        sev=_cell(finding.get("severity", "INFO")),
                        rule=_cell(_field(finding, "rule_id")),
                        loc=_cell(f"{path}:{line}"),
                        reason=_cell(
                            suppression.get("reason") or suppression.get("source")
                        ),
                    )
                )

    compliance = report_data.get("compliance") or {}
    if compliance:
        lines.extend(["", "## OWASP Compliance", ""])
        lines.append("| Metric | Value |")
        lines.append("| --- | --- |")
        lines.append(f"| Standard | {_cell(compliance.get('standard', '-'))} |")
        lines.append(f"| Score | {_cell(compliance.get('score', '-'))} |")
        lines.append(f"| Tier | {_cell(compliance.get('tier', '-'))} |")

        control_matrix = compliance.get("control_matrix") or {}
        if control_matrix:
            lines.extend(["", "### Control Coverage Matrix", ""])
            lines.append("| Bucket | Controls |")
            lines.append("| --- | --- |")
            lines.append(
                "| Tested (Passed) | "
                f"{_cell(', '.join(control_matrix.get('tested_passed') or []) or '-')} |"
            )
            lines.append(
                "| Tested (Failed) | "
                f"{_cell(', '.join(control_matrix.get('tested_failed') or []) or '-')} |"
            )
            lines.append(
                "| Not Applicable (Static) | "
                f"{_cell(', '.join(control_matrix.get('not_applicable_static') or []) or '-')} |"
            )

    drift = report_data.get("inventory_drift") or {}
    if drift:
        state = "detected" if drift.get("has_drift") else "none"
        lines.extend(["", f"**Inventory drift:** {state}"])

    if any(
        f.get("owasp_mcp_id") or f.get("reachability") or f.get("scanner")
        for f in findings
    ):
        lines.extend(["", "## Security Mapping", ""])
        lines.append("| Rule | OWASP MCP | OWASP LLM | Reachability | Scanner |")
        lines.append("| --- | --- | --- | --- | --- |")
        for finding in findings:
            lines.append(
                "| {rule} | {mcp} | {llm} | {reach} | {scanner} |".format(
                    rule=_cell(_field(finding, "rule_id")),
                    mcp=_cell(finding.get("owasp_mcp_id") or "-"),
                    llm=_cell(finding.get("owasp_llm_id") or "-"),
                    reach=_cell(finding.get("reachability") or "-"),
                    scanner=_cell(finding.get("scanner") or "-"),
                )
            )

    resolved = summary.get("resolved_since_baseline")
    if resolved is not None:
        lines.extend(["", f"**Resolved since baseline:** {_cell(resolved)}"])
    for warning in summary.get("expired_ignore_warnings") or []:
        lines.append(f"- :warning: {_cell(warning)}")

    lines.extend(["", "---", "", f"_{PRO_UPGRADE_FOOTER}_", ""])
    return "\n".join(lines)


def render_test_markdown(
    results: list[dict[str, Any]], visualize_ansi_codes: bool = False
) -> str:
    """Render probe/test results as GitHub-Flavored Markdown."""
    results = visualize_results(results)
    lines: list[str] = ["# Verity Test Results", ""]
    if results:
        lines.append("| Status | Check | Severity | Message |")
        lines.append("| --- | --- | --- | --- |")
        for result in results:
            raw_message = result.get("message") or result.get("details") or ""
            if isinstance(raw_message, str) and raw_message:
                msg_cell = _cell(frame_untrusted_evidence(raw_message))
            else:
                msg_cell = _cell(_field(result, "message", "details"))
            lines.append(
                "| {status} | {name} | {sev} | {msg} |".format(
                    status=_cell(str(result.get("status", "FAIL")).upper()),
                    name=_cell(_field(result, "name")),
                    sev=_cell(_field(result, "severity")),
                    msg=msg_cell,
                )
            )
    else:
        lines.append("_No checks executed._")

    passed = sum(1 for r in results if str(r.get("status", "")).upper() == "PASS")
    failed = len(results) - passed
    lines.extend(["", f"**Passed:** {passed} &nbsp;&nbsp; **Failed:** {failed}", ""])
    lines.extend(["---", "", f"_{PRO_UPGRADE_FOOTER}_", ""])
    return "\n".join(lines)
