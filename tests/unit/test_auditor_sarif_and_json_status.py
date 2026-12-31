"""ATDD tests for SARIF severity mapping and JSON envelope status accuracy."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from verity.cli import _stdlib_sarif_exporter, _wrap_json_envelope, main
from verity.discovery.auditor import ConsolidatedSecurityAuditor
from verity.discovery.models import FindingSeverity

_SEVERITIES: tuple[tuple[FindingSeverity, str, str], ...] = (
    (FindingSeverity.CRITICAL, "VERITY-T-CRIT", "error"),
    (FindingSeverity.HIGH, "VERITY-T-HIGH", "error"),
    (FindingSeverity.MEDIUM, "VERITY-T-MED", "warning"),
    (FindingSeverity.LOW, "VERITY-T-LOW", "note"),
    (FindingSeverity.INFO, "VERITY-T-INFO", "note"),
)


def _finding(issue_id: str, severity: FindingSeverity) -> SimpleNamespace:
    return SimpleNamespace(
        issue_id=issue_id,
        severity=severity,
        title=f"Title for {issue_id}",
        description=f"Description for {issue_id}",
        remediation="Apply the fix.",
        config_path="src/server.py",
        line_number=10,
    )


def _run_cli(argv: list[str]) -> int:
    try:
        result = main(argv)
    except SystemExit as exc:
        code = exc.code
        return 0 if code is None else int(code)
    return int(result or 0)


# ---------------------------------------------------------------------------
# AC-1: render_sarif severity mapping & _stdlib_sarif_exporter parity
# ---------------------------------------------------------------------------


def test_render_sarif_maps_all_severities_to_expected_levels() -> None:
    findings = tuple(
        _finding(rule_id, severity) for severity, rule_id, _ in _SEVERITIES
    )
    record = SimpleNamespace(server_name="demo", findings=findings)
    report = SimpleNamespace(server_records=(record,))

    sarif = ConsolidatedSecurityAuditor.render_sarif(report)
    results = sarif["runs"][0]["results"]

    levels = [result["level"] for result in results]
    assert levels == [expected for _, _, expected in _SEVERITIES]

    by_rule = {result["ruleId"]: result["level"] for result in results}
    assert by_rule["VERITY-T-LOW"] == "note"
    assert by_rule["VERITY-T-INFO"] == "note"
    assert by_rule["VERITY-T-MED"] == "warning"
    assert by_rule["VERITY-T-HIGH"] == "error"
    assert by_rule["VERITY-T-CRIT"] == "error"


def test_render_sarif_and_stdlib_exporter_levels_match() -> None:
    findings = tuple(
        _finding(rule_id, severity) for severity, rule_id, _ in _SEVERITIES
    )
    record = SimpleNamespace(server_name="demo", findings=findings)
    auditor_sarif = ConsolidatedSecurityAuditor.render_sarif(
        SimpleNamespace(server_records=(record,))
    )
    auditor_levels = [
        result["level"] for result in auditor_sarif["runs"][0]["results"]
    ]

    stdlib_report: dict[str, Any] = {
        "findings": [
            {
                "rule_id": rule_id,
                "severity": severity.value,
                "title": f"Title for {rule_id}",
                "message": f"Description for {rule_id}",
                "file_path": "src/server.py",
                "line_number": 10,
                "remediation": "Apply the fix.",
            }
            for severity, rule_id, _ in _SEVERITIES
        ]
    }
    stdlib_sarif = _stdlib_sarif_exporter(stdlib_report)
    stdlib_levels = [
        result["level"] for result in stdlib_sarif["runs"][0]["results"]
    ]

    assert stdlib_levels == ["error", "error", "warning", "note", "note"]
    assert auditor_levels == stdlib_levels


# ---------------------------------------------------------------------------
# AC-2: _wrap_json_envelope status accuracy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("exit_code", "total_findings", "expected_status", "expected_succeeded"),
    [
        (0, 3, "findings_detected", True),
        (0, 0, "clean", True),
        (2, 3, "execution_error", False),
        (1, 3, "findings_detected", True),
    ],
)
def test_wrap_json_envelope_status(
    exit_code: int,
    total_findings: int,
    expected_status: str,
    expected_succeeded: bool,
) -> None:
    payload = {"summary": {"total_findings": total_findings}}
    result = _wrap_json_envelope(payload, exit_code)

    assert result["status"] == expected_status
    assert result["exit_code"] == exit_code
    assert result["command_succeeded"] is expected_succeeded
    assert result["summary"]["total_findings"] == total_findings


def test_scan_json_reports_findings_detected_with_exit_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "vulnerable_app.py").write_text(
        'API_KEY = "sk-live-1234567890abcdef"\n'
        "def run(data):\n"
        "    return eval(data)\n",
        encoding="utf-8",
    )

    code = _run_cli(["scan", str(tmp_path), "--format", "json"])
    captured = capsys.readouterr()
    data: dict[str, Any] = json.loads(captured.out)

    assert code == 0
    assert data["exit_code"] == 0
    assert data["command_succeeded"] is True
    assert data["summary"]["total_findings"] > 0
    assert data["status"] == "findings_detected"


def test_scan_json_reports_clean_for_empty_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = _run_cli(["scan", str(tmp_path), "--format", "json"])
    captured = capsys.readouterr()
    data: dict[str, Any] = json.loads(captured.out)

    assert code == 0
    assert data["exit_code"] == 0
    assert data["command_succeeded"] is True
    assert data["summary"]["total_findings"] == 0
    assert data["status"] == "clean"
