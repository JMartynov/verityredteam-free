"""ATDD specs for TASK-133: compliance score penalty + OWASP control remapping."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from verity.cli import main
from verity.reporting.sbom import (
    OWASP_MCP_CATEGORIES,
    _rule_to_owasp,
    build_compliance_scorecard,
)

ALL_MCP_CONTROLS = sorted(OWASP_MCP_CATEGORIES)
DEFAULT_TESTED_CONTROLS = [
    "MCP01",
    "MCP02",
    "MCP03",
    "MCP04",
    "MCP05",
    "MCP09",
]


def _run_cli(argv: list[str]) -> int:
    try:
        result = main(argv)
    except SystemExit as exc:
        code = exc.code
        return 0 if code is None else int(code)
    return int(result or 0)


def _write_mcp_json(path: Path, servers: dict[str, Any]) -> None:
    path.write_text(
        json.dumps({"mcpServers": servers}), encoding="utf-8"
    )


# ---------------------------------------------------------------------------
# TODO-3: score = tested_passed/total_count and tested_pass_rate_pct
# ---------------------------------------------------------------------------


def test_score_and_pass_rate_with_single_failed_control() -> None:
    findings = [
        {"owasp_mcp_id": "MCP04", "severity": "LOW", "title": "low"}
    ]
    result = build_compliance_scorecard(
        findings,
        standard="owasp-mcp-top-10",
        tested_controls=DEFAULT_TESTED_CONTROLS,
    )
    assert result["score"] == 50
    assert result["coverage_pct"] == pytest.approx(60.0)
    assert result["tested_pass_rate_pct"] == pytest.approx(83.3)
    assert len(result["control_matrix"]["tested_passed"]) == 5
    assert len(result["control_matrix"]["tested_failed"]) == 1


def test_score_and_pass_rate_with_default_six_tested_controls() -> None:
    result = build_compliance_scorecard(
        [],
        standard="owasp-mcp-top-10",
        tested_controls=DEFAULT_TESTED_CONTROLS,
    )
    assert result["score"] == 60
    assert result["coverage_pct"] == pytest.approx(60.0)
    assert result["tested_pass_rate_pct"] == pytest.approx(100.0)


def test_score_and_pass_rate_with_all_ten_tested_controls() -> None:
    result = build_compliance_scorecard(
        [],
        standard="owasp-mcp-top-10",
        tested_controls=ALL_MCP_CONTROLS,
    )
    assert result["score"] == 100
    assert result["coverage_pct"] == pytest.approx(100.0)
    assert result["tested_pass_rate_pct"] == pytest.approx(100.0)
    assert result["tier"] == "COMPLIANT"


# ---------------------------------------------------------------------------
# TODO-8: _rule_to_owasp remapping for auth / annotation rules
# ---------------------------------------------------------------------------


def test_rule_to_owasp_unauthenticated_loopback_maps_to_mcp07() -> None:
    control, _llm, _category = _rule_to_owasp(
        "VERITY-MCP-UNAUTHENTICATED-LOOPBACK", "CWE-306"
    )
    assert control == "MCP07"
    assert control != "MCP04"


def test_rule_to_owasp_missing_tool_annotations_maps_agency() -> None:
    control, _llm, _category = _rule_to_owasp(
        "VERITY-MCP-TOOL-ANNOTATIONS-MISSING", "CWE-1059"
    )
    assert control in ("MCP02", "MCP03")
    assert control != "MCP04"


# ---------------------------------------------------------------------------
# TODO-8: INFO-severity findings do not fail compliance controls
# ---------------------------------------------------------------------------


def test_info_severity_finding_does_not_fail_control() -> None:
    findings = [
        {
            "rule_id": "SEC-STATIC-LOOPBACK-DEV",
            "severity": "INFO",
            "owasp_mcp_id": "MCP01",
            "title": "info",
        }
    ]
    result = build_compliance_scorecard(
        findings,
        standard="owasp-mcp-top-10",
        tested_controls=DEFAULT_TESTED_CONTROLS,
    )
    assert result["control_matrix"]["tested_failed"] == []
    assert result["tier"] == "PARTIAL_COMPLIANT"


def test_info_severity_with_all_controls_tested_is_compliant() -> None:
    findings = [
        {
            "rule_id": "SEC-STATIC-LOOPBACK-DEV",
            "severity": "INFO",
            "owasp_mcp_id": "MCP07",
            "title": "info",
        }
    ]
    result = build_compliance_scorecard(
        findings,
        standard="owasp-mcp-top-10",
        tested_controls=ALL_MCP_CONTROLS,
    )
    assert result["control_matrix"]["tested_failed"] == []
    assert result["tier"] == "COMPLIANT"


def test_info_and_low_mix_only_low_fails_control() -> None:
    findings = [
        {
            "rule_id": "SEC-STATIC-LOOPBACK-DEV",
            "severity": "INFO",
            "owasp_mcp_id": "MCP01",
            "title": "info",
        },
        {
            "rule_id": "SOME-LOW-RULE",
            "severity": "LOW",
            "owasp_mcp_id": "MCP04",
            "title": "low",
        },
    ]
    result = build_compliance_scorecard(
        findings,
        standard="owasp-mcp-top-10",
        tested_controls=DEFAULT_TESTED_CONTROLS,
    )
    failed = set(result["control_matrix"]["tested_failed"])
    assert "MCP04" in failed
    assert "MCP01" not in failed


# ---------------------------------------------------------------------------
# TODO-8: verity scan promotes MCP07 for HTTP/SSE targets
# ---------------------------------------------------------------------------


def test_scan_promotes_mcp07_for_http_sse_targets(
    tmp_path: Path, capsys: Any
) -> None:
    mcp_json = tmp_path / ".mcp.json"
    _write_mcp_json(
        mcp_json,
        {"remote-api": {"url": "http://127.0.0.1:9999/mcp"}},
    )
    code = _run_cli(
        [
            "scan",
            str(mcp_json),
            "--format",
            "json",
            "--compliance",
            "owasp-mcp-top-10",
        ]
    )
    out = capsys.readouterr().out
    assert code == 0, out
    payload = json.loads(out)
    compliance = payload["compliance"]
    assert "MCP07" in compliance["tested_controls"]
    matrix = compliance["control_matrix"]
    assert "MCP07" not in matrix["not_applicable_static"]
    tested = set(matrix["tested_passed"]) | set(matrix["tested_failed"])
    assert "MCP07" in tested


def test_scan_keeps_mcp07_static_for_stdio_only_targets(
    tmp_path: Path, capsys: Any
) -> None:
    mcp_json = tmp_path / ".mcp.json"
    _write_mcp_json(
        mcp_json,
        {"local-stdio": {"command": "python", "args": ["-m", "server"]}},
    )
    code = _run_cli(
        [
            "scan",
            str(mcp_json),
            "--format",
            "json",
            "--compliance",
            "owasp-mcp-top-10",
        ]
    )
    out = capsys.readouterr().out
    assert code == 0, out
    payload = json.loads(out)
    matrix = payload["compliance"]["control_matrix"]
    assert "MCP07" in matrix["not_applicable_static"]
