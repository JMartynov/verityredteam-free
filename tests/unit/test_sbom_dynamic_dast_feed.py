"""ATDD specs for AC-103.3 dynamic DAST verdicts feeding MCP06-MCP10."""

from __future__ import annotations

from verity.reporting.sbom import build_compliance_scorecard


def test_dast_verdicts_populate_mcp06_to_mcp10() -> None:
    from verity.cli import build_parser

    parser = build_parser()

    default_args = parser.parse_args(
        ["test", "--url", "http://127.0.0.1:27117/mcp"]
    )
    assert default_args.active_probe is False
    assert default_args.canary_collection is None

    explicit_args = parser.parse_args(
        [
            "test",
            "--url",
            "http://127.0.0.1:27117/mcp",
            "--active-probe",
            "--canary-collection",
            "verity_canary",
        ]
    )
    assert explicit_args.active_probe is True
    assert explicit_args.canary_collection == "verity_canary"

    all_controls = [f"MCP{i:02d}" for i in range(1, 11)]

    # Clean DAST run: all 10 controls tested and passing.
    scorecard = build_compliance_scorecard(
        [], tested_controls=all_controls
    )
    assert scorecard["tier"] == "COMPLIANT"
    assert scorecard["coverage_pct"] == 100.0
    assert scorecard["tested_count"] == 10

    control_matrix = scorecard["control_matrix"]
    for control_id in ("MCP06", "MCP07", "MCP08", "MCP09", "MCP10"):
        assert control_id in control_matrix["tested_passed"]
    assert control_matrix["tested_failed"] == []
    assert control_matrix["not_applicable_static"] == []

    # Failed DAST finding: MCP07 fails, the rest still pass.
    dast_findings = [
        {
            "rule_id": "DAST-HTTP-UNAUTH",
            "owasp_mcp_id": "MCP07",
            "severity": "HIGH",
        }
    ]
    failed_scorecard = build_compliance_scorecard(
        dast_findings, tested_controls=all_controls
    )
    assert failed_scorecard["tier"] == "NON_COMPLIANT"

    failed_matrix = failed_scorecard["control_matrix"]
    assert "MCP07" in failed_matrix["tested_failed"]
    for control_id in ("MCP06", "MCP08", "MCP09", "MCP10"):
        assert control_id in failed_matrix["tested_passed"]
    assert failed_matrix["not_applicable_static"] == []

    # Paired benign static-only run keeps MCP06/MCP07/MCP08/MCP10 untested.
    static_scorecard = build_compliance_scorecard([])
    assert static_scorecard["tier"] == "PARTIAL_COMPLIANT"
    assert static_scorecard["tested_count"] == 6
    assert set(
        static_scorecard["control_matrix"]["not_applicable_static"]
    ) == {"MCP06", "MCP07", "MCP08", "MCP10"}
