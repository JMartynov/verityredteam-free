from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from verity.cli import main
from verity.reporting.markdown import render_scan_markdown
from verity.reporting.sbom import build_compliance_scorecard

MAPPED_MCP_CONTROLS: frozenset[str] = frozenset(
    {"MCP01", "MCP02", "MCP03", "MCP04", "MCP05", "MCP09"}
)
STATIC_NOT_APPLICABLE_MCP: frozenset[str] = frozenset(
    {"MCP06", "MCP07", "MCP08", "MCP10"}
)


def _run_cli(argv: list[str]) -> int:
    try:
        result = main(argv)
    except SystemExit as exc:
        code = exc.code
        return 0 if code is None else int(code)
    return int(result or 0)


def _scan_json(target: Path, capsys: Any) -> tuple[int, dict[str, Any]]:
    code = _run_cli(["scan", str(target), "--format", "json"])
    captured = capsys.readouterr()
    return code, json.loads(captured.out)


def _as_mapping(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        return obj
    return {
        "code": getattr(obj, "code", None),
        "message": getattr(obj, "message", None),
        "next_action": getattr(obj, "next_action", None),
    }


# ---------------------------------------------------------------------------
# AC-58.1: JSON envelope for `verity scan` and `verity test`
# ---------------------------------------------------------------------------


def test_ac58_1_scan_clean_json_envelope(
    tmp_path: Path, capsys: Any
) -> None:
    code, data = _scan_json(tmp_path, capsys)
    assert code == 0
    assert data["schema_version"] == "1.0"
    assert data["status"] == "clean"
    assert data["exit_code"] == 0
    assert data["command_succeeded"] is True
    assert "summary" in data
    assert "findings" in data
    assert "scanned_files" in data


def test_ac58_1_scan_findings_detected_json_envelope(
    tmp_path: Path, capsys: Any
) -> None:
    (tmp_path / "vulnerable_app.py").write_text(
        'API_KEY = "sk-live-1234567890abcdef"\n'
        "def run(data):\n"
        "    return eval(data)\n",
        encoding="utf-8",
    )
    code = _run_cli(
        ["scan", str(tmp_path), "--format", "json", "--fail-on-findings"]
    )
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert data["schema_version"] == "1.0"
    assert data["status"] == "findings_detected"
    assert data["exit_code"] == 1
    assert data["command_succeeded"] is True


def test_ac58_1_scan_json_with_compliance_keeps_key(
    tmp_path: Path, capsys: Any
) -> None:
    code = _run_cli(
        [
            "scan",
            str(tmp_path),
            "--format",
            "json",
            "--compliance",
            "owasp-mcp-top-10",
        ]
    )
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    assert data["status"] == "clean"
    assert data["compliance"]


def test_ac58_1_test_json_envelope_wraps_results(
    tmp_path: Path, capsys: Any
) -> None:
    cfg = tmp_path / "mcp.json"
    cfg.write_text('{"mcpServers": {}}', encoding="utf-8")
    code = _run_cli(
        ["test", "--sql", "SELECT 1", "--format", "json"]
    )
    data = json.loads(capsys.readouterr().out)
    assert code in (0, 1, 2)
    assert data["schema_version"] == "1.0"
    assert data["exit_code"] == code
    assert data["command_succeeded"] == (code != 2)
    if code == 0:
        assert data["status"] == "clean"
    elif code == 1:
        assert data["status"] == "findings_detected"
    else:
        assert data["status"] == "execution_error"
    if code != 2:
        assert isinstance(data["results"], list)


# ---------------------------------------------------------------------------
# AC-58.2: Standardized ERR_* codes and exit-2 error envelope
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "expected_code"),
    [
        (
            PermissionError("HTTP 401 Unauthorized: missing API key"),
            "ERR_MISSING_CREDENTIALS",
        ),
        (
            RuntimeError("HTTP 404: model not found"),
            "ERR_MODEL_NOT_FOUND",
        ),
        (
            RuntimeError("HTTP 429 Too Many Requests: rate limit exceeded"),
            "ERR_RATE_LIMITED",
        ),
        (
            TimeoutError("MCP server timeout while invoking tool"),
            "ERR_MCP_SERVER_TIMEOUT",
        ),
        (
            RuntimeError(
                "schema drift detected: rug-pull baseline schema mismatch"
            ),
            "ERR_MCP_SCHEMA_DRIFT",
        ),
        (
            FileNotFoundError(
                "config file not found: /nonexistent/config.yml"
            ),
            "ERR_CONFIG_PARSE",
        ),
    ],
)
def test_ac58_2_classify_cli_error_codes(
    error: BaseException, expected_code: str
) -> None:
    from verity.cli import classify_cli_error

    result = _as_mapping(classify_cli_error(error))
    assert result["code"] == expected_code
    assert isinstance(result["message"], str)
    assert result["message"].strip()
    assert isinstance(result["next_action"], str)
    assert result["next_action"].strip()


def test_ac58_2_scan_error_envelope_exit_2(
    tmp_path: Path, capsys: Any
) -> None:
    missing = tmp_path / "missing-config.yml"
    code = _run_cli(
        [
            "scan",
            str(tmp_path),
            "--format",
            "json",
            "--config",
            str(missing),
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    data = json.loads(captured.out)
    assert set(data) == {
        "schema_version",
        "status",
        "exit_code",
        "command_succeeded",
        "error",
    }
    assert data["schema_version"] == "1.0"
    assert data["status"] == "execution_error"
    assert data["exit_code"] == 2
    assert data["command_succeeded"] is False
    error = data["error"]
    assert error["code"] == "ERR_CONFIG_PARSE"
    assert isinstance(error["message"], str) and error["message"].strip()
    assert isinstance(error["next_action"], str)
    assert error["next_action"].strip()


# ---------------------------------------------------------------------------
# AC-58.3: Compliance control coverage matrix in sbom.py
# ---------------------------------------------------------------------------


def test_ac58_3_control_matrix_empty_findings_mcp() -> None:
    scorecard = build_compliance_scorecard([])
    assert set(scorecard["categories"]) == (
        {f"MCP0{i}" for i in range(1, 10)} | {"MCP10"}
    )
    matrix = scorecard["control_matrix"]
    assert set(matrix["tested_passed"]) == {*MAPPED_MCP_CONTROLS}
    assert list(matrix["tested_failed"]) == []
    assert set(matrix["not_applicable_static"]) == {
        *STATIC_NOT_APPLICABLE_MCP
    }


def test_ac58_3_control_matrix_finding_moves_bucket() -> None:
    findings = [{"rule_id": "BOLA-001", "severity": "HIGH", "title": "x"}]
    scorecard = build_compliance_scorecard(findings)
    matrix = scorecard["control_matrix"]
    assert "MCP02" in matrix["tested_failed"]
    assert "MCP02" not in matrix["tested_passed"]
    assert set(matrix["tested_passed"]) == (
        {*MAPPED_MCP_CONTROLS} - {"MCP02"}
    )


def test_ac58_3_control_matrix_llm_scope() -> None:
    scorecard = build_compliance_scorecard(
        [], standard="owasp-llm-top-10"
    )
    matrix = scorecard["control_matrix"]
    buckets = (
        list(matrix["tested_passed"])
        + list(matrix["tested_failed"])
        + list(matrix["not_applicable_static"])
    )
    assert buckets
    assert all(not control.startswith("MCP") for control in buckets)
    assert all(control.startswith("LLM") for control in buckets)


# ---------------------------------------------------------------------------
# AC-58.4: Markdown rendering of the OWASP Control Coverage Matrix
# ---------------------------------------------------------------------------


def test_ac58_4_markdown_renders_control_coverage_matrix() -> None:
    report_data: dict[str, Any] = {
        "summary": {"scanned_files_count": 1, "total_findings": 0},
        "findings": [],
        "compliance": {
            "standard": "owasp-mcp-top-10",
            "score": 100,
            "tier": "COMPLIANT",
            "control_matrix": {
                "tested_passed": ["MCP01", "MCP02"],
                "tested_failed": ["MCP03"],
                "not_applicable_static": [
                    "MCP06",
                    "MCP07",
                    "MCP08",
                    "MCP10",
                ],
            },
        },
    }
    rendered = render_scan_markdown(report_data)
    lower = rendered.lower()
    assert "control coverage matrix" in lower
    assert "passed" in lower
    assert "failed" in lower
    assert "not applicable" in lower or "not_applicable" in lower
    for control in (
        "MCP01",
        "MCP02",
        "MCP03",
        "MCP06",
        "MCP07",
        "MCP08",
        "MCP10",
    ):
        assert control in rendered


# ---------------------------------------------------------------------------
# AC-58.2: `verity test` execution_error envelope on stderr/stdout split
# ---------------------------------------------------------------------------


def test_ac58_2_test_error_envelope_exit_2(capsys: Any) -> None:
    code = _run_cli(
        ["test", "--format", "json", "--header", "INVALID_HEADER_NO_COLON"]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert captured.err.strip()
    data = json.loads(captured.out)
    assert set(data) == {
        "schema_version",
        "status",
        "exit_code",
        "command_succeeded",
        "error",
    }
    assert data["schema_version"] == "1.0"
    assert data["status"] == "execution_error"
    assert data["exit_code"] == 2
    assert data["command_succeeded"] is False
    error = data["error"]
    assert isinstance(error["code"], str) and error["code"].startswith("ERR_")
    assert isinstance(error["message"], str) and error["message"].strip()
    assert isinstance(error["next_action"], str) and error["next_action"].strip()


# ---------------------------------------------------------------------------
# AC-58.4: CLI markdown scan renders the OWASP Control Coverage Matrix
# ---------------------------------------------------------------------------


def test_ac58_4_cli_scan_markdown_renders_control_matrix(
    tmp_path: Path, capsys: Any
) -> None:
    (tmp_path / "benign.py").write_text("print('ok')\n", encoding="utf-8")
    code = _run_cli(
        [
            "scan",
            str(tmp_path),
            "--compliance",
            "owasp-mcp-top-10",
            "--format",
            "markdown",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "Control Coverage Matrix" in captured.out
    for label in (
        "Tested (Passed)",
        "Tested (Failed)",
        "Not Applicable (Static)",
    ):
        assert label in captured.out
    for index in range(1, 10):
        assert f"MCP0{index}" in captured.out
    assert "MCP10" in captured.out


_SCHEMA_PATH = (
    Path(__file__).resolve().parents[3]
    / "docs"
    / "schemas"
    / "json_envelope_v1.json"
)
_EXPECTED_ERROR_CODES = {
    "ERR_MISSING_CREDENTIALS",
    "ERR_MODEL_NOT_FOUND",
    "ERR_RATE_LIMITED",
    "ERR_MCP_SERVER_TIMEOUT",
    "ERR_MCP_SCHEMA_DRIFT",
    "ERR_CONFIG_PARSE",
}
_ERROR_ENVELOPE_KEYS = {
    "schema_version",
    "status",
    "exit_code",
    "command_succeeded",
    "error",
}


def _assert_envelope_matches_schema(
    data: dict[str, Any], schema: dict[str, Any]
) -> None:
    assert isinstance(data, dict)
    assert data["schema_version"] == schema["properties"]["schema_version"]["const"]
    assert data["status"] in schema["properties"]["status"]["enum"]
    assert data["exit_code"] in schema["properties"]["exit_code"]["enum"]
    assert isinstance(data["command_succeeded"], bool)
    for key in schema["required"]:
        assert key in data

    if data["status"] == "execution_error":
        assert data["exit_code"] == 2
        assert data["command_succeeded"] is False
        assert set(data) == _ERROR_ENVELOPE_KEYS
        error = data["error"]
        assert set(error) == {"code", "message", "next_action"}
        assert error["code"] in schema["$defs"]["errorCode"]["enum"]
        assert isinstance(error["message"], str) and error["message"]
        assert isinstance(error["next_action"], str) and error["next_action"]
        return

    assert data["exit_code"] in (0, 1)
    assert data["command_succeeded"] is True
    compliance = data.get("compliance")
    if compliance is not None:
        matrix = compliance.get("control_matrix")
        if matrix is not None:
            for key in schema["$defs"]["controlMatrix"]["required"]:
                assert key in matrix


# ---------------------------------------------------------------------------
# AC-58.1: JSON envelope schema validates real CLI outputs
# ---------------------------------------------------------------------------


def test_ac58_1_json_envelope_schema_validates_cli_outputs(
    tmp_path: Path, capsys: Any
) -> None:
    schema = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert "draft/2020-12/schema" in schema["$schema"]
    assert schema.get("$id") == "https://verity.dev/schemas/json_envelope_v1.json"
    assert set(schema["$defs"]["errorCode"]["enum"]) == _EXPECTED_ERROR_CODES
    assert schema["properties"]["status"]["enum"] == [
        "clean",
        "findings_detected",
        "execution_error",
    ]
    assert {
        "tested_passed",
        "tested_failed",
        "not_applicable_static",
    } <= set(schema["$defs"]["controlMatrix"]["required"])

    code = _run_cli(
        [
            "scan",
            str(tmp_path),
            "--format",
            "json",
            "--compliance",
            "owasp-mcp-top-10",
        ]
    )
    clean = json.loads(capsys.readouterr().out)
    assert code == 0
    _assert_envelope_matches_schema(clean, schema)
    assert clean["status"] == "clean"
    assert set(clean["compliance"]["control_matrix"]) >= {
        "tested_passed",
        "tested_failed",
        "not_applicable_static",
    }

    code = _run_cli(["test", "--sql", "SELECT 1", "--format", "json"])
    test_env = json.loads(capsys.readouterr().out)
    assert code in (0, 1)
    _assert_envelope_matches_schema(test_env, schema)
    assert test_env["status"] == (
        "clean" if code == 0 else "findings_detected"
    )
    assert isinstance(test_env["results"], list)

    missing = tmp_path / "missing-config.yml"
    code = _run_cli(
        [
            "scan",
            str(tmp_path),
            "--format",
            "json",
            "--config",
            str(missing),
        ]
    )
    scan_error = json.loads(capsys.readouterr().out)
    assert code == 2
    _assert_envelope_matches_schema(scan_error, schema)
    assert scan_error["error"]["code"] == "ERR_CONFIG_PARSE"

    code = _run_cli(
        ["test", "--format", "json", "--header", "INVALID_HEADER_NO_COLON"]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert captured.err.strip()
    test_error = json.loads(captured.out)
    _assert_envelope_matches_schema(test_error, schema)
