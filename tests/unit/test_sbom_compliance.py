"""ATDD specs for AC-100.3 OWASP coverage and PARTIAL_COMPLIANT semantics."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from verity.reporting.sbom import (
    OWASP_MCP_CATEGORIES,
    build_compliance_scorecard,
)

ALL_MCP_CONTROLS = sorted(OWASP_MCP_CATEGORIES)


def _verity_executable() -> str:
    candidate = Path(sys.executable).parent / "verity"
    if candidate.is_file():
        return str(candidate)
    found = shutil.which("verity")
    if not found:
        raise AssertionError("verity console script is not installed")
    return found


def test_partial_compliant_when_controls_untested() -> None:
    card = build_compliance_scorecard([], standard="owasp-mcp-top-10")

    assert card["tier"] == "PARTIAL_COMPLIANT"
    assert card["tier"] != "COMPLIANT"
    assert card.get("score") != 100
    assert card["tested_count"] == 6
    assert card["total_count"] == 10
    assert card["coverage_pct"] == pytest.approx(60.0)


def test_testing_failure_yields_non_compliant() -> None:
    finding = {"owasp_mcp_id": "MCP01", "severity": "HIGH"}
    card = build_compliance_scorecard([finding], standard="owasp-mcp-top-10")

    assert card["tier"] == "NON_COMPLIANT"
    assert card["tested_count"] == 6
    assert card["total_count"] == 10
    assert card["coverage_pct"] == pytest.approx(60.0)


def test_benign_all_controls_tested_and_passing_is_compliant() -> None:
    card = build_compliance_scorecard(
        [],
        standard="owasp-mcp-top-10",
        tested_controls=ALL_MCP_CONTROLS,
    )

    assert card["tier"] == "COMPLIANT"
    assert card["tested_count"] == 10
    assert card["total_count"] == 10
    assert card["coverage_pct"] == pytest.approx(100.0)
    assert card["score"] == 100


def test_cli_fail_on_non_compliant_exits_zero_on_partial_compliant(
    tmp_path: Path,
) -> None:
    clean_file = tmp_path / "clean.py"
    clean_file.write_text("x = 1\n", encoding="utf-8")
    env = {**os.environ, "HOME": str(tmp_path)}
    proc = subprocess.run(
        [
            _verity_executable(),
            "scan",
            "--path",
            str(clean_file),
            "--offline",
            "--compliance",
            "owasp-mcp-top-10",
            "--fail-on-non-compliant",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
