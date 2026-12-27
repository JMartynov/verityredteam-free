"""Unit tests for the M71 embargo guard state machine and template hygiene."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SECURITY_MD_PATH = REPO_ROOT / "SECURITY.md"
TEMPLATES_DOC_PATH = REPO_ROOT / "docs" / "ecosystem" / "disclosure_templates.md"
ISSUE_TEMPLATE_PATH = REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "security_report.md"
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "embargo-guard.yml"


def _load_check_embargo() -> Any:
    module_path = REPO_ROOT / "scripts" / "check_embargo.py"
    spec = importlib.util.spec_from_file_location("check_embargo", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_embargo"] = module
    spec.loader.exec_module(module)
    return module


check_embargo = _load_check_embargo()


def _record(from_state: str, to_state: str, **overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "from_state": from_state,
        "to_state": to_state,
        "human_reviewed_by": "release-manager",
        "pvr_preflight": {"security_md_present": True, "pvr_enabled": True},
    }
    record.update(overrides)
    return record


def _run_record(
    tmp_path: Path,
    record: dict[str, Any] | list[dict[str, Any]],
    *,
    security_md: Path | None = None,
) -> int:
    path = tmp_path / "record.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return check_embargo.main(
        [
            "--record",
            str(path),
            "--security-md",
            str(security_md if security_md is not None else SECURITY_MD_PATH),
        ]
    )


def test_embargo_state_machine_transitions(tmp_path: Path) -> None:
    """AC-71.1: ordered transitions exit 0; out-of-order jumps exit non-zero."""
    valid = [
        ("not-applicable", "pending-triage"),
        ("pending-triage", "embargoed"),
        ("embargoed", "disclosed"),
        ("embargoed", "metadata-issue-opened"),
    ]
    for from_state, to_state in valid:
        assert _run_record(tmp_path, _record(from_state, to_state)) == 0, (
            from_state,
            to_state,
        )

    invalid = [
        ("not-applicable", "embargoed"),
        ("not-applicable", "disclosed"),
        ("not-applicable", "metadata-issue-opened"),
        ("pending-triage", "disclosed"),
        ("pending-triage", "metadata-issue-opened"),
        ("embargoed", "pending-triage"),
        ("disclosed", "embargoed"),
        ("metadata-issue-opened", "embargoed"),
    ]
    for from_state, to_state in invalid:
        assert _run_record(tmp_path, _record(from_state, to_state)) == 1, (
            from_state,
            to_state,
        )


def test_human_review_and_pvr_preflight_gates(tmp_path: Path) -> None:
    """AC-71.2: disclosure states require human review and PVR preflight."""
    for to_state in ("disclosed", "metadata-issue-opened"):
        assert _run_record(tmp_path, _record("embargoed", to_state)) == 0
        assert _run_record(
            tmp_path, _record("embargoed", to_state, human_reviewed_by="")
        ) == 1
        assert _run_record(
            tmp_path, _record("embargoed", to_state, human_reviewed_by="   ")
        ) == 1
        assert _run_record(
            tmp_path,
            _record(
                "embargoed",
                to_state,
                pvr_preflight={"security_md_present": True, "pvr_enabled": False},
            ),
        ) == 1
        assert _run_record(
            tmp_path,
            _record(
                "embargoed",
                to_state,
                pvr_preflight={"security_md_present": False, "pvr_enabled": True},
            ),
        ) == 1
        assert _run_record(
            tmp_path,
            _record("embargoed", to_state),
            security_md=tmp_path / "missing_security.md",
        ) == 1


def test_disclosure_templates_and_workflow_hygiene(tmp_path: Path) -> None:
    """AC-71.3: docs/templates/workflow exist, pass mention hygiene, and pin actions."""
    for path in (
        SECURITY_MD_PATH,
        TEMPLATES_DOC_PATH,
        ISSUE_TEMPLATE_PATH,
        WORKFLOW_PATH,
    ):
        assert path.is_file(), f"missing required file: {path}"

    rc = check_embargo.main(
        [
            "--check-templates",
            str(SECURITY_MD_PATH),
            str(TEMPLATES_DOC_PATH),
            str(ISSUE_TEMPLATE_PATH),
        ]
    )
    assert rc == 0

    bad_template = tmp_path / "bad_template.md"
    bad_template.write_text("Please ping @alice and @bob about this.\n", encoding="utf-8")
    assert check_embargo.main(["--check-templates", str(bad_template)]) == 1

    workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "actions/checkout@v5" in workflow_text
    assert "astral-sh/setup-uv@v7" in workflow_text
    assert "setup-uv@v6" not in workflow_text
    assert "scripts/check_embargo.py" in workflow_text
