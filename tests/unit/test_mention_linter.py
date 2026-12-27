"""Unit tests for the dedicated mention linter and its workflow (M72)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

_SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import lint_mentions  # noqa: E402

WORKFLOW_PATH = (
    Path(__file__).resolve().parents[2] / ".github" / "workflows" / "lint-mentions.yml"
)


def _raw_on(workflow: dict[str, Any]) -> Any:
    """Return the ``on`` section, tolerating PyYAML's boolean ``True`` key."""
    if "on" in workflow:
        return workflow["on"]
    return workflow.get(True)


def test_mention_linter_scans_comments_and_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """AC-72.1: raw mentions fail; backticks, emails and npm scopes pass."""
    raw_cases = {
        "PR_BODY": "Thanks @alice for the report",
        "ISSUE_COMMENT_BODY": "cc @alice",
        "REVIEW_COMMENT_BODY": "ping @alice about this line",
    }
    for env_name, body in raw_cases.items():
        monkeypatch.setenv(env_name, body)
        assert lint_mentions.main(["--text-env", env_name]) == 1

    bad_json = tmp_path / "fingerprints_bad.json"
    bad_json.write_text(
        json.dumps({"entries": [{"owner": "@alice"}]}), encoding="utf-8"
    )
    assert lint_mentions.main(["--json-paths", str(bad_json)]) == 1

    benign_body = (
        "Ask `@alice`, email sec@example.com, install @modelcontextprotocol/sdk"
    )
    monkeypatch.setenv("PR_BODY", benign_body)
    assert lint_mentions.main(["--text-env", "PR_BODY"]) == 0

    good_json = tmp_path / "fingerprints_good.json"
    good_json.write_text(
        json.dumps(
            {
                "maintainer": "sec@example.com",
                "package": "@modelcontextprotocol/sdk",
                "doc": "see `@alice`",
            }
        ),
        encoding="utf-8",
    )
    assert lint_mentions.main(["--json-paths", str(good_json)]) == 0


@pytest.mark.parametrize(
    ("labels_env", "expected_rc"),
    [
        ("", 1),
        ("bug,triage", 1),
        ("approved-upstream-ping", 0),
        ("bug,approved-upstream-ping", 0),
        ('["bug", "approved-upstream-ping"]', 0),
    ],
    ids=[
        "no-labels",
        "unrelated-labels",
        "csv-single",
        "csv-multiple",
        "json-array",
    ],
)
def test_approved_upstream_ping_label_bypass(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    labels_env: str,
    expected_rc: int,
) -> None:
    """AC-72.2: ``approved-upstream-ping`` label bypasses with audit message."""
    monkeypatch.setenv("PR_BODY", "Please ping @alice")
    monkeypatch.setenv("PR_LABELS_JSON", labels_env)

    rc = lint_mentions.main(
        ["--text-env", "PR_BODY", "--labels-env", "PR_LABELS_JSON"]
    )
    captured = capsys.readouterr()

    assert rc == expected_rc
    if expected_rc == 0:
        assert "AUDIT" in captured.out
        assert "approved-upstream-ping" in captured.out
    else:
        assert "AUDIT" not in captured.out
        assert "::error::" in captured.err

    explicit_rc = lint_mentions.main(
        ["--text-env", "PR_BODY", "--labels", "approved-upstream-ping"]
    )
    assert explicit_rc == 0


def test_lint_mentions_workflow_hygiene() -> None:
    """AC-72.3: workflow triggers, pins and env-only untrusted payloads."""
    assert WORKFLOW_PATH.is_file(), ".github/workflows/lint-mentions.yml must exist"
    raw = WORKFLOW_PATH.read_text(encoding="utf-8")
    workflow = yaml.safe_load(raw)
    assert isinstance(workflow, dict)

    on_section = _raw_on(workflow)
    assert isinstance(on_section, dict)
    assert {"pull_request", "issue_comment", "pull_request_review_comment"} <= set(
        on_section
    )
    pull_request = on_section["pull_request"]
    assert isinstance(pull_request, dict)
    assert set(pull_request.get("types", [])) >= {
        "opened",
        "edited",
        "synchronize",
        "labeled",
        "unlabeled",
    }

    permissions = workflow.get("permissions")
    assert isinstance(permissions, dict)
    assert permissions.get("contents") == "read"

    jobs = workflow.get("jobs")
    assert isinstance(jobs, dict)
    uses: list[str] = []
    run_blocks: list[str] = []
    env_blocks: list[dict[str, Any]] = []
    for job in jobs.values():
        assert isinstance(job, dict)
        for step in job.get("steps", []):
            if not isinstance(step, dict):
                continue
            if isinstance(step.get("uses"), str):
                uses.append(step["uses"])
            if isinstance(step.get("run"), str):
                run_blocks.append(step["run"])
            if isinstance(step.get("env"), dict):
                env_blocks.append(step["env"])

    assert "actions/checkout@v5" in uses
    assert "astral-sh/setup-uv@v7" in uses
    assert "setup-uv@v6" not in raw
    assert "checkout@v4" not in raw

    assert any("scripts/lint_mentions.py" in block for block in run_blocks)
    for block in run_blocks:
        assert "github.event" not in block

    combined_env = " ".join(
        str(value) for env in env_blocks for value in env.values()
    )
    assert "github.event.pull_request.body" in combined_env
    assert "github.event.comment.body" in combined_env
    assert "toJSON(github.event.pull_request.labels.*.name)" in combined_env
    assert "approved-upstream-ping" in raw
