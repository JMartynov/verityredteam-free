"""Locked ATDD tests for M69 (TASK-126-FREE): cross-repo thread linking PR guardrail."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
PR_TEMPLATE_PATH = REPO_ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md"
CHECK_CROSS_REFS_SCRIPT = REPO_ROOT / "scripts" / "check_cross_refs.py"
CHECK_CROSS_REFS_WF = REPO_ROOT / ".github" / "workflows" / "check-cross-refs.yml"
UPSTREAM_SYNC_WF = REPO_ROOT / ".github" / "workflows" / "upstream-sync.yml"


def _load_script(path: Path, name: str) -> ModuleType:
    if not path.is_file():
        pytest.fail(f"Missing required script: {path}")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_pr_template_upstream_cross_ref_section() -> None:
    """AC-69.1: PULL_REQUEST_TEMPLATE.md has neutral upstream cross-reference guidance."""
    assert PR_TEMPLATE_PATH.is_file(), f"Missing {PR_TEMPLATE_PATH}"
    text = PR_TEMPLATE_PATH.read_text(encoding="utf-8")

    assert "## Upstream Thread Cross-References (Optional)" in text
    assert "owner/repo#number" in text
    assert "closing keyword" in text.lower() or "Fixes" in text
    assert "bulk" in text.lower() or "routine" in text.lower()

    # Benign control: no unquoted @username mentions and no active closing keyword link
    mod = _load_script(CHECK_CROSS_REFS_SCRIPT, "check_cross_refs")
    assert mod.find_closing_keyword_links(text) == []
    assert not re.search(r"(?<![A-Za-z0-9_.`])@[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?!`)", text)


def test_check_cross_refs_cap_closing_keywords_and_api_check() -> None:
    """AC-69.2: Enforces link cap (max 2), closing-keyword ban, @-hygiene, and API check."""
    mod = _load_script(CHECK_CROSS_REFS_SCRIPT, "check_cross_refs")

    def _mock_api(owner: str, repo: str, number: int) -> tuple[bool, str]:
        if number == 404:
            return False, f"{owner}/{repo}#{number} returned HTTP 404"
        if number == 999:
            return False, f"{owner}/{repo}#{number} is locked"
        return True, "ok"

    # Benign control: 1-2 neutral cross-repo references with valid unlocked targets
    valid_body = (
        "## Summary\nAdd regression coverage.\n\n"
        "## Upstream Thread Cross-References (Optional)\n"
        "- Upstream reference: modelcontextprotocol/servers#123\n"
        "- Upstream reference: JMartynov/mcp-vulnerabilities#45\n"
    )
    ok, errors = mod.validate_pr_body(valid_body, max_links=2, api_checker=_mock_api)
    assert ok, f"Valid PR body failed: {errors}"

    # Backticked handle and email pass
    backtick_body = (
        "Upstream reference: modelcontextprotocol/servers#123\n"
        "Contact security@example.com or `@reviewer`.\n"
    )
    ok, errors = mod.validate_pr_body(backtick_body, max_links=2, api_checker=_mock_api)
    assert ok, errors

    # Negative control 1: >2 cross-repo links
    too_many = (
        "Upstream reference: org/repo#1\n"
        "Upstream reference: org/repo#2\n"
        "Upstream reference: org/repo#3\n"
    )
    ok, errors = mod.validate_pr_body(too_many, max_links=2, api_checker=_mock_api)
    assert not ok and any("cap" in e.lower() or "max" in e.lower() or "2" in e for e in errors)

    # Negative control 2: cross-repo closing keywords
    for kw in ("Fixes", "Closes", "Resolves"):
        closing_body = f"{kw} modelcontextprotocol/servers#123"
        ok, errors = mod.validate_pr_body(closing_body, max_links=2, api_checker=_mock_api)
        assert not ok and any("closing" in e.lower() for e in errors)

    # Negative control 3: unquoted @username mention
    mention_body = "Upstream reference: org/repo#12\ncc @upstream-dev"
    ok, errors = mod.validate_pr_body(mention_body, max_links=2, api_checker=_mock_api)
    assert not ok and any("@upstream-dev" in e for e in errors)

    # Negative control 4: 404 target and locked target
    not_found_body = "Upstream reference: org/repo#404"
    ok, errors = mod.validate_pr_body(not_found_body, max_links=2, api_checker=_mock_api)
    assert not ok and any("404" in e for e in errors)

    locked_body = "Upstream reference: org/repo#999"
    ok, errors = mod.validate_pr_body(locked_body, max_links=2, api_checker=_mock_api)
    assert not ok and any("locked" in e.lower() for e in errors)


def test_check_cross_refs_workflow_hygiene() -> None:
    """AC-69.3: check-cross-refs.yml pins v5/v7 and avoids raw PR body shell interpolation."""
    assert CHECK_CROSS_REFS_WF.is_file(), f"Missing {CHECK_CROSS_REFS_WF}"
    raw = CHECK_CROSS_REFS_WF.read_text(encoding="utf-8")
    wf = yaml.safe_load(raw)
    assert isinstance(wf, dict)

    on_section = wf.get("on") if "on" in wf else wf.get(True)
    assert isinstance(on_section, dict)
    assert "pull_request" in on_section
    assert "pull_request_target" not in on_section

    assert "actions/checkout@v5" in raw
    assert "astral-sh/setup-uv@v7" in raw
    assert "scripts/check_cross_refs.py" in raw

    # Ensure PR body is passed via env (never raw interpolated into run shell lines)
    jobs = wf.get("jobs", {})
    assert isinstance(jobs, dict) and jobs
    for job in jobs.values():
        for step in job.get("steps", []):
            run_cmd = str(step.get("run", ""))
            assert "github.event.pull_request.body" not in run_cmd, (
                "PR body must not be interpolated directly in run: script"
            )


def test_check_cross_refs_workflow_uses_pull_request_and_concurrency() -> None:
    """AC-74.1: check-cross-refs.yml uses pull_request + concurrency, no _target."""
    wf = yaml.safe_load(CHECK_CROSS_REFS_WF.read_text(encoding="utf-8"))
    assert isinstance(wf, dict)

    on_section = wf.get("on") if "on" in wf else wf.get(True)
    assert isinstance(on_section, dict)
    assert "pull_request" in on_section, (
        "check-cross-refs.yml must trigger on pull_request"
    )
    assert "pull_request_target" not in on_section, (
        "check-cross-refs.yml must not trigger on pull_request_target"
    )

    concurrency = wf.get("concurrency")
    assert isinstance(concurrency, dict), (
        "check-cross-refs.yml must define a top-level concurrency block"
    )
    group = concurrency.get("group")
    assert isinstance(group, str) and group.strip(), (
        "concurrency.group must be a non-empty string"
    )
    assert concurrency.get("cancel-in-progress") is True, (
        "concurrency.cancel-in-progress must be true"
    )


def test_upstream_sync_waits_for_pr_checks_before_merge() -> None:
    """AC-74.2: upstream-sync waits for PR checks before watching/merging."""
    assert UPSTREAM_SYNC_WF.is_file(), f"Missing {UPSTREAM_SYNC_WF}"
    raw = UPSTREAM_SYNC_WF.read_text(encoding="utf-8")
    wf = yaml.safe_load(raw)
    assert isinstance(wf, dict)

    concurrency = wf.get("concurrency")
    assert isinstance(concurrency, dict), (
        "upstream-sync.yml must define a top-level concurrency block"
    )
    assert concurrency.get("group") == "upstream-sync"
    assert concurrency.get("cancel-in-progress") is False

    poll = re.search(r"statusCheckRollup\s*\|\s*length", raw)
    assert poll is not None, (
        "upstream-sync.yml must poll 'statusCheckRollup | length'"
    )
    checks = re.search(r"gh pr checks\b", raw)
    assert checks is not None, "upstream-sync.yml must invoke gh pr checks"
    assert poll.start() < checks.start(), (
        "statusCheckRollup polling must precede gh pr checks"
    )

    checks_lines = [line for line in raw.splitlines() if "gh pr checks" in line]
    assert any("--watch" in line for line in checks_lines), (
        "upstream-sync.yml must run gh pr checks --watch"
    )
    for line in checks_lines:
        assert "|| true" not in line, (
            f"gh pr checks must not swallow failures with '|| true': {line.strip()}"
        )

    assert "gh pr merge --auto" not in raw, (
        "upstream-sync.yml must not call dead 'gh pr merge --auto'"
    )
    assert "|| gh pr merge --squash" not in raw, (
        "upstream-sync.yml must not chain an unguarded '|| gh pr merge --squash'"
    )
    assert re.search(r"\$\{?CHECKS\}?\s*(?:-gt|>)\s*0\b", raw), (
        "upstream-sync.yml must gate gh pr merge --squash on CHECKS > 0"
    )
    assert "gh pr merge --squash" in raw, (
        "upstream-sync.yml must run gh pr merge --squash"
    )
