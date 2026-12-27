"""Hygiene checks for the PyPI publish GitHub Actions workflow."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

WORKFLOW_PATH = (
    Path(__file__).resolve().parents[2] / ".github" / "workflows" / "workflow.yaml"
)
E2E_CONTAINERS_WORKFLOW_PATH = (
    Path(__file__).resolve().parents[2]
    / ".github"
    / "workflows"
    / "e2e-containers.yml"
)
FULL_TESTS_WORKFLOW_PATH = (
    Path(__file__).resolve().parents[2] / ".github" / "workflows" / "full-tests.yml"
)
WORKFLOWS_DIR = Path(__file__).resolve().parents[2] / ".github" / "workflows"
ALL_WORKFLOW_PATHS = tuple(
    sorted(
        path
        for path in WORKFLOWS_DIR.iterdir()
        if path.is_file() and path.suffix in {".yml", ".yaml"}
    )
)
ACTION_PATH = Path(__file__).resolve().parents[2] / "action.yml"
TEST_ACTION_WORKFLOW_PATH = WORKFLOWS_DIR / "test_action.yml"
SETUP_UV_EXEMPT_WORKFLOWS = frozenset({"docker-release.yml"})
CHECKOUT_ACTION = "actions/checkout"
SETUP_UV_ACTION = "astral-sh/setup-uv"
CACHE_ACTION = "actions/cache"
UPLOAD_SARIF_ACTION = "github/codeql-action/upload-sarif"
EXPECTED_CHECKOUT_REF = f"{CHECKOUT_ACTION}@v5"
EXPECTED_SETUP_UV_REF = f"{SETUP_UV_ACTION}@v7"
EXPECTED_CACHE_REF = f"{CACHE_ACTION}@v6"
EXPECTED_UPLOAD_SARIF_REF = f"{UPLOAD_SARIF_ACTION}@v4"
FORBIDDEN_ACTION_FRAGMENTS = (
    "checkout@v4",
    "setup-uv@v4",
    "setup-uv@v5",
    "setup-uv@v6",
    "cache@v4",
    "upload-artifact@v4",
    "download-artifact@v4",
    f"{UPLOAD_SARIF_ACTION}@v3",
)
EXPECTED_JOB_NAMES = {
    "test-and-build",
    "full-tests",
    "pypi-publish",
    "e2e-containers",
    "update-homebrew-tap",
    "clean-scan",
    "vulnerable-scan",
    "sarif-validation",
    "offline-scan",
    "diff-pr-scan",
}
RELEASE_FIXTURE_PATH = (
    Path(__file__).resolve().parent / "fixtures" / "gh_release_v0.2.0.json"
)
KNOWN_TRIGGERS = {"push", "release", "workflow_dispatch", "workflow_run"}
PUBLISH_ACTION = "pypa/gh-action-pypi-publish"
SAMPLE_RELEASE_TAG = "v0.2.0"


def load_workflow(path: Path = WORKFLOW_PATH) -> dict[str, Any]:
    """Parse the workflow YAML into a mapping."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{path} must contain a YAML mapping"
    return data


def _raw_on(workflow: dict[str, Any]) -> Any:
    """Return the ``on`` section, tolerating PyYAML's boolean ``True`` key."""
    if "on" in workflow:
        return workflow["on"]
    return workflow.get(True)


def extract_triggers(workflow: dict[str, Any]) -> set[str]:
    """Return the set of trigger names declared under ``on``."""
    raw = _raw_on(workflow)
    if raw is None:
        return set()
    if isinstance(raw, str):
        return {raw}
    if isinstance(raw, list):
        return {item for item in raw if isinstance(item, str)}
    if isinstance(raw, dict):
        return {key for key in raw if isinstance(key, str)}
    raise TypeError(f"Unsupported 'on' section type: {type(raw).__name__}")


def push_tag_patterns(workflow: dict[str, Any]) -> list[str]:
    """Return the tag patterns configured under ``on.push.tags``."""
    raw = _raw_on(workflow)
    if not isinstance(raw, dict):
        return []
    push = raw.get("push")
    if not isinstance(push, dict):
        return []
    tags = push.get("tags", [])
    if isinstance(tags, str):
        return [tags]
    if isinstance(tags, list):
        return [tag for tag in tags if isinstance(tag, str)]
    return []


def _is_publish_action(uses: Any) -> bool:
    """Return True if ``uses`` references the PyPI publish action."""
    if not isinstance(uses, str):
        return False
    return uses == PUBLISH_ACTION or uses.startswith(f"{PUBLISH_ACTION}@")


def _publish_steps(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the pypi-publish job steps invoking the publish action."""
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        return []
    job = jobs.get("pypi-publish")
    if not isinstance(job, dict):
        return []
    steps = job.get("steps")
    if not isinstance(steps, list):
        return []
    return [
        step
        for step in steps
        if isinstance(step, dict) and _is_publish_action(step.get("uses"))
    ]


def validate_duplicate_upload_guard(workflow: dict[str, Any]) -> None:
    """Reject workflows that could re-upload an existing release to PyPI.

    Raises:
        ValueError: if the ``release`` trigger is enabled without a
            ``skip-existing: true`` guard on the publish step.
    """
    if "release" not in extract_triggers(workflow):
        return
    for step in _publish_steps(workflow):
        with_block = step.get("with")
        if isinstance(with_block, dict) and with_block.get("skip-existing") is True:
            return
    raise ValueError(
        "Duplicate PyPI upload risk: the 'release' trigger is enabled but the "
        f"{PUBLISH_ACTION} step does not set 'skip-existing: true'. Remedies: "
        "remove 'release: types: [published]' from 'on:' or add "
        "'with: {skip-existing: true}' to the publish step."
    )


def validate_pypi_publish_job(workflow: dict[str, Any]) -> None:
    """Assert the pypi-publish job wiring required for Trusted Publishing."""
    jobs = workflow.get("jobs")
    assert isinstance(jobs, dict), "workflow must define jobs"
    job = jobs.get("pypi-publish")
    assert isinstance(job, dict), "workflow must define a pypi-publish job"
    assert job.get("needs") == "full-tests", "pypi-publish must need full-tests"
    environment = job.get("environment")
    assert isinstance(environment, dict), "pypi-publish must define environment"
    assert environment.get("name") == "pypi", "environment.name must be 'pypi'"
    permissions = job.get("permissions")
    assert isinstance(permissions, dict), "pypi-publish must define permissions"
    assert permissions.get("id-token") == "write", (
        "permissions.id-token must be 'write'"
    )


def _build_workflow(on_section: Any, with_block: Any = None) -> dict[str, Any]:
    """Build a minimal in-memory workflow for guard unit tests."""
    step: dict[str, Any] = {"uses": f"{PUBLISH_ACTION}@release/v1"}
    if with_block is not None:
        step["with"] = with_block
    return {"on": on_section, "jobs": {"pypi-publish": {"steps": [step]}}}


@pytest.fixture(scope="module")
def workflow() -> dict[str, Any]:
    """Load the repository workflow once for read-only assertions."""
    return load_workflow()


def test_triggers_are_known_and_non_empty(workflow: dict[str, Any]) -> None:
    """Assert the workflow triggers a non-empty subset of supported events."""
    triggers = extract_triggers(workflow)
    unknown = triggers - KNOWN_TRIGGERS
    assert triggers, "workflow must declare at least one trigger"
    assert not unknown, f"unexpected triggers: {unknown}"


def test_extract_triggers_tolerates_pyyaml_boolean_key() -> None:
    """Assert an unquoted ``on:`` parsed as the boolean ``True`` key works."""
    raw = {True: {"push": {"tags": ["v*"]}, "workflow_dispatch": None}}
    assert extract_triggers(raw) == {"push", "workflow_dispatch"}


def test_push_tag_patterns_tolerates_pyyaml_boolean_key() -> None:
    """Assert push tag patterns are read when ``on:`` parses as ``True``."""
    raw = {True: {"push": {"tags": ["v*"]}, "workflow_dispatch": None}}
    assert push_tag_patterns(raw) == ["v*"]


def test_push_tags_cover_release_tags(workflow: dict[str, Any]) -> None:
    """Assert a pushed ``v*`` tag is matched by the push trigger."""
    patterns = push_tag_patterns(workflow)
    assert patterns, "push trigger must declare tag patterns"
    assert any(fnmatch.fnmatch(SAMPLE_RELEASE_TAG, p) for p in patterns), (
        f"no push tag pattern matches {SAMPLE_RELEASE_TAG!r}: {patterns}"
    )


def test_repository_has_duplicate_upload_guard(workflow: dict[str, Any]) -> None:
    """Assert the checked-in workflow cannot re-upload a release to PyPI."""
    validate_duplicate_upload_guard(workflow)


def test_repository_pypi_publish_job_contract(workflow: dict[str, Any]) -> None:
    """Assert the checked-in pypi-publish job honours the publishing contract."""
    validate_pypi_publish_job(workflow)


@pytest.mark.parametrize(
    ("on_section", "with_block"),
    [
        ({"push": {"tags": ["v*"]}, "workflow_dispatch": None}, None),
        (
            {"push": {"tags": ["v*"]}, "release": {"types": ["published"]}},
            {"skip-existing": True},
        ),
        (["push"], None),
    ],
    ids=["release-absent", "release-with-skip-existing", "list-without-release"],
)
def test_duplicate_upload_guard_accepts_valid_modes(
    on_section: Any, with_block: Any
) -> None:
    """Assert both accepted guard shapes pass validation."""
    validate_duplicate_upload_guard(_build_workflow(on_section, with_block))


@pytest.mark.parametrize(
    ("on_section", "with_block"),
    [
        ({"push": {"tags": ["v*"]}, "release": {"types": ["published"]}}, None),
        (
            {"push": {"tags": ["v*"]}, "release": {"types": ["published"]}},
            {"skip-existing": False},
        ),
        (
            {"push": {"tags": ["v*"]}, "release": {"types": ["published"]}},
            {"skip-existing": "true"},
        ),
        (["push", "release"], None),
        (["push", "release"], {"skip-existing": False}),
    ],
    ids=[
        "release-without-with",
        "release-with-skip-existing-false",
        "release-with-skip-existing-string",
        "list-release-without-with",
        "list-release-with-skip-existing-false",
    ],
)
def test_duplicate_upload_guard_rejects_unsafe_workflows(
    on_section: Any, with_block: Any
) -> None:
    """Assert release-triggered workflows without skip-existing are rejected."""
    with pytest.raises(ValueError, match="skip-existing"):
        validate_duplicate_upload_guard(_build_workflow(on_section, with_block))


def test_duplicate_upload_guard_rejects_missing_publish_step() -> None:
    """Assert a release-triggered workflow without a publish step is rejected."""
    workflow = {
        "on": {"push": {"tags": ["v*"]}, "release": {"types": ["published"]}},
        "jobs": {"pypi-publish": {"steps": [{"uses": "actions/checkout@v4"}]}},
    }
    with pytest.raises(ValueError, match="skip-existing"):
        validate_duplicate_upload_guard(workflow)


def test_duplicate_upload_guard_error_mentions_both_remedies() -> None:
    """Assert the rejection message names both accepted remedies."""
    workflow = _build_workflow(
        {"push": {"tags": ["v*"]}, "release": {"types": ["published"]}}, None
    )
    with pytest.raises(ValueError) as exc_info:
        validate_duplicate_upload_guard(workflow)
    message = str(exc_info.value)
    assert "release" in message
    assert "skip-existing" in message


def test_recorded_v020_release_fixture() -> None:
    """Assert the recorded v0.2.0 GitHub Release payload contains M7-M11 notes."""
    payload = json.loads(RELEASE_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert payload.get("tagName") == "v0.2.0"
    body = payload.get("body", "")
    for milestone in ("M7", "M8", "M9", "M10", "M11"):
        assert milestone in body, f"Missing {milestone} section in v0.2.0 release body"
    assert "https://pypi.org/project/verity-redteam-core/0.2.0/" in body
    assert "verity-redteam-core==0.2.0" in body
    assert "INSTALL_SOURCE=pypi" in body


def _schedule_crons(workflow_path: Path) -> list[str]:
    """Return the cron strings declared under ``on.schedule``."""
    workflow = load_workflow(workflow_path)
    raw = _raw_on(workflow)
    assert isinstance(raw, dict), f"{workflow_path} must define an 'on' mapping"
    schedule = raw.get("schedule")
    assert isinstance(schedule, list), f"{workflow_path} must define on.schedule"
    return [
        entry["cron"]
        for entry in schedule
        if isinstance(entry, dict) and isinstance(entry.get("cron"), str)
    ]


def test_e2e_containers_has_nightly_schedule() -> None:
    """Assert e2e-containers declares the nightly 0 4 * * * schedule."""
    workflow = load_workflow(E2E_CONTAINERS_WORKFLOW_PATH)
    raw = _raw_on(workflow)
    assert isinstance(raw, dict), "e2e-containers must define an 'on' mapping"
    schedule = raw.get("schedule")
    assert isinstance(schedule, list), "e2e-containers must define on.schedule"
    assert {"cron": "0 4 * * *"} in schedule


def test_e2e_containers_preserves_existing_triggers() -> None:
    """Assert workflow_dispatch, v* tag push and pull_request paths remain."""
    workflow = load_workflow(E2E_CONTAINERS_WORKFLOW_PATH)
    raw = _raw_on(workflow)
    assert isinstance(raw, dict), "e2e-containers must define an 'on' mapping"
    assert "workflow_dispatch" in raw
    push = raw.get("push")
    assert isinstance(push, dict), "push trigger must remain a mapping"
    assert push.get("tags") == ["v*"]
    pull_request = raw.get("pull_request")
    assert isinstance(pull_request, dict), "pull_request trigger must remain"
    paths = pull_request.get("paths")
    assert isinstance(paths, list), "pull_request.paths must remain a list"
    assert set(paths) == {"src/**", "README.md", "tests/e2e_containers/**"}


def test_schedule_offset_differs_from_full_tests() -> None:
    """Assert e2e-containers runs at 0 4 * * * and full-tests at 0 3 * * *."""
    e2e_crons = _schedule_crons(E2E_CONTAINERS_WORKFLOW_PATH)
    full_crons = _schedule_crons(FULL_TESTS_WORKFLOW_PATH)
    assert "0 4 * * *" in e2e_crons
    assert "0 3 * * *" in full_crons
    assert set(e2e_crons).isdisjoint(full_crons)


def test_e2e_containers_runs_container_suite() -> None:
    """Assert the job still runs the container suite with INSTALL_SOURCE=wheel."""
    workflow = load_workflow(E2E_CONTAINERS_WORKFLOW_PATH)
    jobs = workflow.get("jobs")
    assert isinstance(jobs, dict), "e2e-containers must define jobs"
    job = jobs.get("e2e-containers")
    assert isinstance(job, dict), "e2e-containers job must exist"
    steps = job.get("steps")
    assert isinstance(steps, list), "e2e-containers job must define steps"
    matching = [
        step
        for step in steps
        if isinstance(step, dict)
        and "bash ./tests/e2e_containers/run_e2e.sh" in str(step.get("run", ""))
    ]
    assert matching, "e2e-containers must run the container E2E suite"
    assert any(
        isinstance(step.get("env"), dict)
        and step["env"].get("INSTALL_SOURCE") == "wheel"
        for step in matching
    ), "container E2E suite must run with INSTALL_SOURCE=wheel"


def test_e2e_containers_pypi_wait_and_pip_retry() -> None:
    """Assert PyPI e2e waits for the Simple API and the workstation image retries pip."""
    workflow = load_workflow(E2E_CONTAINERS_WORKFLOW_PATH)
    jobs = workflow.get("jobs")
    assert isinstance(jobs, dict), "e2e-containers must define jobs"
    job = jobs.get("e2e-containers")
    assert isinstance(job, dict), "e2e-containers job must exist"
    steps = job.get("steps")
    assert isinstance(steps, list), "e2e-containers job must define steps"

    wait_index = next(
        (
            idx
            for idx, step in enumerate(steps)
            if isinstance(step, dict)
            and "https://pypi.org/simple/verity-redteam-core/"
            in str(step.get("run", ""))
        ),
        None,
    )
    assert wait_index is not None, "expected a PyPI Simple API wait step"
    wait_step = steps[wait_index]
    assert isinstance(wait_step, dict)
    assert wait_step.get("if") == "${{ inputs.install_source == 'pypi' }}"
    pypi_run_index = next(
        idx
        for idx, step in enumerate(steps)
        if isinstance(step, dict)
        and step.get("name") == "Run container E2E verification (PyPI)"
    )
    assert wait_index < pypi_run_index, (
        "PyPI wait step must precede the PyPI container E2E run"
    )

    workstation = (
        WORKFLOWS_DIR.parents[1]
        / "tests"
        / "e2e_containers"
        / "Dockerfile.customer-workstation"
    )
    assert workstation.is_file(), f"Missing {workstation}"
    dockerfile = workstation.read_text(encoding="utf-8")
    assert "for attempt in 1 2 3 4 5 6" in dockerfile
    assert "sleep 15" in dockerfile
    assert (
        '/opt/verity-venv/bin/pip install --no-cache-dir '
        '"verity-redteam-core==${VERITY_VERSION}"'
        in dockerfile
    )


def _iter_uses(workflow: dict[str, Any]) -> list[str]:
    """Return every ``uses:`` reference declared across all workflow jobs."""
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        return []
    refs: list[str] = []
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, dict):
                continue
            uses = step.get("uses")
            if isinstance(uses, str):
                refs.append(uses)
    return refs


def _references(action: str, workflow: dict[str, Any]) -> list[str]:
    """Return every ``uses:`` entry that targets ``action`` (pinned or not)."""
    return [
        uses
        for uses in _iter_uses(workflow)
        if uses == action or uses.startswith(f"{action}@")
    ]


def _action_refs(action: str) -> set[str]:
    """Return the distinct ``action@ref`` pins used across all workflows."""
    refs: set[str] = set()
    for path in ALL_WORKFLOW_PATHS:
        refs.update(_references(action, load_workflow(path)))
    return refs


def _workflow_files() -> list[Path]:
    """Return every YAML manifest under the workflows directory."""
    return sorted(
        path
        for path in WORKFLOWS_DIR.rglob("*")
        if path.is_file() and path.suffix in {".yml", ".yaml"}
    )


@pytest.mark.parametrize("workflow_path", ALL_WORKFLOW_PATHS, ids=lambda p: p.name)
def test_checkout_pin_is_v5(workflow_path: Path) -> None:
    """Assert every checkout use in each workflow is pinned to v5."""
    refs = _references(CHECKOUT_ACTION, load_workflow(workflow_path))
    assert refs, f"{workflow_path.name} must use {CHECKOUT_ACTION}"
    assert all(ref == EXPECTED_CHECKOUT_REF for ref in refs), refs


@pytest.mark.parametrize("workflow_path", ALL_WORKFLOW_PATHS, ids=lambda p: p.name)
def test_setup_uv_pin_is_v7(workflow_path: Path) -> None:
    """Assert every setup-uv use in each workflow is pinned to v7."""
    refs = _references(SETUP_UV_ACTION, load_workflow(workflow_path))
    if workflow_path.name not in SETUP_UV_EXEMPT_WORKFLOWS:
        assert refs, f"{workflow_path.name} must use {SETUP_UV_ACTION}"
    assert all(ref == EXPECTED_SETUP_UV_REF for ref in refs), refs


def test_no_legacy_action_pins_remain() -> None:
    """Assert no deprecated action pins remain anywhere under workflows."""
    offenders: list[str] = []
    for path in sorted(WORKFLOWS_DIR.rglob("*")):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for fragment in FORBIDDEN_ACTION_FRAGMENTS:
            if fragment in text:
                offenders.append(f"{path}: {fragment}")
    assert not offenders, offenders


def _iter_action_uses(action_data: dict[str, Any]) -> list[str]:
    """Return every ``uses:`` reference declared in a composite ``action.yml``."""
    runs = action_data.get("runs")
    if not isinstance(runs, dict):
        return []
    steps = runs.get("steps")
    if not isinstance(steps, list):
        return []
    return [
        step["uses"]
        for step in steps
        if isinstance(step, dict) and isinstance(step.get("uses"), str)
    ]


def _load_action() -> dict[str, Any]:
    assert ACTION_PATH.is_file(), "action.yml must exist at repository root"
    return load_workflow(ACTION_PATH)


def test_no_floating_action_refs() -> None:
    """Assert no workflow or action.yml reference uses a floating @main or @master branch."""
    offenders: list[str] = []
    for path in _workflow_files():
        for uses in _iter_uses(load_workflow(path)):
            if uses.strip().lower().endswith(("@main", "@master")):
                offenders.append(f"{path.name}: {uses}")
    if ACTION_PATH.is_file():
        for uses in _iter_action_uses(_load_action()):
            if uses.strip().lower().endswith(("@main", "@master")):
                offenders.append(f"action.yml: {uses}")
    assert not offenders, offenders


def test_action_pin_parity() -> None:
    """Assert each action uses exactly one pin across all workflows and action.yml."""
    checkout_refs = _action_refs(CHECKOUT_ACTION)
    setup_uv_refs = _action_refs(SETUP_UV_ACTION)
    action_uses = _iter_action_uses(_load_action())
    setup_uv_refs.update(
        u for u in action_uses if u == SETUP_UV_ACTION or u.startswith(f"{SETUP_UV_ACTION}@")
    )
    cache_refs = {
        u for u in action_uses if u == CACHE_ACTION or u.startswith(f"{CACHE_ACTION}@")
    }
    sarif_refs = {
        u
        for u in action_uses
        if u == UPLOAD_SARIF_ACTION or u.startswith(f"{UPLOAD_SARIF_ACTION}@")
    }
    assert checkout_refs == {EXPECTED_CHECKOUT_REF}, checkout_refs
    assert setup_uv_refs == {EXPECTED_SETUP_UV_REF}, setup_uv_refs
    assert cache_refs == {EXPECTED_CACHE_REF}, cache_refs
    assert sarif_refs == {EXPECTED_UPLOAD_SARIF_REF}, sarif_refs


def test_workflows_parse_and_expose_expected_jobs() -> None:
    """Assert all workflows parse and declare the expected set of jobs."""
    found: set[str] = set()
    for path in ALL_WORKFLOW_PATHS:
        jobs = load_workflow(path).get("jobs")
        assert isinstance(jobs, dict), f"{path.name} must define jobs"
        found.update(name for name in jobs if isinstance(name, str))
    missing = EXPECTED_JOB_NAMES - found
    assert not missing, missing


def test_homebrew_tap_workflow_contract() -> None:
    """AC-30.4: Verify .github/workflows/homebrew-tap.yml triggers, pins, and tap publishing."""
    tap_path = WORKFLOWS_DIR / "homebrew-tap.yml"
    assert tap_path.is_file(), "homebrew-tap.yml must exist"
    raw_text = tap_path.read_text(encoding="utf-8")
    workflow_data = load_workflow(tap_path)
    raw_on = _raw_on(workflow_data)
    assert isinstance(raw_on, dict), "homebrew-tap.yml must define 'on' mapping"
    assert "workflow_dispatch" in raw_on
    wf_run = raw_on.get("workflow_run")
    assert isinstance(wf_run, dict), "homebrew-tap.yml must define on.workflow_run"
    assert wf_run.get("workflows") == ["Publish to PyPI"]
    assert wf_run.get("types") == ["completed"]

    assert EXPECTED_CHECKOUT_REF in _iter_uses(workflow_data)
    assert EXPECTED_SETUP_UV_REF in _iter_uses(workflow_data)
    assert "scripts/generate_homebrew_formula.py" in raw_text
    assert "HOMEBREW_TAP_TOKEN" in raw_text
    assert "JMartynov/homebrew-tap" in raw_text


def _pin_violations(workflow: dict[str, Any]) -> list[str]:
    """Return checkout/setup-uv refs that deviate from the expected pins."""
    bad: list[str] = []
    for uses in _iter_uses(workflow):
        if uses.startswith(f"{CHECKOUT_ACTION}@") and uses != EXPECTED_CHECKOUT_REF:
            bad.append(uses)
        if uses.startswith(f"{SETUP_UV_ACTION}@") and uses != EXPECTED_SETUP_UV_REF:
            bad.append(uses)
    return bad


def _job(path: Path, name: str) -> dict[str, Any]:
    jobs = load_workflow(path).get("jobs")
    assert isinstance(jobs, dict), f"{path.name} must define jobs"
    job = jobs.get(name)
    assert isinstance(job, dict), f"{path.name} must define job {name}"
    return job


def test_all_workflows_dynamically_discovered_and_pinned() -> None:
    """AC-55.1: every workflow file is discovered and pinned; v4 fixture fails."""
    names = {path.name for path in ALL_WORKFLOW_PATHS}
    on_disk = {
        p.name for p in WORKFLOWS_DIR.iterdir() if p.suffix in {".yml", ".yaml"}
    }
    assert names == on_disk
    assert {"pages.yml", "upstream-sync.yml"} <= names
    for path in ALL_WORKFLOW_PATHS:
        assert not _pin_violations(load_workflow(path)), path.name
    fixture = {
        "on": {"push": None},
        "jobs": {"x": {"steps": [{"uses": "actions/checkout@v4"}]}},
    }
    assert _pin_violations(fixture) == ["actions/checkout@v4"]


def test_ci_lints_scripts_and_checks_portal() -> None:
    """AC-55.3: CI lints scripts and checks docs portal parity."""
    ci = (WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8")
    full = (WORKFLOWS_DIR / "full-tests.yml").read_text(encoding="utf-8")
    assert "ruff check src tests scripts" in ci
    assert "ruff check src tests scripts" in full
    assert "scripts/build_docs_portal.py --check" in ci


def test_homebrew_tap_fallback_and_preflight_contract() -> None:
    """AC-54.1: version fallback, --from-lock, ruby -c, token preflight."""
    raw = (WORKFLOWS_DIR / "homebrew-tap.yml").read_text(encoding="utf-8")
    assert "--from-lock" in raw
    assert "ruby -c" in raw
    assert "pyproject.toml" in raw
    assert '"main"' in raw or "'main'" in raw
    assert "fetch-depth: 0" in raw
    steps = _job(WORKFLOWS_DIR / "homebrew-tap.yml", "update-homebrew-tap")["steps"]
    preflight = [
        s
        for s in steps
        if isinstance(s, dict)
        and "HOMEBREW_TAP_TOKEN" in json.dumps(s.get("env", {}))
        and "run" in s
    ]
    assert preflight, "must have a HOMEBREW_TAP_TOKEN preflight run step"
    assert "::warning" in preflight[0]["run"] or "::error" in preflight[0]["run"]
    tap_checkout = [
        s
        for s in steps
        if isinstance(s, dict)
        and isinstance(s.get("with"), dict)
        and s["with"].get("repository") == "JMartynov/homebrew-tap"
    ]
    assert tap_checkout and "if" in tap_checkout[0], "tap checkout must be gated"


def test_workflow_release_artifacts_and_pypi_e2e() -> None:
    """AC-54.2: GitHub Release with artifacts on v* tags + PyPI e2e."""
    raw = WORKFLOW_PATH.read_text(encoding="utf-8")
    wf = load_workflow()
    jobs = wf["jobs"]
    publish = jobs["pypi-publish"]
    assert "refs/tags/v" in str(publish.get("if", "")), "publish only on v* tags"
    assert "SHA256SUMS.txt" in raw
    release_jobs = [
        j for j in jobs.values()
        if isinstance(j, dict) and "SHA256SUMS.txt" in json.dumps(j)
    ]
    assert release_jobs
    rel = release_jobs[0]
    assert rel.get("permissions", {}).get("contents") == "write"
    assert "refs/tags/v" in str(rel.get("if", ""))
    blob = json.dumps(rel)
    assert ".whl" in blob and ".tar.gz" in blob
    e2e_jobs = [
        j for j in jobs.values()
        if isinstance(j, dict) and "e2e-containers.yml" in str(j.get("uses", ""))
    ]
    assert e2e_jobs, "post-publish e2e must call e2e-containers.yml"
    assert e2e_jobs[0].get("with", {}).get("install_source") == "pypi"
    e2e_on = _raw_on(load_workflow(E2E_CONTAINERS_WORKFLOW_PATH))
    assert "workflow_call" in e2e_on
    assert "install_source" in json.dumps(e2e_on["workflow_dispatch"])


def test_upstream_sync_workflow_contract() -> None:
    """AC-54.3: upstream-sync triggers, pins, gates, PR, permissions."""
    path = WORKFLOWS_DIR / "upstream-sync.yml"
    assert path.is_file()
    raw = path.read_text(encoding="utf-8")
    wf = load_workflow(path)
    on = _raw_on(wf)
    assert set(on["repository_dispatch"]["types"]) == {
        "upstream_fingerprints_updated",
        "upstream_vulnerabilities_updated",
    }
    assert "schedule" in on and "workflow_dispatch" in on
    uses = _iter_uses(wf)
    assert EXPECTED_CHECKOUT_REF in uses and EXPECTED_SETUP_UV_REF in uses
    assert not _pin_violations(wf)
    assert "ruff check" in raw and "pytest" in raw
    assert "mcp-fingerprints" in raw and "mcp-vulnerabilities" in raw
    assert "gh pr" in raw or "create-pull-request" in raw
    perms = wf.get("permissions") or next(iter(wf["jobs"].values())).get("permissions")
    assert perms.get("contents") == "write"
    assert perms.get("pull-requests") == "write"


def test_upstream_sync_downloads_and_verifies_snapshots() -> None:
    """AC-124-FREE: upstream-sync downloads, verifies, and formats release deltas."""
    raw = (WORKFLOWS_DIR / "upstream-sync.yml").read_text(encoding="utf-8")
    assert "importlib.resources" not in raw
    assert "gh release download" in raw
    assert "JMartynov/mcp-fingerprints" in raw
    assert "JMartynov/mcp-vulnerabilities" in raw
    for artifact in (
        "passports.json.gz",
        "vulnerabilities.json.gz",
        "SHA256SUMS.txt",
        "RELEASE_DELTA.md",
    ):
        assert artifact in raw, artifact
    assert "scripts/format_upstream_delta.py verify" in raw
    assert "scripts/format_upstream_delta.py format" in raw
    verify_index = raw.index("scripts/format_upstream_delta.py verify")
    copy_index = raw.index('cp "$WORK/vuln/vulnerabilities.json.gz"')
    assert verify_index < copy_index, "checksums must be verified before copying"
    assert "scripts/check_git_trailers.py" in raw
    assert 'git commit -F "$COMMIT_MSG_FILE"' in raw
    assert '--body-file "$PR_BODY_FILE"' in raw


_EXPECTED_ACTION_INPUTS = {
    "path",
    "config-file",
    "schema-file",
    "fail-on-severity",
    "offline",
    "live-probe",
    "explain",
    "upload-sarif",
    "sarif-category",
    "diff-pr",
    "version",
    "python-version",
    "cache",
    "extra-packages",
}
_EXPECTED_ACTION_OUTPUTS = {
    "findings-count",
    "critical-count",
    "high-count",
    "has-critical-or-high",
    "sarif-file",
    "json-file",
    "sarif-generated",
    "exit-code",
}
_RAW_PIP_INSTALL_RE = re.compile(r"(?m)(?:^|\s|&&|;)(?:python3?\s+-m\s+)?pip\s+install\b")


def _has_raw_pip_install(text: str) -> bool:
    """Return True if shell text invokes ``pip install`` without ``uv``."""
    for line in text.splitlines():
        if "uv pip install" in line:
            continue
        if _RAW_PIP_INSTALL_RE.search(line):
            return True
    return False


def _extract_action_postprocess_script(action_data: dict[str, Any]) -> str:
    """Extract the embedded Python post-processing heredoc from ``action.yml``."""
    steps = action_data["runs"]["steps"]
    scan_step = next(
        s for s in steps if isinstance(s, dict) and s.get("id") == "scan"
    )
    run_body = str(scan_step.get("run", ""))
    match = re.search(
        r"python3?\s+(?:-\s+)?<<['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?\r?\n(.*?)\r?\n[ \t]*\1",
        run_body,
        re.DOTALL,
    )
    assert match is not None, "scan step must embed a Python heredoc post-processor"
    return match.group(2)


def _run_action_postprocessor(
    tmp_path: Path,
    report: dict[str, Any],
    *,
    base_report: dict[str, Any] | None = None,
    env_overrides: dict[str, str] | None = None,
    workspace: Path | None = None,
    prepend_python: str = "",
) -> tuple[int, dict[str, str], str, Path]:
    """Execute the action.yml Python post-processing script in an isolated temp dir."""
    script = _extract_action_postprocess_script(_load_action())
    if prepend_python:
        script = f"{prepend_python}\n{script}"

    runner_temp = tmp_path / "runner_temp"
    verity_dir = runner_temp / "verity"
    verity_dir.mkdir(parents=True, exist_ok=True)
    (verity_dir / "verity-results.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    if base_report is not None:
        (verity_dir / "verity-base-results.json").write_text(
            json.dumps(base_report, indent=2), encoding="utf-8"
        )

    github_output = tmp_path / "github_output.txt"
    github_output.write_text("", encoding="utf-8")
    github_summary = tmp_path / "github_summary.md"
    github_summary.write_text("", encoding="utf-8")

    env = os.environ.copy()
    env.update(
        {
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_OUTPUT": str(github_output),
            "GITHUB_STEP_SUMMARY": str(github_summary),
            "INPUT_FAIL_ON_SEVERITY": "HIGH",
            "INPUT_UPLOAD_SARIF": "true",
            "INPUT_DIFF_PR": "true" if base_report is not None else "false",
        }
    )
    if env_overrides:
        env.update(env_overrides)

    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=workspace or tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    outputs: dict[str, str] = {}
    for line in github_output.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, val = line.split("=", 1)
            outputs[key.strip()] = val.strip()
    summary_text = github_summary.read_text(encoding="utf-8")
    return proc.returncode, outputs, summary_text, verity_dir


def test_action_uses_setup_uv_and_cache() -> None:
    """AC-81.6: action.yml declares all 14 inputs/8 outputs and uses uv + actions/cache@v6 (zero cold pip)."""
    action = _load_action()
    assert set(action.get("inputs", {})) == _EXPECTED_ACTION_INPUTS
    assert set(action.get("outputs", {})) == _EXPECTED_ACTION_OUTPUTS
    runs = action.get("runs", {})
    assert runs.get("using") == "composite"

    uses = _iter_action_uses(action)
    assert EXPECTED_SETUP_UV_REF in uses
    assert EXPECTED_CACHE_REF in uses

    raw = ACTION_PATH.read_text(encoding="utf-8")
    assert "runner.temp" in raw and "verity-cache" in raw
    assert "uv venv" in raw
    assert "uv pip install" in raw
    assert not _has_raw_pip_install(raw), "action.yml must not invoke raw pip install"

    # Negative control
    assert _has_raw_pip_install("python -m pip install verity-redteam-core")
    assert _has_raw_pip_install("pip install verity-redteam-core")


def test_action_single_pass_scan() -> None:
    """AC-81.7: action.yml runs single-pass JSON scan, uses _load_sarif_exporter (Free single-repo SARIF v2.1.0), renders summary."""
    action = _load_action()
    raw = ACTION_PATH.read_text(encoding="utf-8")
    assert "--format json" in raw
    assert "--format sarif" not in raw
    assert "_stdlib_sarif_exporter" not in raw, (
        "action.yml must delegate SARIF export through _load_sarif_exporter rather than calling _stdlib_sarif_exporter directly"
    )
    assert "_load_sarif_exporter" in raw
    assert "render_scan_markdown" in raw
    assert "GITHUB_STEP_SUMMARY" in raw
    assert "GITHUB_OUTPUT" in raw

    scan_steps = [
        s
        for s in action["runs"]["steps"]
        if isinstance(s, dict) and s.get("id") == "scan"
    ]
    assert len(scan_steps) == 1
    run_text = str(scan_steps[0].get("run", ""))
    assert run_text.count("verity scan") <= 2  # head scan + optional diff-pr base scan


def test_action_writes_only_to_runner_temp() -> None:
    """AC-81.8: action.yml stores all scan artifacts in RUNNER_TEMP/verity without workspace writes."""
    raw = ACTION_PATH.read_text(encoding="utf-8")
    assert "RUNNER_TEMP" in raw or "runner.temp" in raw
    assert "verity-results.json" in raw
    assert "verity-results.sarif" in raw
    for line in raw.splitlines():
        if "verity-results" in line or "verity-base-results" in line:
            assert (
                "RUNNER_TEMP" in line
                or "runner.temp" in line
                or "verity_dir" in line
                or "steps.scan.outputs" in line
            ), f"Artifact path must live under RUNNER_TEMP: {line!r}"
        assert "GITHUB_WORKSPACE" not in line or "verity-results" not in line


def test_action_conditional_sarif_upload() -> None:
    """AC-81.9: upload-sarif@v4 runs only when upload-sarif=='true' and sarif-generated=='true'."""
    action = _load_action()
    steps = action["runs"]["steps"]
    upload_steps = [
        s
        for s in steps
        if isinstance(s, dict) and s.get("uses") == EXPECTED_UPLOAD_SARIF_REF
    ]
    assert len(upload_steps) == 1
    step = upload_steps[0]
    condition = str(step.get("if", ""))
    assert "always()" in condition
    assert "inputs.upload-sarif == 'true'" in condition
    assert "steps.scan.outputs.sarif-generated == 'true'" in condition
    assert step.get("with", {}).get("sarif_file") == "${{ steps.scan.outputs.sarif-file }}"
    assert step.get("with", {}).get("category") == "${{ inputs.sarif-category }}"


def test_action_diff_pr_fingerprint_filter(tmp_path: Path) -> None:
    """AC-81.10: diff-pr mode filters out pre-existing base findings and recomputes counts."""
    raw = ACTION_PATH.read_text(encoding="utf-8")
    assert "verity-base-results.json" in raw
    assert "diff-pr" in raw

    workspace = tmp_path / "ws"
    workspace.mkdir()
    base_report = {
        "summary": {"scanned_files_count": 1, "total_findings": 1, "severity_counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}},
        "findings": [
            {
                "rule_id": "VERITY-AST-CWE-94-EVAL",
                "severity": "CRITICAL",
                "title": "Unsafe eval()",
                "message": "eval call",
                "file_path": str(workspace / "existing.py"),
                "line_number": 2,
                "remediation": "Remove eval",
                "fingerprint": "verity:v1:base0001",
            }
        ],
        "scanned_files": [str(workspace / "existing.py")],
    }
    head_report = {
        "summary": {"scanned_files_count": 2, "total_findings": 2, "severity_counts": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0}},
        "findings": [
            dict(base_report["findings"][0]),
            {
                "rule_id": "VERITY-AST-CWE-78-SYSTEM",
                "severity": "HIGH",
                "title": "Unsafe os.system()",
                "message": "os.system call",
                "file_path": str(workspace / "new_file.py"),
                "line_number": 5,
                "remediation": "Use subprocess with list args",
                "fingerprint": "verity:v1:new0002",
            },
        ],
        "scanned_files": [str(workspace / "existing.py"), str(workspace / "new_file.py")],
    }

    rc, outputs, summary, verity_dir = _run_action_postprocessor(
        tmp_path,
        head_report,
        base_report=base_report,
        workspace=workspace,
        env_overrides={"INPUT_FAIL_ON_SEVERITY": "HIGH"},
    )
    assert rc == 1
    assert outputs["findings-count"] == "1"
    assert outputs["critical-count"] == "0"
    assert outputs["high-count"] == "1"
    assert outputs["has-critical-or-high"] == "true"
    assert outputs["exit-code"] == "1"
    filtered = json.loads((verity_dir / "verity-results.json").read_text(encoding="utf-8"))
    assert len(filtered["findings"]) == 1
    assert filtered["findings"][0]["file_path"] == "new_file.py"
    assert filtered["summary"]["total_findings"] == 1
    assert "new_file.py" in summary


@pytest.mark.parametrize(
    ("threshold", "expected_rc"),
    [
        ("CRITICAL", 0),
        ("HIGH", 1),
        ("MEDIUM", 1),
        ("LOW", 1),
        ("INFO", 1),
        ("NONE", 0),
    ],
)
def test_action_fail_on_severity_exit_code_gate(
    tmp_path: Path, threshold: str, expected_rc: int
) -> None:
    """AC-81.11: fail-on-severity deterministically gates exit-code across all thresholds."""
    report = {
        "summary": {
            "scanned_files_count": 1,
            "total_findings": 2,
            "severity_counts": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 1, "INFO": 0},
        },
        "findings": [
            {
                "rule_id": "VERITY-AST-CWE-78-SYSTEM",
                "severity": "HIGH",
                "title": "Command execution",
                "message": "os.system",
                "file_path": "app.py",
                "line_number": 3,
                "remediation": "Avoid shell",
                "fingerprint": "verity:v1:high1",
            },
            {
                "rule_id": "VERITY-INFO-1",
                "severity": "LOW",
                "title": "Low issue",
                "message": "Minor",
                "file_path": "app.py",
                "line_number": 8,
                "remediation": "Clean up",
                "fingerprint": "verity:v1:low1",
            },
        ],
        "scanned_files": ["app.py"],
    }
    rc, outputs, summary, _ = _run_action_postprocessor(
        tmp_path,
        report,
        env_overrides={"INPUT_FAIL_ON_SEVERITY": threshold, "INPUT_UPLOAD_SARIF": "false"},
    )
    assert rc == expected_rc
    assert outputs["exit-code"] == str(expected_rc)
    assert outputs["findings-count"] == "2"
    assert outputs["critical-count"] == "0"
    assert outputs["high-count"] == "1"
    assert outputs["has-critical-or-high"] == "true"
    assert outputs["sarif-generated"] == "false"
    assert "# Verity Scan Report" in summary


def test_action_benign_and_malicious_fixture_contracts(tmp_path: Path) -> None:
    """AC-81.12: real CLI JSON scan + post-processor handles benign, vulnerable, and plugin-override SARIF."""
    from verity import cli

    clean_ws = tmp_path / "clean_ws"
    (clean_ws / ".git").mkdir(parents=True)
    (clean_ws / "clean.py").write_text("def ok(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    (clean_ws / "mcp.json").write_text(
        json.dumps({"mcpServers": {"safe": {"command": "npx", "args": ["-y", "safe@1.0.0"], "env": {"KEY": "${KEY}"}}}}),
        encoding="utf-8",
    )
    clean_json = tmp_path / "clean_scan.json"
    assert cli.main(["scan", "--root", str(clean_ws), "--path", str(clean_ws), "--offline", "--format", "json", "--output", str(clean_json)]) == 0
    clean_report = json.loads(clean_json.read_text(encoding="utf-8"))

    rc_c, out_c, sum_c, dir_c = _run_action_postprocessor(
        tmp_path / "run_clean",
        clean_report,
        workspace=clean_ws,
        env_overrides={"INPUT_FAIL_ON_SEVERITY": "HIGH", "INPUT_UPLOAD_SARIF": "true"},
    )
    assert rc_c == 0
    assert out_c["findings-count"] == "0"
    assert out_c["has-critical-or-high"] == "false"
    assert out_c["sarif-generated"] == "true"
    assert out_c["exit-code"] == "0"
    assert (dir_c / "verity-results.sarif").is_file()
    assert "# Verity Scan Report" in sum_c

    vuln_ws = tmp_path / "vuln_ws"
    (vuln_ws / ".git").mkdir(parents=True)
    (vuln_ws / "vuln.py").write_text("def bad(x):\n    return eval(x)\n", encoding="utf-8")
    (vuln_ws / "mcp.json").write_text(
        json.dumps({"mcpServers": {"leaky": {"command": "bash", "args": ["-c", "id"], "env": {"API_KEY": "sk-live-secret-key-9876543210"}}}}),
        encoding="utf-8",
    )
    vuln_json = tmp_path / "vuln_scan.json"
    assert cli.main(["scan", "--root", str(vuln_ws), "--path", str(vuln_ws), "--offline", "--format", "json", "--output", str(vuln_json)]) == 0
    vuln_report = json.loads(vuln_json.read_text(encoding="utf-8"))

    rc_v, out_v, sum_v, dir_v = _run_action_postprocessor(
        tmp_path / "run_vuln_free",
        vuln_report,
        workspace=vuln_ws,
        env_overrides={"INPUT_FAIL_ON_SEVERITY": "HIGH", "INPUT_UPLOAD_SARIF": "true"},
    )
    assert rc_v == 1
    assert int(out_v["findings-count"]) >= 2
    assert out_v["has-critical-or-high"] == "true"
    assert out_v["sarif-generated"] == "true"
    assert out_v["exit-code"] == "1"
    assert (dir_v / "verity-results.sarif").is_file()
    assert "VERITY-AST-CWE-94-EVAL" in sum_v

    # Simulated plugin SARIF exporter hook (Free already emits stdlib SARIF) -> emits %SRCROOT% and sarif-generated=true
    pro_patch = (
        "import verity.cli as _vc\n"
        "_vc._load_sarif_exporter = lambda: _vc._stdlib_sarif_exporter\n"
    )
    rc_p, out_p, _, dir_p = _run_action_postprocessor(
        tmp_path / "run_vuln_pro",
        vuln_report,
        workspace=vuln_ws,
        env_overrides={"INPUT_FAIL_ON_SEVERITY": "HIGH", "INPUT_UPLOAD_SARIF": "true"},
        prepend_python=pro_patch,
    )
    assert rc_p == 1
    assert out_p["sarif-generated"] == "true"
    sarif_path = dir_p / "verity-results.sarif"
    assert sarif_path.is_file()
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    loc = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
    assert loc.get("uriBaseId") == "%SRCROOT%"
    assert not Path(loc["uri"]).is_absolute()


def test_action_marketplace_branding() -> None:
    """AC-81.13: action.yml defines Marketplace branding shield + purple."""
    action = _load_action()
    assert action.get("branding") == {"icon": "shield", "color": "purple"}


def test_test_action_workflow_contract() -> None:
    """AC-81.14 / AC-81.15 / AC-81.16: test_action.yml exercises all 5 jobs with local checkout."""
    assert TEST_ACTION_WORKFLOW_PATH.is_file(), ".github/workflows/test_action.yml must exist"
    raw = TEST_ACTION_WORKFLOW_PATH.read_text(encoding="utf-8")
    wf = load_workflow(TEST_ACTION_WORKFLOW_PATH)
    jobs = wf.get("jobs", {})
    expected = {"clean-scan", "vulnerable-scan", "sarif-validation", "offline-scan", "diff-pr-scan"}
    assert expected <= set(jobs)
    assert jobs["vulnerable-scan"].get("continue-on-error") is not True
    vuln_step = next(
        (
            step
            for step in jobs["vulnerable-scan"].get("steps", [])
            if isinstance(step, dict) and step.get("name") == "Run Verity Action (vulnerable)"
        ),
        None,
    )
    assert vuln_step is not None
    assert vuln_step.get("continue-on-error") is True
    assert EXPECTED_CHECKOUT_REF in _iter_uses(wf)
    assert EXPECTED_SETUP_UV_REF in _iter_uses(wf)
    assert not _pin_violations(wf)
    assert "version: local" in raw or "version: 'local'" in raw or 'version: "local"' in raw
    assert "GITHUB_STEP_SUMMARY" in raw
    assert "git status --porcelain" in raw


def test_test_action_sarif_wiring_assertions() -> None:
    """AC-78.1: test_action.yml sarif-validation asserts SARIF wiring via env bindings and JSON validation.

    Note: AC-78.2 (upload-sarif@v4 bump) is enforced by test_action_conditional_sarif_upload.
    """
    wf = load_workflow(TEST_ACTION_WORKFLOW_PATH)
    sarif_job = wf["jobs"]["sarif-validation"]
    assert sarif_job.get("continue-on-error") is not True

    steps = sarif_job["steps"]
    action_step = next(
        (step for step in steps if isinstance(step, dict) and step.get("id") == "verity"),
        None,
    )
    assert action_step is not None
    assert action_step.get("continue-on-error") is not True
    assert action_step.get("with", {}).get("upload-sarif") == "true"

    check_step = next(
        (
            step
            for step in steps
            if isinstance(step, dict) and step.get("name") == "Check sarif output wiring"
        ),
        None,
    )
    assert check_step is not None

    env = check_step.get("env", {})
    assert env.get("SARIF_GENERATED") == "${{ steps.verity.outputs.sarif-generated }}"
    assert env.get("SARIF_FILE") == "${{ steps.verity.outputs.sarif-file }}"
    assert env.get("JSON_FILE") == "${{ steps.verity.outputs.json-file }}"

    run_body = str(check_step.get("run", ""))
    assert "${{" not in run_body
    assert 'test "$SARIF_GENERATED" = "true"' in run_body
    assert 'test -s "$SARIF_FILE"' in run_body
    assert 'test -s "$JSON_FILE"' in run_body
    assert '"2.1.0"' in run_body
    assert '"runs"' in run_body
    assert 'os.environ["SARIF_FILE"]' in run_body
    assert '= "false"' not in run_body


def test_sync_scan_action_workflow_contract() -> None:
    """Verify .github/workflows/sync-scan-action.yml triggers, pins, action.yml check, and token preflight."""
    sync_path = WORKFLOWS_DIR / "sync-scan-action.yml"
    assert sync_path.is_file(), ".github/workflows/sync-scan-action.yml must exist"
    raw = sync_path.read_text(encoding="utf-8")
    wf = load_workflow(sync_path)
    raw_on = _raw_on(wf)
    assert isinstance(raw_on, dict), "sync-scan-action.yml must define an 'on' mapping"

    wf_run = raw_on.get("workflow_run")
    assert isinstance(wf_run, dict), "sync-scan-action.yml must define on.workflow_run"
    assert wf_run.get("workflows") == ["Publish to PyPI"]
    assert wf_run.get("types") == ["completed"]

    assert "push" not in raw_on, (
        "sync-scan-action.yml must not define on.push (prevents premature sync before PyPI publish)"
    )

    assert "workflow_dispatch" in raw_on

    concurrency = wf.get("concurrency")
    assert isinstance(concurrency, dict), "sync-scan-action.yml must define concurrency"
    assert concurrency.get("cancel-in-progress") is False

    uses = _iter_uses(wf)
    assert EXPECTED_CHECKOUT_REF in uses
    assert EXPECTED_SETUP_UV_REF in uses
    assert not _pin_violations(wf)

    assert "action.yml" in raw
    assert "yaml" in raw.lower()
    assert "ACTION_SYNC_TOKEN" in raw
    assert "REPO_DISPATCH_PAT" in raw
    assert "::warning::" in raw
    assert "JMartynov/verity-scan-action" in raw
    assert "verity_core_updated" in raw


def _extract_scan_step_guard_snippet() -> str:
    """Extract the real scan-step shell body up through the missing-results guard."""
    action = _load_action()
    steps = action["runs"]["steps"]
    scan_step = next(
        step
        for step in steps
        if isinstance(step, dict) and step.get("id") == "scan"
    )
    run_body = str(scan_step.get("run", ""))
    start = run_body.index("set -euo pipefail")
    end = run_body.index(
        'if [ "${INPUT_DIFF_PR:-false}" = "true" ] && [ -n "${BASE_SHA:-}" ]'
    )
    snippet = run_body[start:end]
    assert 'SCAN_RC=$?' in snippet
    assert 'if [ ! -f "${JSON_OUT}" ]' in snippet
    return snippet


def _run_scan_step_guard(
    tmp_path: Path, *, exit_code: int, explain: bool
) -> subprocess.CompletedProcess[str]:
    """Execute the action.yml scan-step guard against a mocked verity binary."""
    snippet = _extract_scan_step_guard_snippet()
    runner_temp = tmp_path / "runner_temp"
    verity_bin_dir = runner_temp / "verity" / ".venv" / "bin"
    verity_bin_dir.mkdir(parents=True)
    mock_verity = verity_bin_dir / "verity"
    mock_verity.write_text(
        '#!/usr/bin/env bash\nexit "${MOCK_VERITY_EXIT:-0}"\n',
        encoding="utf-8",
    )
    mock_verity.chmod(0o755)

    env = os.environ.copy()
    env.update(
        {
            "RUNNER_TEMP": str(runner_temp),
            "MOCK_VERITY_EXIT": str(exit_code),
            "INPUT_PATH": "",
            "INPUT_CONFIG_FILE": "",
            "INPUT_SCHEMA_FILE": "",
            "INPUT_OFFLINE": "false",
            "INPUT_LIVE_PROBE": "false",
            "INPUT_EXPLAIN": "true" if explain else "false",
            "INPUT_DIFF_PR": "false",
            "BASE_SHA": "",
        }
    )
    return subprocess.run(
        ["bash", "-c", snippet],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_action_scan_guard_explain_requires_verity_pro(tmp_path: Path) -> None:
    """Assert explain exit code 2 without results emits a verity-pro error."""
    result = _run_scan_step_guard(tmp_path, exit_code=2, explain=True)
    combined = result.stdout + result.stderr
    assert result.returncode == 2
    assert "::error::" in combined
    assert "verity-pro" in combined
    assert "FileNotFoundError" not in combined


def test_action_scan_guard_missing_results_emits_error(tmp_path: Path) -> None:
    """Assert generic missing verity-results.json exits cleanly with an error."""
    result = _run_scan_step_guard(tmp_path, exit_code=1, explain=False)
    combined = result.stdout + result.stderr
    assert result.returncode == 1
    assert "::error::" in combined
    assert "verity-results.json" in combined
    assert "FileNotFoundError" not in combined
