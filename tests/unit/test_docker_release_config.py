"""Deterministic checks for the multi-arch Docker release pipeline."""

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE_PATH = REPO_ROOT / "docker" / "Dockerfile.release"
DOCKER_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "docker-release.yml"
MAIN_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "workflow.yaml"


def _load_yaml(path: Path) -> dict:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def _triggers(data: dict) -> dict:
    # PyYAML (YAML 1.1) parses the bare `on:` key as boolean True.
    return data.get("on") or data.get(True) or {}


def test_dockerfile_release_exists_and_is_multistage() -> None:
    """The release Dockerfile is a multi-stage python:3.12-slim build."""
    assert DOCKERFILE_PATH.is_file()
    text = DOCKERFILE_PATH.read_text(encoding="utf-8")

    from_lines = [
        line.strip() for line in text.splitlines() if line.strip().upper().startswith("FROM ")
    ]
    assert len(from_lines) >= 2
    assert all("python:3.12-slim" in line for line in from_lines)
    assert re.search(r"(?im)^\s*FROM\s+\S+\s+AS\s+builder\b", text) is not None


def test_dockerfile_release_non_root_and_entrypoint() -> None:
    """Runtime image runs as non-root with a verity entrypoint and healthcheck."""
    text = DOCKERFILE_PATH.read_text(encoding="utf-8")

    user_values = [
        match.group(1).strip() for match in re.finditer(r"(?im)^\s*USER\s+(.+)$", text)
    ]
    assert user_values, "Dockerfile must declare a non-root USER"
    final_user = user_values[-1]
    assert final_user not in {"root", "0", "0:0"}
    assert not final_user.startswith("root")
    assert re.match(r"^0(?:[:.]|$)", final_user) is None

    assert 'ENTRYPOINT ["verity"]' in text
    assert (
        re.search(r"(?im)^\s*HEALTHCHECK\b", text) is not None
        or "verity --version" in text
    )


def test_dockerfile_release_no_hardcoded_secrets() -> None:
    """The Dockerfile contains no baked-in credentials or API keys."""
    text = DOCKERFILE_PATH.read_text(encoding="utf-8")

    forbidden_patterns = (
        r"DEEPSEEK_API_KEY",
        r"GITHUB_TOKEN\s*=",
        r"sk-[A-Za-z0-9]",
        r"ghp_[A-Za-z0-9]",
        r"AKIA[0-9A-Z]{4}",
        r"(?im)^\s*ENV\s+.*(?:KEY|SECRET|TOKEN|PASSWORD)\s*=",
    )
    for pattern in forbidden_patterns:
        assert re.search(pattern, text) is None, f"forbidden pattern matched: {pattern}"


def test_docker_release_workflow_valid_yaml_and_triggers() -> None:
    """The Docker release workflow parses and exposes the expected triggers."""
    assert DOCKER_WORKFLOW_PATH.is_file()
    data = _load_yaml(DOCKER_WORKFLOW_PATH)
    on = _triggers(data)

    assert "workflow_call" in on
    assert "workflow_dispatch" in on
    assert "push" in on
    assert "v*" in on["push"].get("tags", [])


def test_docker_release_workflow_permissions_and_multiarch() -> None:
    """The workflow uses minimal permissions and pushes amd64+arm64 to GHCR."""
    text = DOCKER_WORKFLOW_PATH.read_text(encoding="utf-8")
    data = _load_yaml(DOCKER_WORKFLOW_PATH)
    permissions = data.get("permissions") or {}

    assert permissions.get("contents") == "read"
    assert permissions.get("packages") == "write"

    steps = [step for job in data["jobs"].values() for step in job.get("steps", [])]
    build_steps = [
        step
        for step in steps
        if str(step.get("uses", "")).startswith("docker/build-push-action")
    ]
    assert build_steps, "docker/build-push-action step missing"
    platforms = [
        item.strip()
        for item in str(build_steps[0].get("with", {}).get("platforms", "")).split(",")
        if item.strip()
    ]
    assert "linux/amd64" in platforms
    assert "linux/arm64" in platforms
    assert "ghcr.io/jmartynov/verity-redteam-core" in text


def test_main_release_workflow_wires_docker_release() -> None:
    """The main release workflow invokes the Docker release reusably on tags."""
    assert MAIN_WORKFLOW_PATH.is_file()
    data = _load_yaml(MAIN_WORKFLOW_PATH)
    docker_job = data["jobs"]["docker-release"]

    assert docker_job["uses"] == "./.github/workflows/docker-release.yml"

    needs = docker_job.get("needs", [])
    needs_set = {needs} if isinstance(needs, str) else set(needs)
    assert needs_set & {"github-release", "pypi-publish"}

    assert "refs/tags/v" in str(docker_job.get("if", ""))

    permissions = docker_job.get("permissions") or {}
    assert permissions.get("contents") == "read"
    assert permissions.get("packages") == "write"
