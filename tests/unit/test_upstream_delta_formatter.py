"""Tests for scripts/format_upstream_delta.py and upstream sync wiring."""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
FORMATTER_PATH = REPO_ROOT / "scripts" / "format_upstream_delta.py"
TRAILERS_PATH = REPO_ROOT / "scripts" / "check_git_trailers.py"

VULN_VERSION = "1.7.48"
FP_VERSION = "1.4.22"


def _load_module(path: Path, name: str) -> ModuleType:
    assert path.is_file(), f"missing required script: {path}"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def formatter() -> ModuleType:
    return _load_module(FORMATTER_PATH, "format_upstream_delta")


@pytest.fixture(scope="module")
def trailers() -> ModuleType:
    return _load_module(TRAILERS_PATH, "check_git_trailers_delta")


def _write_snapshot(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(gzip.compress(json.dumps(payload).encode("utf-8")))
    return path


def _vulnerability_snapshot(*, new: bool) -> dict[str, Any]:
    def record(**extra: Any) -> dict[str, Any]:
        base = {
            "id": "MCPVULN",
            "affected": [{"ranges": [{"events": [{"introduced": "0"}]}]}],
        }
        base.update(extra)
        return base

    if not new:
        return {
            "vulnerabilities": {
                "MCPVULN-1": record(id="MCPVULN-1"),
                "MCPVULN-2": record(id="MCPVULN-2"),
                "MCPVULN-OLD": record(id="MCPVULN-OLD"),
            },
            "total_vulnerabilities": 3,
        }
    return {
        "vulnerabilities": {
            "MCPVULN-1": {
                "id": "MCPVULN-1",
                "affected": [
                    {"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]}
                ],
            },
            "MCPVULN-2": {
                "id": "MCPVULN-2",
                "withdrawn": "2026-12-01",
                "affected": [{"ranges": [{"events": [{"introduced": "0"}]}]}],
            },
            "MCPVULN-NEW": record(id="MCPVULN-NEW"),
        },
        "total_vulnerabilities": 3,
    }


def _passport_snapshot(*, new: bool) -> dict[str, Any]:
    if not new:
        return {
            "passports": {
                "alpha": {"version": "1.0.0"},
                "beta": {"version": "1.0.0"},
            },
            "total_passports": 2,
        }
    return {
        "passports": {
            "alpha": {"version": "1.1.0"},
            "beta": {"version": "1.0.0"},
            "gamma": {"version": "0.1.0"},
        },
        "total_passports": 3,
    }


def _snapshot_paths(tmp_path: Path) -> dict[str, Path]:
    return {
        "vuln": _write_snapshot(
            tmp_path / "vulnerabilities.json.gz", _vulnerability_snapshot(new=True)
        ),
        "fp": _write_snapshot(
            tmp_path / "passports.json.gz", _passport_snapshot(new=True)
        ),
        "old_vuln": _write_snapshot(
            tmp_path / "old-vulnerabilities.json.gz",
            _vulnerability_snapshot(new=False),
        ),
        "old_fp": _write_snapshot(
            tmp_path / "old-passports.json.gz", _passport_snapshot(new=False)
        ),
    }


def _outputs(
    formatter: ModuleType,
    paths: dict[str, Path],
    *,
    vuln_delta: str | None = None,
    fp_delta: str | None = None,
    max_chars: int = 50_000,
) -> tuple[str, str]:
    return formatter.build_outputs(
        vuln_version=VULN_VERSION,
        fp_version=FP_VERSION,
        vuln_snapshot=paths["vuln"],
        fp_snapshot=paths["fp"],
        old_vuln_snapshot=paths["old_vuln"],
        old_fp_snapshot=paths["old_fp"],
        vuln_delta=vuln_delta,
        fp_delta=fp_delta,
        max_chars=max_chars,
    )


def _large_delta() -> str:
    lines = ["## Large delta"]
    for index in range(1500):
        lines.append(f"- entry {index}: @user{index} touched @scope/pkg{index}")
    return "\n".join(lines)


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(FORMATTER_PATH), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_parse_and_verify_sha256_ignores_siblings(
    formatter: ModuleType, tmp_path: Path
) -> None:
    artifact = tmp_path / "passports.json.gz"
    artifact.write_bytes(b"payload")
    digest = hashlib.sha256(b"payload").hexdigest()
    checksums = tmp_path / "SHA256SUMS.txt"
    checksums.write_text(
        f"{digest}  ./passports.json.gz\n{'2' * 64}  dist/osv/all.zip\n",
        encoding="utf-8",
    )

    entries = formatter.parse_sha256sums(checksums.read_text(encoding="utf-8"))
    assert entries["passports.json.gz"] == digest
    assert entries["dist/osv/all.zip"] == "2" * 64
    assert formatter.compute_sha256(artifact) == digest
    assert formatter.verify_sha256(checksums, artifact) == digest


def test_verify_sha256_rejects_tampered_artifact(
    formatter: ModuleType, tmp_path: Path
) -> None:
    artifact = tmp_path / "passports.json.gz"
    artifact.write_bytes(b"payload")
    digest = hashlib.sha256(b"payload").hexdigest()
    checksums = tmp_path / "SHA256SUMS.txt"
    checksums.write_text(f"{digest}  passports.json.gz\n", encoding="utf-8")

    artifact.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="checksum mismatch"):
        formatter.verify_sha256(checksums, artifact)


def test_verify_sha256_rejects_missing_entry(
    formatter: ModuleType, tmp_path: Path
) -> None:
    artifact = tmp_path / "passports.json.gz"
    artifact.write_bytes(b"payload")
    checksums = tmp_path / "SHA256SUMS.txt"
    checksums.write_text(f"{'3' * 64}  dist/osv/all.zip\n", encoding="utf-8")

    with pytest.raises(ValueError, match="no SHA-256 entry"):
        formatter.verify_sha256(checksums, artifact)


def test_top_summary_counts_checksums_and_no_tables(
    formatter: ModuleType, tmp_path: Path
) -> None:
    paths = _snapshot_paths(tmp_path)
    pr_body, _ = _outputs(
        formatter,
        paths,
        vuln_delta="## Vuln delta\n\n- data\n",
        fp_delta="## FP delta\n\n- data\n",
    )

    assert "## Top Summary" in pr_body
    assert f"`v{VULN_VERSION}`" in pr_body
    assert f"`v{FP_VERSION}`" in pr_body
    assert "(3 records)" in pr_body
    assert "(3 server passports)" in pr_body
    assert "New vulnerabilities: 1" in pr_body
    assert "Fixed vulnerabilities: 3" in pr_body
    assert "Added servers: 1" in pr_body
    assert "Updated servers: 1" in pr_body
    vuln_sha = hashlib.sha256(paths["vuln"].read_bytes()).hexdigest()
    fp_sha = hashlib.sha256(paths["fp"].read_bytes()).hexdigest()
    assert f"`{vuln_sha}`" in pr_body
    assert f"`{fp_sha}`" in pr_body
    assert (
        f"https://github.com/JMartynov/mcp-vulnerabilities/releases/tag/v{VULN_VERSION}"
        in pr_body
    )
    assert (
        f"https://github.com/JMartynov/mcp-fingerprints/releases/tag/v{FP_VERSION}"
        in pr_body
    )
    assert "| :--- |" not in pr_body
    assert "| --- |" not in pr_body


def test_verbatim_delta_embedded_with_mention_hygiene(
    formatter: ModuleType, trailers: ModuleType, tmp_path: Path
) -> None:
    delta = (
        "## Vulnerability delta\n\n"
        "- Fixed CVE-2026-0001 reported by @alice for @scope/server\n"
    )
    pr_body, commit = _outputs(formatter, _snapshot_paths(tmp_path), vuln_delta=delta)

    assert "## Vulnerability delta" in pr_body
    assert "reported by @alice" not in pr_body
    assert "`@alice`" in pr_body
    assert "`@scope/server`" in pr_body
    assert "## Vulnerability delta" in commit
    assert trailers.find_unquoted_mentions(pr_body) == []
    assert trailers.find_unquoted_mentions(commit) == []


def test_fp_delta_deduplicated_when_already_embedded(
    formatter: ModuleType, tmp_path: Path
) -> None:
    delta = "## Shared delta\n\n- `mcp-server-git` updated\n"
    pr_body, _ = _outputs(
        formatter, _snapshot_paths(tmp_path), vuln_delta=delta, fp_delta=delta
    )

    assert pr_body.count("## Shared delta") == 1
    assert f"mcp-fingerprints `v{FP_VERSION}`" not in pr_body


def test_fp_delta_embedded_when_independent(
    formatter: ModuleType, tmp_path: Path
) -> None:
    pr_body, _ = _outputs(
        formatter,
        _snapshot_paths(tmp_path),
        vuln_delta="## Vuln delta\n",
        fp_delta="## Passport delta\n",
    )

    assert "## Vuln delta" in pr_body
    assert "## Passport delta" in pr_body
    assert f"mcp-fingerprints `v{FP_VERSION}` `RELEASE_DELTA.md`" in pr_body


def test_missing_release_delta_falls_back_cleanly(
    formatter: ModuleType, tmp_path: Path
) -> None:
    pr_body, commit = _outputs(formatter, _snapshot_paths(tmp_path))

    assert "No upstream `RELEASE_DELTA.md`" in pr_body
    assert "No upstream `RELEASE_DELTA.md`" in commit


def test_character_cap_preserves_trailers_and_hygiene(
    formatter: ModuleType, trailers: ModuleType, tmp_path: Path
) -> None:
    pr_body, commit = _outputs(
        formatter, _snapshot_paths(tmp_path), vuln_delta=_large_delta()
    )

    assert len(pr_body) <= 50_000
    assert len(commit) <= 50_000
    assert "Truncated to fit the size limit" in pr_body
    assert commit.startswith("chore: sync upstream data packages")
    assert commit.rstrip().endswith(
        f"Package-PURL: pkg:pypi/mcp-fingerprints@{FP_VERSION}"
    )
    assert "Upstream-Repo: https://github.com/JMartynov/mcp-vulnerabilities" in commit
    assert "Upstream-Repo: https://github.com/JMartynov/mcp-fingerprints" in commit
    assert trailers.find_unquoted_mentions(pr_body) == []
    assert trailers.find_unquoted_mentions(commit) == []
    ok_body, errors_body = trailers.validate_commit_message(pr_body)
    assert ok_body, errors_body
    ok_commit, errors_commit = trailers.validate_commit_message(commit)
    assert ok_commit, errors_commit


def test_custom_cap_enforced_on_both_outputs(
    formatter: ModuleType, trailers: ModuleType, tmp_path: Path
) -> None:
    pr_body, commit = _outputs(
        formatter,
        _snapshot_paths(tmp_path),
        vuln_delta=_large_delta(),
        fp_delta=_large_delta(),
        max_chars=4000,
    )

    assert len(pr_body) <= 4000
    assert len(commit) <= 4000
    assert commit.startswith("chore: sync upstream data packages")
    assert commit.rstrip().endswith(
        f"Package-PURL: pkg:pypi/mcp-fingerprints@{FP_VERSION}"
    )
    assert trailers.find_unquoted_mentions(pr_body) == []
    assert trailers.find_unquoted_mentions(commit) == []


def test_cli_verify_success_and_failure(tmp_path: Path) -> None:
    artifact = tmp_path / "passports.json.gz"
    artifact.write_bytes(b"snapshot-bytes")
    digest = hashlib.sha256(b"snapshot-bytes").hexdigest()
    checksums = tmp_path / "SHA256SUMS.txt"
    checksums.write_text(
        f"{digest}  passports.json.gz\n{'1' * 64}  dist/osv/all.zip\n",
        encoding="utf-8",
    )

    ok = _run_cli(
        "verify", "--checksum-file", str(checksums), "--artifact", str(artifact)
    )
    assert ok.returncode == 0, ok.stderr
    assert ok.stdout.strip() == digest

    artifact.write_bytes(b"tampered")
    bad = _run_cli(
        "verify", "--checksum-file", str(checksums), "--artifact", str(artifact)
    )
    assert bad.returncode == 1
    assert "checksum mismatch" in bad.stderr


def test_cli_format_end_to_end(tmp_path: Path) -> None:
    paths = _snapshot_paths(tmp_path)
    vuln_delta = tmp_path / "VULN_RELEASE_DELTA.md"
    vuln_delta.write_text(
        "## Vulnerability delta\n\n- See @alice\n", encoding="utf-8"
    )
    fp_delta = tmp_path / "FP_RELEASE_DELTA.md"
    fp_delta.write_text("## Passport delta\n", encoding="utf-8")
    commit_file = tmp_path / "commit-message.txt"
    body_file = tmp_path / "pr-body.md"

    proc = _run_cli(
        "format",
        "--vuln-version",
        VULN_VERSION,
        "--fp-version",
        FP_VERSION,
        "--vuln-snapshot",
        str(paths["vuln"]),
        "--fp-snapshot",
        str(paths["fp"]),
        "--old-vuln-snapshot",
        str(paths["old_vuln"]),
        "--old-fp-snapshot",
        str(paths["old_fp"]),
        "--vuln-delta-file",
        str(vuln_delta),
        "--fp-delta-file",
        str(fp_delta),
        "--commit-msg-file",
        str(commit_file),
        "--pr-body-file",
        str(body_file),
    )

    assert proc.returncode == 0, proc.stderr
    pr_body = body_file.read_text(encoding="utf-8")
    commit = commit_file.read_text(encoding="utf-8")
    assert "## Top Summary" in pr_body
    assert "## Vulnerability delta" in pr_body
    assert "## Passport delta" in pr_body
    assert "Upstream-Repo: https://github.com/JMartynov/mcp-vulnerabilities" in commit
    assert commit.startswith("chore: sync upstream data packages")


def test_cli_format_resolves_versions_from_uv_lock(tmp_path: Path) -> None:
    paths = _snapshot_paths(tmp_path)
    lock = tmp_path / "uv.lock"
    lock.write_text(
        '[[package]]\nname = "mcp-vulnerabilities"\nversion = "9.9.9"\n\n'
        '[[package]]\nname = "mcp-fingerprints"\nversion = "8.8.8"\n',
        encoding="utf-8",
    )
    body_file = tmp_path / "pr-body.md"

    proc = _run_cli(
        "format",
        "--uv-lock",
        str(lock),
        "--vuln-snapshot",
        str(paths["vuln"]),
        "--fp-snapshot",
        str(paths["fp"]),
        "--pr-body-file",
        str(body_file),
    )

    assert proc.returncode == 0, proc.stderr
    text = body_file.read_text(encoding="utf-8")
    assert "`v9.9.9`" in text
    assert "`v8.8.8`" in text
