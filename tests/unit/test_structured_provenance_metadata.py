"""Locked ATDD tests for M67 (TASK-124-FREE): structured provenance metadata."""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import urllib.request
from pathlib import Path
from types import ModuleType
from typing import Any

import mcp_vulnerabilities.attestation.verifier as att_verifier
import pytest
import yaml

import verity.data_fetcher as data_fetcher
from verity.fingerprint.schema_validator import (
    PassportSchemaValidator,
    normalize_purl,
    validate_fingerprint_provenance_record,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
CHECK_GIT_TRAILERS_PATH = REPO_ROOT / "scripts" / "check_git_trailers.py"
VALIDATE_PROVENANCE_WF_PATH = (
    REPO_ROOT / ".github" / "workflows" / "validate-provenance.yml"
)
UPSTREAM_SYNC_WF_PATH = REPO_ROOT / ".github" / "workflows" / "upstream-sync.yml"
HOMEBREW_TAP_WF_PATH = REPO_ROOT / ".github" / "workflows" / "homebrew-tap.yml"


def _load_script(path: Path, name: str) -> ModuleType:
    if not path.is_file():
        pytest.fail(f"Missing required script: {path}")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _valid_fingerprint_record(purl: str = "pkg:pypi/mcp-server-git@0.6.2") -> dict[str, Any]:
    return {
        "id": "mcpfp-mcp-server-git",
        "name": "mcp-server-git",
        "upstream": {
            "repo_url": "https://github.com/modelcontextprotocol/servers",
            "purl": purl,
            "commit_sha": "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b",
            "tag": "v0.6.2",
            "registry_refs": [
                {
                    "registry": "pypi",
                    "identifier": "mcp-server-git",
                    "url": "https://pypi.org/project/mcp-server-git/",
                }
            ],
        },
        "provenance": {
            "observed_at": "2026-12-01T12:00:00Z",
            "method": "registry-ingest",
            "sigstore": {
                "rekor_log_index": "192837465",
                "rekor_log_id": "a" * 64,
                "integrated_time": 1764590400,
                "certificate_san": "https://github.com/JMartynov/mcp-fingerprints/.github/workflows/release.yml@refs/tags/v1.4.22",
                "certificate_issuer": "https://token.actions.githubusercontent.com",
                "bundle_sha256": "b" * 64,
            },
        },
    }


def test_fingerprint_provenance_schema_and_purl_normalization() -> None:
    """AC-67.1: PURL normalization, 40-char SHA, upstream.repo_url, and Rekor fields."""
    assert normalize_purl("pkg:PyPI/MCP_Server_Git@0.6.2") == "pkg:pypi/mcp-server-git@0.6.2"
    assert (
        normalize_purl("pkg:NPM/@modelcontextprotocol/server-filesystem@1.0.2")
        == "pkg:npm/%40modelcontextprotocol/server-filesystem@1.0.2"
    )
    assert (
        normalize_purl(
            "pkg:GitHub/ModelContextProtocol/servers@9A8B7C6D5E4F3A2B1C0D9E8F7A6B5C4D3E2F1A0B"
        )
        == "pkg:github/modelcontextprotocol/servers@9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b"
    )

    for purl in (
        "pkg:pypi/mcp-server-git@0.6.2",
        "pkg:npm/%40modelcontextprotocol/server-filesystem@1.0.2",
        "pkg:github/modelcontextprotocol/servers@9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b",
    ):
        record = _valid_fingerprint_record(purl=purl)
        ok, errors = validate_fingerprint_provenance_record(record)
        assert ok, f"Expected valid record for {purl}, got errors: {errors}"
        ok_cls, errs_cls = PassportSchemaValidator.validate_provenance_record(record)
        assert ok_cls, errs_cls

    # Negative controls: malformed PURL, short/uppercase SHA, missing repo_url, bad Rekor
    bad_purl = _valid_fingerprint_record(purl="not-a-purl")
    ok, errors = validate_fingerprint_provenance_record(bad_purl)
    assert not ok and any("purl" in e.lower() for e in errors)

    short_sha = _valid_fingerprint_record()
    short_sha["upstream"]["commit_sha"] = "9a8b7c6d"
    ok, errors = validate_fingerprint_provenance_record(short_sha)
    assert not ok and any("commit_sha" in e.lower() or "sha" in e.lower() for e in errors)

    upper_sha = _valid_fingerprint_record()
    upper_sha["upstream"]["commit_sha"] = "A" * 40
    ok, errors = validate_fingerprint_provenance_record(upper_sha)
    assert not ok and any("commit_sha" in e.lower() or "sha" in e.lower() for e in errors)

    missing_repo = _valid_fingerprint_record()
    del missing_repo["upstream"]["repo_url"]
    ok, errors = validate_fingerprint_provenance_record(missing_repo)
    assert not ok and any("repo_url" in e.lower() for e in errors)

    bad_rekor = _valid_fingerprint_record()
    bad_rekor["provenance"]["sigstore"]["rekor_log_index"] = "not-digits"
    ok, errors = validate_fingerprint_provenance_record(bad_rekor)
    assert not ok and any("rekor" in e.lower() for e in errors)


def test_osv_aliases_related_and_rekor_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-67.2: OSV aliases/related non-overlap, Rekor preservation, and snapshot wiring."""
    sigstore_meta = {
        "rekor_log_index": "192837465",
        "rekor_log_id": "c" * 64,
        "integrated_time": 1764590400,
        "certificate_san": "https://github.com/JMartynov/mcp-vulnerabilities/.github/workflows/release.yml@refs/tags/v1.7.48",
        "certificate_issuer": "https://token.actions.githubusercontent.com",
        "bundle_sha256": "d" * 64,
    }
    raw_record = {
        "id": "MCPVULN-2026-0001",
        "schema_version": "1.6.0",
        "aliases": ["CVE-2025-6514", "GHSA-xxxx-yyyy-zzzz"],
        "related": ["CVE-2025-6514", "CVE-2025-9999", "MCPVULN-2026-0001"],
        "provenance": {"observed_at": "2026-12-01T00:00:00Z", "method": "advisory-ingest", "sigstore": sigstore_meta},
    }
    normalized = data_fetcher.normalize_osv_aliases_related(raw_record)
    assert normalized["aliases"] == ["CVE-2025-6514", "GHSA-xxxx-yyyy-zzzz"]
    assert normalized["related"] == ["CVE-2025-9999"]
    assert set(normalized["aliases"]).isdisjoint(set(normalized["related"]))
    assert normalized["provenance"]["sigstore"] == sigstore_meta

    # Benign control: related-only record never populates aliases; no-Rekor round-trips unchanged
    related_only = {
        "id": "MCPVULN-2026-0002",
        "schema_version": "1.6.0",
        "related": ["CVE-2025-1111"],
    }
    norm_related = data_fetcher.normalize_osv_aliases_related(related_only)
    assert norm_related.get("aliases", []) == []
    assert norm_related["related"] == ["CVE-2025-1111"]
    assert "provenance" not in norm_related

    # Snapshot fetcher wiring: bundle_url / manifest_url passed to fetch_remote_snapshot
    monkeypatch.delenv("VERITY_OFFLINE", raising=False)
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    monkeypatch.setenv("VERITY_CACHE_DIR", str(cache_dir))

    passports_payload = {"passports": {"mcp-remote": {"package_name": "mcp-remote", "purl": "pkg:npm/mcp-remote", "ecosystem": "npm", "versions": []}}}
    passports_bytes = gzip.compress(json.dumps(passports_payload).encode("utf-8"))
    vulns_payload = {"vulnerabilities": {"MCPVULN-2026-0001": raw_record}}
    vulns_bytes = gzip.compress(json.dumps(vulns_payload).encode("utf-8"))

    manifest_passports = json.dumps(
        {
            "files": {
                "passports.json.gz": {
                    "sha256": hashlib.sha256(passports_bytes).hexdigest(),
                    "size": len(passports_bytes),
                }
            }
        }
    ).encode("utf-8")
    bundle_vulns = json.dumps({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"}).encode("utf-8")

    requested: list[str] = []

    class _Resp:
        status = 200

        def __init__(self, body: bytes) -> None:
            self._body = body
            self.headers = {"ETag": '"etag-m67"'}

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *exc: object) -> bool:
            return False

        def read(self) -> bytes:
            return self._body

    def _fake_urlopen(req: Any, *args: object, **kwargs: object) -> _Resp:
        url = req.full_url if hasattr(req, "full_url") else str(req)
        requested.append(url)
        if url.endswith("manifest.json"):
            return _Resp(manifest_passports)
        if url.endswith(".sigstore.json"):
            return _Resp(bundle_vulns)
        if "passports" in url:
            return _Resp(passports_bytes)
        return _Resp(vulns_bytes)

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    monkeypatch.setattr(
        att_verifier,
        "verify_sigstore_bundle",
        lambda target, bundle, **kw: att_verifier.VerificationResult({"verified": True, "method": "sigstore"}),
    )

    p_res = data_fetcher.fetch_passports_snapshot(
        url="https://example.invalid/passports.json.gz",
        manifest_url="https://example.invalid/manifest.json",
    )
    assert p_res == passports_payload
    assert "https://example.invalid/manifest.json" in requested

    v_res = data_fetcher.fetch_vulnerabilities_snapshot(
        url="https://example.invalid/vulnerabilities.json.gz",
        bundle_url="https://example.invalid/vulnerabilities.json.gz.sigstore.json",
    )
    assert v_res == vulns_payload
    assert "https://example.invalid/vulnerabilities.json.gz.sigstore.json" in requested

    # Graceful offline fallback when VERITY_OFFLINE=1 even with bundle_url/manifest_url
    monkeypatch.setenv("VERITY_OFFLINE", "1")
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("No network in offline mode")),
    )
    offline_v = data_fetcher.fetch_vulnerabilities_snapshot(
        bundle_url="https://example.invalid/vulnerabilities.json.gz.sigstore.json",
    )
    assert isinstance(offline_v, dict) and "vulnerabilities" in offline_v


def test_git_trailers_and_provenance_workflow_guard(tmp_path: Path) -> None:
    """AC-67.3: check_git_trailers.py + validate-provenance.yml + sync/tap trailers."""
    mod = _load_script(CHECK_GIT_TRAILERS_PATH, "check_git_trailers")

    clean_msg = (
        "feat(fingerprints): add pkg:pypi/mcp-server-git@0.6.2\n\n"
        "Backticked handle `@maintainer` and email security@example.com are allowed.\n\n"
        "Upstream-Repo: https://github.com/modelcontextprotocol/servers\n"
        "Upstream-Commit: 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b\n"
        "Package-PURL: pkg:pypi/mcp-server-git@0.6.2\n"
        "Rekor-Log-Index: 192837465\n"
    )
    ok, errors = mod.validate_commit_message(clean_msg, require_trailers=True)
    assert ok, f"Clean trailer message failed: {errors}"

    # Negative controls: raw @username mention and invalid commit/PURL trailer
    noisy_msg = (
        "chore: sync upstream\n\n"
        "cc @alice for review\n\n"
        "Upstream-Repo: https://github.com/JMartynov/mcp-vulnerabilities\n"
        "Package-PURL: pkg:pypi/mcp-vulnerabilities@1.7.48\n"
    )
    ok, errors = mod.validate_commit_message(noisy_msg, require_trailers=False)
    assert not ok and any("@alice" in e for e in errors)

    bad_trailer_msg = (
        "chore: sync\n\n"
        "Upstream-Repo: https://github.com/JMartynov/mcp-vulnerabilities\n"
        "Upstream-Commit: not-a-40-char-sha\n"
        "Package-PURL: invalid-purl\n"
        "Rekor-Log-Index: abc\n"
    )
    ok, errors = mod.validate_commit_message(bad_trailer_msg, require_trailers=True)
    assert not ok and len(errors) >= 3

    # Data JSON hygiene: rejects unquoted @username, allows emails/backticked handles
    bad_json = tmp_path / "bad.json"
    bad_json.write_text(json.dumps({"notes": "Ping @bob on this"}), encoding="utf-8")
    ok, errors = mod.validate_json_data_hygiene(bad_json)
    assert not ok and any("@bob" in e for e in errors)

    clean_json = tmp_path / "clean.json"
    clean_json.write_text(
        json.dumps({"contact": "security@example.com", "handle": "`@bob`"}),
        encoding="utf-8",
    )
    ok, errors = mod.validate_json_data_hygiene(clean_json)
    assert ok, errors

    # Workflow validation: validate-provenance.yml
    assert VALIDATE_PROVENANCE_WF_PATH.is_file(), "validate-provenance.yml must exist"
    wf_raw = VALIDATE_PROVENANCE_WF_PATH.read_text(encoding="utf-8")
    wf = yaml.safe_load(wf_raw)
    assert isinstance(wf, dict)
    assert "actions/checkout@v5" in wf_raw
    assert "astral-sh/setup-uv@v6" in wf_raw
    assert "scripts/check_git_trailers.py" in wf_raw
    assert "${{ github.event.pull_request.body }}" not in wf_raw.split("run:")[-1] or "PR_BODY:" in wf_raw

    # Upstream-sync & homebrew-tap PR/trailer contracts
    sync_raw = UPSTREAM_SYNC_WF_PATH.read_text(encoding="utf-8")
    assert "upstream_version" in sync_raw
    assert "uv.lock" in sync_raw
    assert "Upstream-Repo: https://github.com/JMartynov/mcp-vulnerabilities" in sync_raw
    assert "Package-PURL: pkg:pypi/mcp-vulnerabilities@" in sync_raw
    assert "secrets.REPO_DISPATCH_PAT" in sync_raw
    assert "gh pr checks" in sync_raw
    assert "gh pr merge --auto --squash" in sync_raw

    tap_raw = HOMEBREW_TAP_WF_PATH.read_text(encoding="utf-8")
    assert "automation/bump-v" in tap_raw
    assert "Package-PURL:" in tap_raw
    assert "Upstream-Repo:" in tap_raw
    assert "gh pr create" in tap_raw
    assert "gh pr merge --auto --squash" in tap_raw
