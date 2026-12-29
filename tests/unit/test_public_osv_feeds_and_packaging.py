"""Locked ATDD tests for M68 (TASK-125-FREE): public OSV v1.6.0 feeds and packaging."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import urllib.request
import zipfile
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

import verity.data_fetcher as data_fetcher
from verity.lookup.index import VulnerabilityIndex

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGE_OSV_SCRIPT = REPO_ROOT / "scripts" / "package_osv_feed.py"
CURATED_LISTS_DOC = REPO_ROOT / "docs" / "ecosystem" / "curated_lists.md"


def _load_script(path: Path, name: str) -> ModuleType:
    if not path.is_file():
        pytest.fail(f"Missing required script: {path}")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sample_osv_record(vuln_id: str = "MCPVULN-2026-0001") -> dict[str, Any]:
    return {
        "schema_version": "1.6.0",
        "id": vuln_id,
        "summary": "Command injection in sample MCP server",
        "details": "Untrusted input reaches shell execution.",
        "aliases": ["CVE-2026-1000"],
        "related": ["CVE-2026-1001"],
        "affected": [
            {
                "package": {
                    "name": "sample-mcp-server",
                    "ecosystem": "PyPI",
                    "purl": "pkg:pypi/sample-mcp-server",
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0.1.0"}, {"fixed": "0.2.0"}],
                    },
                    {
                        "type": "GIT",
                        "repo": "https://github.com/example/sample-mcp-server",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b"},
                        ],
                    },
                ],
                "database_specific": {
                    "severity": "HIGH",
                    "cwe_ids": ["CWE-78"],
                },
            }
        ],
        "references": [
            {"type": "ADVISORY", "url": "https://github.com/JMartynov/mcp-vulnerabilities"},
            {"type": "FIX", "url": "https://github.com/example/sample-mcp-server/commit/9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b"},
            {"type": "PACKAGE", "url": "https://pypi.org/project/sample-mcp-server/"},
        ],
    }


def test_osv_v160_record_export_and_schema(tmp_path: Path) -> None:
    """AC-68.1: OSV v1.6.0 per-record exporter emits valid JSON and rejects invalid schema/refs."""
    mod = _load_script(PACKAGE_OSV_SCRIPT, "package_osv_feed")

    valid_rec = _sample_osv_record("MCPVULN-2026-0001")
    ok, errors = mod.validate_osv_v160_record(valid_rec)
    assert ok, f"Expected valid OSV v1.6.0 record, got errors: {errors}"

    out_dir = tmp_path / "osv_out"
    exported = mod.export_osv_records({"MCPVULN-2026-0001": valid_rec}, out_dir)
    assert len(exported) == 1
    assert exported[0].name == "MCPVULN-2026-0001.json"
    loaded = json.loads(exported[0].read_text(encoding="utf-8"))
    assert loaded["schema_version"] == "1.6.0"
    assert loaded["affected"][0]["package"]["purl"] == "pkg:pypi/sample-mcp-server"

    # Negative controls: missing schema_version and invalid reference type
    missing_schema = dict(valid_rec)
    del missing_schema["schema_version"]
    ok, errors = mod.validate_osv_v160_record(missing_schema)
    assert not ok and any("schema_version" in e for e in errors)
    with pytest.raises(ValueError):
        mod.export_osv_records({"MCPVULN-2026-0001": missing_schema}, tmp_path / "bad1")

    bad_ref = _sample_osv_record("MCPVULN-2026-0002")
    bad_ref["references"] = [{"type": "INVALID_REF_TYPE", "url": "https://example.com"}]
    ok, errors = mod.validate_osv_v160_record(bad_ref)
    assert not ok and any("reference" in e.lower() for e in errors)
    with pytest.raises(ValueError):
        mod.export_osv_records({"MCPVULN-2026-0002": bad_ref}, tmp_path / "bad2")


def test_osv_release_zip_and_sha256sums_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-68.2: Deterministic osv-records.zip + SHA256SUMS and checksum-verified offline load."""
    mod = _load_script(PACKAGE_OSV_SCRIPT, "package_osv_feed")

    records = {
        "MCPVULN-2026-0001": _sample_osv_record("MCPVULN-2026-0001"),
        "MCPVULN-2026-0002": _sample_osv_record("MCPVULN-2026-0002"),
    }
    dir_a = tmp_path / "build_a"
    dir_b = tmp_path / "build_b"
    osv_src_a = dir_a / "osv"
    osv_src_b = dir_b / "osv"
    mod.export_osv_records(records, osv_src_a)
    mod.export_osv_records(records, osv_src_b)

    res_a = mod.package_osv_feed(osv_src_a, dir_a / "dist")
    res_b = mod.package_osv_feed(osv_src_b, dir_b / "dist")

    zip_a = res_a["zip"]
    zip_b = res_b["zip"]
    sums_a = res_a["sha256sums"]
    sums_b = res_b["sha256sums"]
    assert zip_a.name == "osv-records.zip"
    assert sums_a.name == "SHA256SUMS"
    assert zip_a.read_bytes() == zip_b.read_bytes(), "Archive must be byte-identical"
    assert sums_a.read_text(encoding="utf-8") == sums_b.read_text(encoding="utf-8")
    assert hashlib.sha256(zip_a.read_bytes()).hexdigest() in sums_a.read_text(encoding="utf-8")

    # Verify zip contents
    with zipfile.ZipFile(zip_a, "r") as zf:
        assert sorted(zf.namelist()) == [
            "MCPVULN-2026-0001.json",
            "MCPVULN-2026-0002.json",
        ]

    # Benign control: checksum-verified offline load with network forbidden
    monkeypatch.setenv("VERITY_OFFLINE", "1")
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("No network in offline load")),
    )
    assert data_fetcher.verify_sha256sums(zip_a, sums_a)
    loaded = data_fetcher.load_osv_archive_offline(zip_a, sums_a)
    assert set(loaded["vulnerabilities"]) == {"MCPVULN-2026-0001", "MCPVULN-2026-0002"}

    idx = VulnerabilityIndex()
    count = idx.load_from_osv_archive(zip_a, sums_a)
    assert count == 2
    assert len(idx.get_by_package_name("sample-mcp-server")) == 2

    # Negative control: SHA256SUMS mismatch aborts load
    tampered_sums = tmp_path / "TAMPERED_SHA256SUMS"
    tampered_sums.write_text(f"{'0' * 64}  osv-records.zip\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"(?i)checksum|sha-?256|mismatch"):
        data_fetcher.load_osv_archive_offline(zip_a, tampered_sums)
    with pytest.raises(ValueError):
        idx.load_from_osv_archive(zip_a, tampered_sums)


def test_curated_list_onboarding_template_compliance() -> None:
    """AC-68.3: docs/ecosystem/curated_lists.md is zero-spam, zero-@username, single-PR cadence."""
    mod = _load_script(PACKAGE_OSV_SCRIPT, "package_osv_feed")
    assert CURATED_LISTS_DOC.is_file(), f"Missing {CURATED_LISTS_DOC}"

    doc_text = CURATED_LISTS_DOC.read_text(encoding="utf-8")
    assert "awesome-mcp-servers" in doc_text
    assert "single" in doc_text.lower()

    ok, errors = mod.validate_curated_list_submission(doc_text)
    assert ok, f"Curated list doc failed compliance check: {errors}"

    # Benign control: clean factual entry
    clean_entry = (
        "- [Verity RedTeam](https://github.com/JMartynov/verityredteam-free) "
        "- Open-core MCP security scanner, SQL AST guard, and offline OSV v1.6.0 advisory matcher."
    )
    ok, errors = mod.validate_curated_list_submission(clean_entry)
    assert ok, errors

    # Negative control 1: promotional superlatives only
    ok, errors = mod.validate_curated_list_submission(
        "Check out Verity! Best ever #1 guaranteed revolutionary scanner!"
    )
    assert not ok and errors

    # Negative control 2: raw @handle mention only
    ok, errors = mod.validate_curated_list_submission(
        "Ping @maintainer for review."
    )
    assert not ok and errors

    # Negative control 3: recurring bot-PR cadence only
    ok, errors = mod.validate_curated_list_submission(
        "Open automated bot PRs for every minor update."
    )
    assert not ok and errors


def test_package_osv_feed_skips_metadata_files_and_emits_all_zip_alias(
    tmp_path: Path,
) -> None:
    """Metadata/backup files are ignored and all.zip matches primary archive bytes."""
    mod = _load_script(PACKAGE_OSV_SCRIPT, "package_osv_feed")

    vuln_dir = tmp_path / "vulnerabilities"
    vuln_dir.mkdir()
    valid_rec = _sample_osv_record("MCPVULN-2026-0001")
    (vuln_dir / "MCPVULN-2026-0001.json").write_text(
        json.dumps(valid_rec), encoding="utf-8"
    )
    # Non-advisory metadata and backup files that appear in real vulnerability dirs
    (vuln_dir / "index.json").write_text(
        json.dumps({"count": 1, "records": []}), encoding="utf-8"
    )
    (vuln_dir / "sync_state.json").write_text(
        json.dumps({"last_sync": "2026-12-27T00:00:00Z"}), encoding="utf-8"
    )
    (vuln_dir / "sync_state.json.bak").write_text(
        "{not valid json", encoding="utf-8"
    )
    (vuln_dir / "MCPVULN-2026-0001.json.bak").write_text(
        "{not valid json", encoding="utf-8"
    )

    out_osv = tmp_path / "out_osv"
    exported = mod.export_osv_records(vuln_dir, out_osv)
    assert [p.name for p in exported] == ["MCPVULN-2026-0001.json"]

    # Also verify package_osv_feed skips metadata files if present directly in records_dir
    dist_dir = tmp_path / "dist"
    artifacts = mod.package_osv_feed(vuln_dir, dist_dir, compat_alias=True)
    zip_path = artifacts["zip"]
    compat_path = artifacts["compat_zip"]
    all_zip_path = artifacts["all_zip"]
    sums_path = artifacts["sha256sums"]

    assert zip_path.name == "osv-records.zip"
    assert compat_path.name == "mcp-vulnerabilities-osv.zip"
    assert all_zip_path.name == "all.zip"
    assert all_zip_path.read_bytes() == zip_path.read_bytes()
    assert compat_path.read_bytes() == zip_path.read_bytes()

    with zipfile.ZipFile(all_zip_path, "r") as zf:
        assert zf.namelist() == ["MCPVULN-2026-0001.json"]

    sums_text = sums_path.read_text(encoding="utf-8")
    digest = hashlib.sha256(all_zip_path.read_bytes()).hexdigest()
    assert f"{digest}  all.zip" in sums_text
    assert data_fetcher.verify_sha256sums(all_zip_path, sums_path)

    # --no-compat-alias equivalent omits both compat aliases
    dist_no_compat = tmp_path / "dist_no_compat"
    artifacts_no_compat = mod.package_osv_feed(
        out_osv, dist_no_compat, compat_alias=False
    )
    assert "compat_zip" not in artifacts_no_compat
    assert "all_zip" not in artifacts_no_compat
    assert not (dist_no_compat / "all.zip").exists()
    assert not (dist_no_compat / "mcp-vulnerabilities-osv.zip").exists()


def test_osv_v160_affected_accepts_ranges_or_versions() -> None:
    """affected[] entries are valid with non-empty ranges[] OR versions[]."""
    mod = _load_script(PACKAGE_OSV_SCRIPT, "package_osv_feed")

    # versions[]-only is valid
    versions_only = _sample_osv_record("GHSA-0000-0000-0001")
    del versions_only["affected"][0]["ranges"]
    versions_only["affected"][0]["versions"] = ["0.0.1", "0.0.2"]
    ok, errors = mod.validate_osv_v160_record(versions_only)
    assert ok, f"Expected versions[]-only record to be valid, got: {errors}"

    # ranges[]-only is valid
    ranges_only = _sample_osv_record("GHSA-0000-0000-0002")
    ranges_only["affected"][0].pop("versions", None)
    ok, errors = mod.validate_osv_v160_record(ranges_only)
    assert ok, f"Expected ranges[]-only record to be valid, got: {errors}"

    # neither ranges nor versions (or both empty) is rejected
    missing_both = _sample_osv_record("GHSA-0000-0000-0003")
    del missing_both["affected"][0]["ranges"]
    ok, errors = mod.validate_osv_v160_record(missing_both)
    assert not ok and any("ranges" in e and "versions" in e for e in errors)

    empty_both = _sample_osv_record("GHSA-0000-0000-0004")
    empty_both["affected"][0]["ranges"] = []
    empty_both["affected"][0]["versions"] = []
    ok, errors = mod.validate_osv_v160_record(empty_both)
    assert not ok
    assert any("ranges" in e for e in errors)
    assert any("versions" in e for e in errors)

    # malformed versions is rejected (alone and alongside valid ranges)
    for bad_versions in ("0.0.1", [123], [""], ["0.0.1", "   "], None):
        rec = _sample_osv_record("GHSA-0000-0000-0005")
        del rec["affected"][0]["ranges"]
        rec["affected"][0]["versions"] = bad_versions
        ok, errors = mod.validate_osv_v160_record(rec)
        assert not ok and any("versions" in e for e in errors)

        rec_with_ranges = _sample_osv_record("GHSA-0000-0000-0006")
        rec_with_ranges["affected"][0]["versions"] = bad_versions
        ok, errors = mod.validate_osv_v160_record(rec_with_ranges)
        assert not ok and any("versions" in e for e in errors)

    # malformed ranges alongside valid versions is still rejected
    for bad_ranges in (
        "not-a-list",
        None,
        [{"type": "INVALID", "events": [{"introduced": "0"}]}],
    ):
        rec = _sample_osv_record("GHSA-0000-0000-0007")
        rec["affected"][0]["ranges"] = bad_ranges
        rec["affected"][0]["versions"] = ["0.0.1"]
        ok, errors = mod.validate_osv_v160_record(rec)
        assert not ok and any("ranges" in e for e in errors)
