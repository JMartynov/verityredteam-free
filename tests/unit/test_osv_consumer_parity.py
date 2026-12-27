"""Offline OSV.dev consumer parity tests for packaged OSV v1.6.0 feeds.

Covers M75 (TASK-132-FREE): checksum/schema validation of ``osv-records.zip``
and ``mcp-vulnerabilities-osv.zip`` plus lookup parity against
``VulnerabilityIndex.load_from_osv_archive`` with zero network access.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from verity.data_fetcher import load_osv_archive_offline, verify_sha256sums
from verity.lookup.index import VulnerabilityIndex

REPO_ROOT = Path(__file__).resolve().parents[2]
VULN_ID = "MCP-2026-0001"
VULN_ALIAS = "CVE-2026-99991"
VULN_PACKAGE = "demo-vuln-mcp"
VULN_PURL = "pkg:pypi/demo-vuln-mcp"
BENIGN_PACKAGE = "demo-benign-mcp"
BENIGN_PURL = "pkg:pypi/demo-benign-mcp"


def _package_osv_feed() -> Any:
    """Import ``scripts.package_osv_feed`` with the repository root importable."""
    repo_root = str(REPO_ROOT)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    return importlib.import_module("scripts.package_osv_feed")


def _osv_record(
    vuln_id: str = VULN_ID,
    package_name: str = VULN_PACKAGE,
    purl: str = VULN_PURL,
) -> dict[str, Any]:
    """Return a deterministic OSV v1.6.0 advisory record for consumer tests."""
    return {
        "schema_version": "1.6.0",
        "id": vuln_id,
        "summary": f"Prompt injection in {package_name}",
        "details": "Deterministic advisory fixture for offline OSV consumer parity.",
        "published": "2026-01-15T00:00:00Z",
        "modified": "2026-01-16T00:00:00Z",
        "aliases": [VULN_ALIAS],
        "related": [f"GHSA-{vuln_id.lower()}"],
        "references": [
            {
                "type": "ADVISORY",
                "url": f"https://example.invalid/advisories/{vuln_id}",
            },
            {
                "type": "FIX",
                "url": f"https://example.invalid/fixes/{vuln_id}",
            },
        ],
        "affected": [
            {
                "package": {
                    "ecosystem": "PyPI",
                    "name": package_name,
                    "purl": purl,
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "1.2.0"}],
                    }
                ],
                "versions": ["0.9.0", "1.0.0", "1.1.0"],
                "database_specific": {
                    "vulnerable_tools": ["execute_command"],
                    "cwe_ids": ["CWE-78"],
                },
            }
        ],
    }


def test_osv_archive_consumer_schema_and_checksum(tmp_path: Path) -> None:
    """AC-75.1: packaged archives pass checksum, OSV v1.6.0 schema, offline load."""
    pkg = _package_osv_feed()
    records = {
        VULN_ID: _osv_record(),
        "MCP-2026-0002": _osv_record(
            vuln_id="MCP-2026-0002",
            package_name="demo-second-mcp",
            purl="pkg:pypi/demo-second-mcp",
        ),
    }
    records_dir = tmp_path / "osv-records"
    dist_dir = tmp_path / "dist"

    written = pkg.export_osv_records(records, records_dir)
    assert [path.name for path in written] == [
        f"{VULN_ID}.json",
        "MCP-2026-0002.json",
    ]

    artifacts = pkg.package_osv_feed(records_dir, dist_dir, compat_alias=True)
    zip_path = artifacts["zip"]
    compat_path = artifacts["compat_zip"]
    sums_path = artifacts["sha256sums"]
    assert zip_path.name == "osv-records.zip"
    assert compat_path.name == "mcp-vulnerabilities-osv.zip"
    assert sums_path.name == "SHA256SUMS"
    assert zip_path.read_bytes() == compat_path.read_bytes()
    assert verify_sha256sums(zip_path, sums_path) is True
    assert verify_sha256sums(compat_path, sums_path) is True

    for archive in (zip_path, compat_path):
        payload = load_osv_archive_offline(archive, sums_path)
        vulnerabilities = payload["vulnerabilities"]
        assert set(vulnerabilities) == {VULN_ID, "MCP-2026-0002"}
        for vuln_id, record in vulnerabilities.items():
            ok, errors = pkg.validate_osv_v160_record(record)
            assert ok, f"{vuln_id}: {errors}"
            assert record["schema_version"] == "1.6.0"
            for affected in record["affected"]:
                assert affected["package"]["purl"].startswith("pkg:")
                assert affected["ranges"]
                for range_entry in affected["ranges"]:
                    assert range_entry["type"] in pkg.ALLOWED_RANGE_TYPES
                    assert range_entry["events"]

    # Negative control 1: malformed records are rejected before packaging.
    missing_schema = _osv_record()
    del missing_schema["schema_version"]
    ok, errors = pkg.validate_osv_v160_record(missing_schema)
    assert ok is False
    assert any("schema_version" in error for error in errors)
    with pytest.raises(ValueError, match="Invalid OSV record"):
        pkg.export_osv_records({VULN_ID: missing_schema}, tmp_path / "bad-schema")

    bad_purl = _osv_record()
    bad_purl["affected"][0]["package"]["purl"] = "not-a-purl"
    ok, errors = pkg.validate_osv_v160_record(bad_purl)
    assert ok is False
    assert errors
    with pytest.raises(ValueError, match="Invalid OSV record"):
        pkg.export_osv_records({VULN_ID: bad_purl}, tmp_path / "bad-purl")

    empty_ranges = _osv_record()
    empty_ranges["affected"][0]["ranges"] = []
    ok, errors = pkg.validate_osv_v160_record(empty_ranges)
    assert ok is False
    assert errors
    with pytest.raises(ValueError, match="Invalid OSV record"):
        pkg.export_osv_records({VULN_ID: empty_ranges}, tmp_path / "bad-ranges")

    # Negative control 2: tampered archive fails checksum verification.
    tampered_dir = tmp_path / "tampered"
    tampered_dir.mkdir()
    tampered_zip = tampered_dir / "osv-records.zip"
    raw = bytearray(zip_path.read_bytes())
    raw[-1] ^= 0xFF
    tampered_zip.write_bytes(bytes(raw))
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_sha256sums(tampered_zip, sums_path)
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        load_osv_archive_offline(tampered_zip, sums_path)

    # Negative control 3: non-object JSON fails offline archive schema load.
    malformed_dir = tmp_path / "malformed-archive"
    malformed_dir.mkdir()
    malformed_zip = malformed_dir / "osv-records.zip"
    with zipfile.ZipFile(
        malformed_zip, "w", compression=zipfile.ZIP_DEFLATED
    ) as bundle:
        bundle.writestr(f"{VULN_ID}.json", json.dumps(["not", "a", "record"]))
    digest = hashlib.sha256(malformed_zip.read_bytes()).hexdigest()
    malformed_sums = malformed_dir / "SHA256SUMS"
    malformed_sums.write_text(f"{digest}  osv-records.zip\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not a JSON object"):
        load_osv_archive_offline(malformed_zip, malformed_sums)


def test_osv_consumer_matches_vulnerability_index(tmp_path: Path) -> None:
    """AC-75.2: packaged OSV archives match VulnerabilityIndex lookup verdicts."""
    pkg = _package_osv_feed()
    records_dir = tmp_path / "osv-records"
    dist_dir = tmp_path / "dist"
    pkg.export_osv_records({VULN_ID: _osv_record()}, records_dir)
    artifacts = pkg.package_osv_feed(records_dir, dist_dir, compat_alias=True)
    sums_path = artifacts["sha256sums"]

    indexes: list[VulnerabilityIndex] = []
    for archive in (artifacts["zip"], artifacts["compat_zip"]):
        index = VulnerabilityIndex()
        loaded = index.load_from_osv_archive(archive, sums_path)
        assert loaded == 1
        indexes.append(index)

    try:
        assert indexes[0].total_vulnerabilities == 1
        assert indexes[0].total_vulnerabilities == indexes[1].total_vulnerabilities

        for index in indexes:
            assert [v.id for v in index.get_by_purl(VULN_PURL)] == [VULN_ID]
            assert [
                v.id for v in index.get_by_package_name(VULN_PACKAGE)
            ] == [VULN_ID]
            assert [
                v.id for v in index.get_by_id_or_alias(VULN_ALIAS)
            ] == [VULN_ID]
            assert index.get_by_purl(BENIGN_PURL) == []
            assert index.get_by_package_name(BENIGN_PACKAGE) == []
    finally:
        for index in indexes:
            index.close()


def test_osv_archive_missing_checksum_entry_fails(tmp_path: Path) -> None:
    """AC-75.3: archives without a matching SHA256SUMS entry fail verification."""
    pkg = _package_osv_feed()
    records_dir = tmp_path / "osv-records"
    dist_dir = tmp_path / "dist"
    pkg.export_osv_records({VULN_ID: _osv_record()}, records_dir)
    artifacts = pkg.package_osv_feed(records_dir, dist_dir, compat_alias=True)

    sums_path = tmp_path / "missing-sums" / "SHA256SUMS"
    sums_path.parent.mkdir()
    sums_path.write_text(
        f"{'0' * 64}  some-other-archive.zip\n", encoding="utf-8"
    )

    with pytest.raises(ValueError):
        verify_sha256sums(artifacts["zip"], sums_path)
    with pytest.raises(ValueError):
        load_osv_archive_offline(artifacts["zip"], sums_path)


def test_osv_archive_rejects_unsafe_member_paths(tmp_path: Path) -> None:
    """AC-75.4: zip members escaping the extraction root are rejected."""
    malicious_dir = tmp_path / "unsafe"
    malicious_dir.mkdir()
    malicious_zip = malicious_dir / "osv-records.zip"
    with zipfile.ZipFile(
        malicious_zip, "w", compression=zipfile.ZIP_DEFLATED
    ) as bundle:
        bundle.writestr(f"{VULN_ID}.json", json.dumps(_osv_record()))
        bundle.writestr(
            "../evil.json", json.dumps(_osv_record("MCP-2026-9999"))
        )
        bundle.writestr(
            "/abs/evil.json", json.dumps(_osv_record("MCP-2026-9998"))
        )
    digest = hashlib.sha256(malicious_zip.read_bytes()).hexdigest()
    sums_path = malicious_dir / "SHA256SUMS"
    sums_path.write_text(f"{digest}  osv-records.zip\n", encoding="utf-8")

    with pytest.raises(ValueError):
        load_osv_archive_offline(malicious_zip, sums_path)
