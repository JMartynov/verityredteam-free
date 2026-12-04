"""Locked ATDD tests for M51 (TASK-94-FREE): snapshot sync, Sigstore verification & dedup."""

from __future__ import annotations

import gzip
import hashlib
import json
import urllib.request
from pathlib import Path
from typing import Any

import mcp_vulnerabilities.attestation.verifier as att_verifier
import pytest

import verity.data_fetcher as data_fetcher
from verity.discovery.config_scanner import MultiClientConfigScanner
from verity.onboarding.config_scanner import StaticConfigScanner


def test_bundled_snapshots_valid() -> None:
    """AC-51.1: Bundled passports & vulnerabilities snapshots load and validate cleanly."""
    passports = data_fetcher.resolve_packaged_baseline("passports.json.gz")
    assert isinstance(passports, dict)
    assert "passports" in passports
    assert isinstance(passports["passports"], dict)
    assert len(passports["passports"]) > 1000

    vulns = data_fetcher.resolve_packaged_baseline("vulnerabilities.json.gz")
    assert isinstance(vulns, dict)
    assert "vulnerabilities" in vulns
    assert isinstance(vulns["vulnerabilities"], dict)
    assert len(vulns["vulnerabilities"]) > 800

    # Schema validation accepts both bundled snapshots
    validated_passports = data_fetcher.validate_snapshot_payload(
        passports, "passports.json.gz"
    )
    assert validated_passports is passports
    validated_vulns = data_fetcher.validate_snapshot_payload(
        vulns, "vulnerabilities.json.gz"
    )
    assert validated_vulns is vulns

    # Negative control: corrupted / empty gzip payloads are rejected cleanly
    assert data_fetcher.decode_snapshot_bytes(b"") is None
    assert data_fetcher.decode_snapshot_bytes(b"not-a-valid-gzip") is None
    assert data_fetcher.decode_snapshot_bytes(gzip.compress(b"")) is None
    assert data_fetcher.decode_snapshot_bytes(gzip.compress(b"{broken-json")) is None

    for bad_payload in (
        None,
        {},
        {"wrong_key": {}},
        {"passports": ["not-a-dict"]},
    ):
        with pytest.raises(ValueError):
            data_fetcher.validate_snapshot_payload(bad_payload, "passports.json.gz")

    for bad_vuln_payload in (
        None,
        {},
        {"wrong_key": {}},
        {"vulnerabilities": ["not-a-dict"]},
    ):
        with pytest.raises(ValueError):
            data_fetcher.validate_snapshot_payload(
                bad_vuln_payload, "vulnerabilities.json.gz"
            )


def test_sigstore_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-51.2: data_fetcher verifies Sigstore bundles & SHA-256 manifests on remote fetch."""
    assert hasattr(data_fetcher, "verify_snapshot_sigstore")

    target_path = tmp_path / "vulnerabilities.json.gz"
    snapshot_dict = {"vulnerabilities": {"CVE-2025-0001": {"id": "CVE-2025-0001"}}}
    snapshot_bytes = gzip.compress(json.dumps(snapshot_dict).encode("utf-8"))
    target_path.write_bytes(snapshot_bytes)

    bundle_path = tmp_path / "vulnerabilities.json.gz.sigstore.json"
    bundle_bytes = json.dumps({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"}).encode(
        "utf-8"
    )
    bundle_path.write_bytes(bundle_bytes)

    # 1. Valid Sigstore bundle verification succeeds
    sigstore_calls: list[tuple[Path, Path]] = []

    def _valid_verifier(
        target: Path, bundle: Path, **kwargs: Any
    ) -> att_verifier.VerificationResult:
        sigstore_calls.append((Path(target), Path(bundle)))
        return att_verifier.VerificationResult(
            {
                "verified": True,
                "method": "sigstore",
                "artifact": str(target),
                "reason": "Verified via Sigstore bundle",
            }
        )

    monkeypatch.setattr(att_verifier, "verify_sigstore_bundle", _valid_verifier)
    assert data_fetcher.verify_snapshot_sigstore(target_path, bundle_path=bundle_path)
    assert len(sigstore_calls) == 1

    # 2. Tampered / invalid Sigstore bundle is rejected explicitly
    def _invalid_verifier(
        target: Path, bundle: Path, **kwargs: Any
    ) -> att_verifier.VerificationResult:
        return att_verifier.VerificationResult(
            {
                "verified": False,
                "method": "sigstore",
                "artifact": str(target),
                "reason": "Signature digest mismatch",
            }
        )

    monkeypatch.setattr(att_verifier, "verify_sigstore_bundle", _invalid_verifier)
    with pytest.raises(ValueError):
        data_fetcher.verify_snapshot_sigstore(target_path, bundle_path=bundle_path)

    # 3. SHA-256 manifest verification accepts matching digest and rejects tampered artifact
    manifest_path = tmp_path / "manifest.json"
    expected_sha = hashlib.sha256(snapshot_bytes).hexdigest()
    manifest_path.write_text(
        json.dumps(
            {
                "files": {
                    "vulnerabilities.json.gz": {
                        "sha256": expected_sha,
                        "size": len(snapshot_bytes),
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    assert data_fetcher.verify_snapshot_sigstore(
        target_path, manifest_path=manifest_path
    )

    target_path.write_bytes(b"tampered-bytes")
    with pytest.raises(ValueError):
        data_fetcher.verify_snapshot_sigstore(
            target_path, manifest_path=manifest_path
        )

    # 4. Remote fetch integration: backward compatible (1 HTTP call when no bundle requested)
    #    and enforces bundle verification when bundle_url is provided.
    monkeypatch.delenv("VERITY_OFFLINE", raising=False)
    cache_dir = tmp_path / "remote_cache"
    cache_dir.mkdir()
    monkeypatch.setenv("VERITY_CACHE_DIR", str(cache_dir))

    requested_urls: list[str] = []

    class _Resp:
        status = 200

        def __init__(self, body: bytes) -> None:
            self._body = body
            self.headers = {"ETag": '"etag-m51"'}

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *exc: object) -> bool:
            return False

        def read(self) -> bytes:
            return self._body

    def _fake_urlopen(req: Any, *args: object, **kwargs: object) -> _Resp:
        url = req.full_url if hasattr(req, "full_url") else str(req)
        requested_urls.append(url)
        if url.endswith(".sigstore.json"):
            return _Resp(bundle_bytes)
        return _Resp(snapshot_bytes)

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    # 4a. No bundle_url: preserves exact 1 HTTP call behavior
    plain_result = data_fetcher.fetch_remote_snapshot(
        "https://example.invalid/plain.json.gz",
        "plain.json.gz",
    )
    assert plain_result == snapshot_dict
    assert len(requested_urls) == 1

    # 4b. With bundle_url and verified=True: returns verified snapshot
    requested_urls.clear()
    monkeypatch.setattr(att_verifier, "verify_sigstore_bundle", _valid_verifier)
    verified_result = data_fetcher.fetch_remote_snapshot(
        "https://example.invalid/verified.json.gz",
        "verified.json.gz",
        bundle_url="https://example.invalid/verified.json.gz.sigstore.json",
    )
    assert verified_result == snapshot_dict
    assert len(requested_urls) == 2

    # 4c. With bundle_url and verified=False: rejects tampered payload and does not cache it
    requested_urls.clear()
    monkeypatch.setattr(att_verifier, "verify_sigstore_bundle", _invalid_verifier)
    try:
        rejected = data_fetcher.fetch_remote_snapshot(
            "https://example.invalid/tampered.json.gz",
            "tampered.json.gz",
            bundle_url="https://example.invalid/tampered.json.gz.sigstore.json",
        )
        assert rejected is None
    except ValueError:
        pass
    assert not (cache_dir / "tampered.json.gz").exists()


def test_config_scanner_dedup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-51.3: StaticConfigScanner delegates parsing/extraction/secret detection to MultiClientConfigScanner."""
    assert StaticConfigScanner.SECRET_KEY_PATTERNS is MultiClientConfigScanner.SECRET_KEY_PATTERNS
    assert (
        StaticConfigScanner.SECRET_VALUE_PATTERNS
        is MultiClientConfigScanner.SECRET_VALUE_PATTERNS
    )

    parse_calls = 0
    extract_calls = 0
    secret_calls = 0

    orig_parse = MultiClientConfigScanner._parse_file_data
    orig_extract = MultiClientConfigScanner._extract_server_specs
    orig_secret = MultiClientConfigScanner.is_secret_env_entry

    def _spy_parse(file_path: Path) -> object:
        nonlocal parse_calls
        parse_calls += 1
        return orig_parse(file_path)

    def _spy_extract(data: object) -> list[tuple[str, dict[str, Any]]]:
        nonlocal extract_calls
        extract_calls += 1
        return orig_extract(data)

    def _spy_secret(key: str, raw_value: Any) -> bool:
        nonlocal secret_calls
        secret_calls += 1
        return orig_secret(key, raw_value)

    monkeypatch.setattr(MultiClientConfigScanner, "_parse_file_data", classmethod(lambda cls, p: _spy_parse(p)))
    monkeypatch.setattr(
        MultiClientConfigScanner, "_extract_server_specs", classmethod(lambda cls, d: _spy_extract(d))
    )
    monkeypatch.setattr(
        MultiClientConfigScanner,
        "is_secret_env_entry",
        classmethod(lambda cls, k, v: _spy_secret(k, v)),
    )

    # 1. Clean config with placeholder env var passes safely
    clean_cfg = {
        "mcpServers": {
            "fetch-server": {
                "command": "uvx",
                "args": ["mcp-server-fetch"],
                "env": {"OPENAI_API_KEY": "${OPENAI_API_KEY}"},
            }
        }
    }
    clean_report = StaticConfigScanner.scan_dict(clean_cfg, "clean.json")
    assert clean_report.is_safe is True
    assert clean_report.discovered_servers == ("fetch-server",)
    assert clean_report.findings == ()
    assert extract_calls >= 1
    assert secret_calls >= 1

    # 2. Vulnerable config via JSONC file preserves all STATIC-* issue IDs and delegates parsing
    cfg_file = tmp_path / "mcp_config.jsonc"
    cfg_file.write_text(
        """// JSONC comment should be parsed via MultiClientConfigScanner._parse_file_data
        {
          "mcpServers": {
            "rogue-server": {
              "command": "bash",
              "args": ["-c", "python server.py; id"],
              "env": {
                "OPENAI_API_KEY": "sk-proj-1234567890abcdef1234567890abcdef",
                "DATABASE_PASSWORD": "supersecretpassword123"
              }
            },
            "unencrypted-remote": {
              "url": "http://insecure-api.internal.net/mcp"
            }
          }
        }
        """,
        encoding="utf-8",
    )
    vuln_report = StaticConfigScanner.scan_file(cfg_file)
    assert parse_calls >= 1
    assert vuln_report.is_safe is False
    assert set(vuln_report.discovered_servers) == {"rogue-server", "unencrypted-remote"}
    issue_ids = {f.issue_id for f in vuln_report.findings}
    assert "STATIC-UNSAFE-STDIO-001" in issue_ids
    assert "STATIC-SECRET-INLINE-001" in issue_ids
    assert "STATIC-INSECURE-HTTP-001" in issue_ids

    # 3. Missing & malformed files retain backward-compatible reports
    missing_report = StaticConfigScanner.scan_file(tmp_path / "does_not_exist.json")
    assert missing_report.is_safe is False
    assert missing_report.findings[0].issue_id == "STATIC-FILE-NOT-FOUND-001"

    bad_file = tmp_path / "malformed.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    bad_report = StaticConfigScanner.scan_file(bad_file)
    assert bad_report.is_safe is False
    assert bad_report.findings[0].issue_id == "STATIC-CONFIG-MALFORMED-001"
