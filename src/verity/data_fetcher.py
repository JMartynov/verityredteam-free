"""Data fetcher and snapshot cache manager for public MCP knowledge base and advisory datasets."""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import json
import logging
import os
import ssl
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

logger = logging.getLogger("verity.data_fetcher")

# Public repository endpoints
PUBLIC_PASSPORTS_URL = (
    "https://raw.githubusercontent.com/JMartynov/mcp-fingerprints/main/passports.json.gz"
)
PUBLIC_VULNERABILITIES_URL = (
    "https://raw.githubusercontent.com/JMartynov/mcp-vulnerabilities/main/vulnerabilities.json.gz"
)

DEFAULT_TTL_SECONDS = 86400.0

_SHA256_HEX_LENGTH = 64

_OFFLINE_VALUES = ("1", "true", "yes")

_PACKAGE_BY_SNAPSHOT = {
    "passports.json.gz": "mcp_fingerprints",
    "vulnerabilities.json.gz": "mcp_vulnerabilities",
}


def _is_offline() -> bool:
    """Return True when VERITY_OFFLINE is enabled."""
    return os.environ.get("VERITY_OFFLINE", "").strip().lower() in _OFFLINE_VALUES


def decode_snapshot_bytes(payload: bytes) -> dict[str, Any] | None:
    """Decode a gzip-compressed or plain JSON snapshot payload."""
    try:
        return json.loads(gzip.decompress(payload).decode("utf-8"))
    except Exception:
        try:
            return json.loads(payload.decode("utf-8"))
        except Exception:
            return None


def validate_snapshot_payload(
    payload: dict[str, Any] | None, snapshot_name: str
) -> dict[str, Any]:
    """Validate a snapshot payload against the expected top-level schema."""
    if not isinstance(payload, dict):
        raise ValueError(f"Snapshot payload for {snapshot_name} is not a JSON object")

    name = Path(snapshot_name).name.lower()
    if name.startswith("passports"):
        expected_key = "passports"
    elif name.startswith("vulnerabilities"):
        expected_key = "vulnerabilities"
    else:
        return payload

    section = payload.get(expected_key)
    if not isinstance(section, dict) or not section:
        raise ValueError(
            f"Snapshot {snapshot_name} is missing a non-empty '{expected_key}' mapping"
        )
    return payload


def normalize_osv_aliases_related(record: dict[str, Any]) -> dict[str, Any]:
    """Keep identical IDs in ``aliases`` and adjacent refs in ``related``.

    The record's own ``id`` never appears in either list, and no identifier may
    appear in both: anything shared is treated as an identical alias. Sigstore
    Rekor metadata (and every other field) is preserved untouched.
    """
    if not isinstance(record, dict):
        raise ValueError("OSV record must be a JSON object")

    def _dedupe(items: Any) -> list[str]:
        result: list[str] = []
        if not isinstance(items, list):
            return result
        for item in items:
            if isinstance(item, str) and item not in result:
                result.append(item)
        return result

    normalized = dict(record)
    aliases_present = "aliases" in normalized
    aliases = _dedupe(normalized.get("aliases"))
    related_raw = _dedupe(normalized.get("related"))

    record_id = normalized.get("id")
    alias_set = set(aliases)
    related = [
        item for item in related_raw if item != record_id and item not in alias_set
    ]

    if aliases_present or aliases:
        normalized["aliases"] = aliases
    if "related" in normalized or related:
        normalized["related"] = related
    return normalized


def _verification_outcome(result: Any) -> tuple[bool, str]:
    getter = getattr(result, "get", None)
    if callable(getter):
        try:
            verified = getter("verified")
            if verified is not None:
                return bool(verified), str(getter("reason") or "")
        except Exception:
            pass
    for candidate in (
        result if isinstance(result, dict) else None,
        getattr(result, "data", None),
    ):
        if isinstance(candidate, dict):
            return bool(candidate.get("verified")), str(candidate.get("reason") or "")
    try:
        converted = dict(result)
    except Exception:
        converted = None
    if isinstance(converted, dict):
        return bool(converted.get("verified")), str(converted.get("reason") or "")
    verified_attr = getattr(result, "verified", None)
    if verified_attr is not None:
        return bool(verified_attr), str(getattr(result, "reason", "") or "")
    return bool(result), ""


def verify_snapshot_sigstore(
    target_path: Path | str,
    bundle_path: Path | str | None = None,
    manifest_path: Path | str | None = None,
    expected_identity: str | None = None,
    expected_issuer: str | None = None,
    offline: bool = False,
) -> bool:
    """Verify a downloaded snapshot via a Sigstore bundle or a SHA-256 manifest."""
    target = Path(target_path)
    if not target.is_file():
        raise ValueError(f"Snapshot artifact not found: {target}")

    if bundle_path is not None:
        bundle = Path(bundle_path)
        if not bundle.is_file():
            raise ValueError(f"Sigstore bundle not found: {bundle}")
        import mcp_vulnerabilities.attestation.verifier as att_verifier

        kwargs: dict[str, Any] = {"offline": offline}
        if expected_identity is not None:
            kwargs["expected_identity"] = expected_identity
        if expected_issuer is not None:
            kwargs["expected_issuer"] = expected_issuer
        result = att_verifier.verify_sigstore_bundle(target, bundle, **kwargs)
        verified, reason = _verification_outcome(result)
        if not verified:
            raise ValueError(
                f"Sigstore verification failed for {target}: "
                f"{reason or 'unknown reason'}"
            )
        return True

    if manifest_path is not None:
        manifest_file = Path(manifest_path)
        if not manifest_file.is_file():
            raise ValueError(f"Manifest file not found: {manifest_file}")
        try:
            manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(
                f"Invalid manifest file {manifest_file}: {exc}"
            ) from exc
        files = manifest.get("files") if isinstance(manifest, dict) else None
        if not isinstance(files, dict):
            raise ValueError(
                f"Manifest {manifest_file} does not contain a 'files' mapping"
            )
        entry = files.get(target.name)
        if not isinstance(entry, dict):
            raise ValueError(f"Manifest {manifest_file} has no entry for {target.name}")
        content = target.read_bytes()
        expected_sha = str(entry.get("sha256", "")).strip().lower()
        actual_sha = hashlib.sha256(content).hexdigest()
        if not expected_sha or actual_sha != expected_sha:
            raise ValueError(
                f"SHA-256 mismatch for {target.name}: "
                f"expected {expected_sha}, got {actual_sha}"
            )
        expected_size = entry.get("size")
        if expected_size is not None and int(expected_size) != len(content):
            raise ValueError(
                f"Size mismatch for {target.name}: "
                f"expected {expected_size}, got {len(content)}"
            )
        return True

    raise ValueError("Either bundle_path or manifest_path must be provided")


def verify_sha256sums(
    archive_path: Path | str,
    sha256sums_path: Path | str,
) -> bool:
    """Verify a release archive against its ``SHA256SUMS`` entry.

    Raises:
        ValueError: if the archive, sums file, entry, or digest is missing or
            the computed SHA-256 does not match the recorded value.
    """
    archive = Path(archive_path)
    sums_file = Path(sha256sums_path)
    if not archive.is_file():
        raise ValueError(f"Archive not found: {archive}")
    if not sums_file.is_file():
        raise ValueError(f"SHA256SUMS file not found: {sums_file}")

    entries: dict[str, str] = {}
    for line in sums_file.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 2:
            raise ValueError(f"Malformed SHA256SUMS line: {stripped!r}")
        digest = parts[0].strip().lower()
        if len(digest) != _SHA256_HEX_LENGTH or any(
            ch not in "0123456789abcdef" for ch in digest
        ):
            raise ValueError(f"Malformed SHA-256 digest: {parts[0]!r}")
        entries[parts[-1].lstrip("*")] = digest

    expected = entries.get(archive.name)
    if expected is None:
        raise ValueError(f"SHA256SUMS has no entry for {archive.name}")
    actual = hashlib.sha256(archive.read_bytes()).hexdigest()
    if actual != expected:
        raise ValueError(
            f"SHA-256 mismatch for {archive.name}: expected {expected}, got {actual}"
        )
    return True


def _validate_archive_member_paths(names: list[str]) -> None:
    """Raise if any archive member escapes the extraction root."""
    for name in names:
        normalized = name.replace("\\", "/")
        if not normalized or normalized.startswith("/"):
            raise ValueError(f"Unsafe archive member path: {name!r}")
        if ".." in normalized.split("/"):
            raise ValueError(f"Unsafe archive member path: {name!r}")


def load_osv_archive_offline(
    archive_path: Path | str,
    sha256sums_path: Path | str | None = None,
) -> dict[str, Any]:
    """Verify and load a zipped OSV v1.6.0 feed without network access."""
    archive = Path(archive_path)
    sums_file = (
        Path(sha256sums_path)
        if sha256sums_path is not None
        else archive.parent / "SHA256SUMS"
    )
    verify_sha256sums(archive, sums_file)

    records: dict[str, Any] = {}
    with zipfile.ZipFile(archive, "r") as bundle:
        namelist = bundle.namelist()
        _validate_archive_member_paths(namelist)
        for name in sorted(namelist):
            if not name.endswith(".json"):
                continue
            data = json.loads(bundle.read(name).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError(f"OSV archive entry {name} is not a JSON object")
            vuln_id = data.get("id") or Path(name).stem
            records[str(vuln_id)] = data
    return {"vulnerabilities": records}


def _fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(
        url, headers={"User-Agent": "VerityRedTeam-SnapshotFetcher/1.0"}
    )
    with urllib.request.urlopen(
        req, context=_create_ssl_context(), timeout=15.0
    ) as resp:
        return resp.read()


def _verify_downloaded_snapshot(
    content: bytes,
    cached_filename: str,
    bundle_bytes: bytes | None,
    manifest_bytes: bytes | None,
    expected_identity: str | None,
    expected_issuer: str | None,
    offline: bool,
) -> None:
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_root = Path(tmp_dir)
        target = tmp_root / cached_filename
        target.write_bytes(content)
        if bundle_bytes is not None:
            bundle = tmp_root / f"{cached_filename}.sigstore.json"
            bundle.write_bytes(bundle_bytes)
            verify_snapshot_sigstore(
                target,
                bundle_path=bundle,
                expected_identity=expected_identity,
                expected_issuer=expected_issuer,
                offline=offline,
            )
        elif manifest_bytes is not None:
            manifest = tmp_root / "manifest.json"
            manifest.write_bytes(manifest_bytes)
            verify_snapshot_sigstore(target, manifest_path=manifest)
        else:
            raise ValueError("No verification artifact available")


def resolve_cached_snapshot(cached_filename: str) -> Path | None:
    """Return an existing on-disk cache path for the given snapshot name."""
    try:
        cache_path = _get_cache_dir() / cached_filename
    except Exception:
        return None
    return cache_path if cache_path.is_file() else None


def resolve_packaged_baseline(cached_filename: str) -> dict[str, Any] | None:
    """Load a snapshot bundled inside an installed knowledge-base package, if any."""
    package_name = _PACKAGE_BY_SNAPSHOT.get(cached_filename)
    if not package_name:
        return None
    import importlib.resources as resources

    for pkg in (package_name, "verity.data"):
        try:
            root = resources.files(pkg)
        except Exception:
            continue
        for candidate in (
            root.joinpath(cached_filename),
            root.joinpath("data", cached_filename),
        ):
            try:
                if not candidate.is_file():
                    continue
                data = decode_snapshot_bytes(candidate.read_bytes())
                if isinstance(data, dict):
                    logger.info(
                        "Loaded packaged baseline %s from %s", cached_filename, pkg
                    )
                    return data
            except Exception:
                continue
    return None


def _offline_snapshot(cached_filename: str) -> dict[str, Any] | None:
    """Resolve a snapshot from local cache or packaged baseline without network."""
    cached = resolve_cached_snapshot(cached_filename)
    if cached is not None:
        try:
            data = decode_snapshot_bytes(cached.read_bytes())
        except Exception as exc:
            data = None
            logger.warning("Corrupted local snapshot cache %s: %s", cached, exc)
        if isinstance(data, dict):
            return data
        logger.warning("Ignoring unreadable local snapshot cache %s", cached)

    packaged = resolve_packaged_baseline(cached_filename)
    if packaged is not None:
        return packaged

    logger.warning(
        "Offline mode: no cached or packaged baseline for %s; "
        "skipping network fetch.",
        cached_filename,
    )
    return None


def _get_cache_dir() -> Path:
    """Return cache directory for verity datasets with write-permission verification."""
    env_dir = os.environ.get("VERITY_CACHE_DIR")
    candidate_paths: list[Path] = []
    if env_dir:
        candidate_paths.append(Path(env_dir))

    xdg_cache = os.environ.get("XDG_CACHE_HOME")
    if xdg_cache:
        candidate_paths.append(Path(xdg_cache) / "verity")

    candidate_paths.append(Path.home() / ".cache" / "verity")
    candidate_paths.append(Path(tempfile.gettempdir()) / "verity_cache")

    for p in candidate_paths:
        try:
            p.mkdir(parents=True, exist_ok=True)
            test_file = p / f".write_test_{os.getpid()}"
            test_file.write_text("ok", encoding="utf-8")
            test_file.unlink(missing_ok=True)
            return p
        except Exception:
            continue

    fallback = Path(tempfile.gettempdir()) / "verity_cache"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def _create_ssl_context() -> ssl.SSLContext:
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        logger.debug("certifi unavailable; using OS trust store for TLS verification")
    return ssl.create_default_context()


def fetch_remote_snapshot(
    url: str,
    cached_filename: str,
    max_age_seconds: float = DEFAULT_TTL_SECONDS,
    force_refresh: bool = False,
    *,
    bundle_url: str | None = None,
    manifest_url: str | None = None,
    expected_identity: str | None = None,
    expected_issuer: str | None = None,
    offline: bool = False,
) -> dict[str, Any] | None:
    """Fetch a compressed JSON snapshot from a remote URL with disk caching."""
    cache_dir = _get_cache_dir()
    cache_path = cache_dir / cached_filename
    etag_path = cache_dir / f"{cached_filename}.etag"

    if offline or _is_offline():
        return _offline_snapshot(cached_filename)

    requires_verification = bool(bundle_url or manifest_url)

    # Check local cache validity
    if not requires_verification and not force_refresh and cache_path.is_file():
        mtime = cache_path.stat().st_mtime
        if (time.time() - mtime) < max_age_seconds:
            try:
                with gzip.open(cache_path, "rt", encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.warning("Corrupted local snapshot cache %s: %s", cache_path, e)

    # Perform conditional HTTP GET
    headers = {"User-Agent": "VerityRedTeam-SnapshotFetcher/1.0"}
    if (
        not requires_verification
        and not force_refresh
        and cache_path.is_file()
        and etag_path.is_file()
    ):
        try:
            etag = etag_path.read_text(encoding="utf-8").strip()
            if etag:
                headers["If-None-Match"] = etag
        except Exception:
            pass

    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, context=_create_ssl_context(), timeout=15.0) as resp:
            if resp.status == 304 and cache_path.is_file():
                # Server returned Not Modified; touch cache file
                with contextlib.suppress(Exception):
                    cache_path.touch()
                with gzip.open(cache_path, "rt", encoding="utf-8") as f:
                    return json.load(f)


            content = resp.read()
            etag = resp.headers.get("ETag")

            if requires_verification:
                bundle_bytes = _fetch_bytes(bundle_url) if bundle_url else None
                manifest_bytes = (
                    _fetch_bytes(manifest_url) if manifest_url else None
                )
                try:
                    _verify_downloaded_snapshot(
                        content,
                        cached_filename,
                        bundle_bytes,
                        manifest_bytes,
                        expected_identity,
                        expected_issuer,
                        offline,
                    )
                except Exception as verify_err:
                    logger.warning(
                        "Snapshot verification failed for %s: %s", url, verify_err
                    )
                    return None

            # Cache persistence is best-effort and must not fail the network fetch
            try:
                if etag:
                    etag_path.write_text(etag.strip(), encoding="utf-8")
                cache_path.write_bytes(content)
            except Exception as write_err:
                logger.warning("Could not persist cache to %s: %s", cache_path, write_err)

            # Decompress directly from in-memory content
            decompressed = gzip.decompress(content)
            data = json.loads(decompressed.decode("utf-8"))
            logger.info(
                "Successfully fetched remote snapshot from %s (%d bytes)",
                url,
                len(content),
            )
            return data
    except urllib.error.HTTPError as he:
        if he.code == 304 and cache_path.is_file():
            logger.debug("HTTP 304 Not Modified for %s, using cached data.", url)
            with gzip.open(cache_path, "rt", encoding="utf-8") as f:
                return json.load(f)
        logger.warning("HTTP error fetching %s: %s", url, he)
    except Exception as exc:
        logger.warning("Failed fetching %s: %s", url, exc)


    # Fallback to expired cache if available
    if cache_path.is_file():
        try:
            with gzip.open(cache_path, "rt", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass

    return None


def fetch_passports_snapshot(
    url: str = PUBLIC_PASSPORTS_URL,
    force_refresh: bool = False,
    local_override_dir: str | Path | None = "data/fingerprints",
    *,
    bundle_url: str | None = None,
    manifest_url: str | None = None,
    expected_identity: str | None = None,
    expected_issuer: str | None = None,
    offline: bool = False,
) -> dict[str, Any] | None:
    """Fetch passports snapshot from public repo or local directory override."""
    return fetch_remote_snapshot(
        url=url,
        cached_filename="passports.json.gz",
        force_refresh=force_refresh,
        bundle_url=bundle_url,
        manifest_url=manifest_url,
        expected_identity=expected_identity,
        expected_issuer=expected_issuer,
        offline=offline,
    )


def fetch_vulnerabilities_snapshot(
    url: str = PUBLIC_VULNERABILITIES_URL,
    force_refresh: bool = False,
    local_override_dir: str | Path | None = "data/vulnerabilities",
    *,
    bundle_url: str | None = None,
    manifest_url: str | None = None,
    expected_identity: str | None = None,
    expected_issuer: str | None = None,
    offline: bool = False,
) -> dict[str, Any] | None:
    """Fetch vulnerabilities snapshot from public repo or local directory override."""
    return fetch_remote_snapshot(
        url=url,
        cached_filename="vulnerabilities.json.gz",
        force_refresh=force_refresh,
        bundle_url=bundle_url,
        manifest_url=manifest_url,
        expected_identity=expected_identity,
        expected_issuer=expected_issuer,
        offline=offline,
    )
