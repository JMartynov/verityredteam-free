"""Deterministic OSV v1.6.0 record exporter and release packaging utilities."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.6.0"
ALLOWED_OSV_REFERENCE_TYPES = frozenset(
    {
        "ADVISORY",
        "ARTICLE",
        "DETECTION",
        "DISCUSSION",
        "EVIDENCE",
        "FIX",
        "GIT",
        "INTRODUCED",
        "PACKAGE",
        "REPORT",
        "WEB",
    }
)
ALLOWED_RANGE_TYPES = frozenset({"ECOSYSTEM", "SEMVER", "GIT"})

_ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
_FILE_MODE = 0o644
_ZIP_CREATE_SYSTEM = 3
_IGNORED_METADATA_FILENAMES = frozenset({"index.json", "sync_state.json"})
_IGNORED_METADATA_SUFFIXES = (".bak",)

_BACKTICK_RE = re.compile(r"`[^`\n]+`")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w.-]+\.\w+")
_HANDLE_RE = re.compile(r"@([A-Za-z0-9_.-]+)")

_PROMOTIONAL_PHRASES = (
    "best ever",
    "#1",
    "guaranteed",
    "revolutionary",
    "world-class",
    "game-changing",
    "automated bot prs",
    "weekly bot",
)
_RECURRING_CADENCE_PHRASES = (
    "repeated pr",
    "repetitive pr",
    "automated bot pr",
    "every minor update",
)


def _validate_ranges(ranges: list[Any], prefix: str) -> list[str]:
    """Validate the ``ranges`` entries of an OSV ``affected`` item."""
    errors: list[str] = []
    for range_index, range_entry in enumerate(ranges):
        range_prefix = f"{prefix}.ranges[{range_index}]"
        if not isinstance(range_entry, dict):
            errors.append(f"{range_prefix} must be a JSON object")
            continue
        if range_entry.get("type") not in ALLOWED_RANGE_TYPES:
            errors.append(
                f"{range_prefix}.type must be one of "
                f"{sorted(ALLOWED_RANGE_TYPES)}"
            )
        events = range_entry.get("events")
        if not isinstance(events, list) or not events:
            errors.append(f"{range_prefix}.events must be a non-empty list")
    return errors


def _validate_affected(affected: list[Any]) -> list[str]:
    """Validate the ``affected`` entries of an OSV record."""
    errors: list[str] = []
    for index, item in enumerate(affected):
        prefix = f"affected[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix} must be a JSON object")
            continue
        package = item.get("package")
        purl = package.get("purl") if isinstance(package, dict) else None
        if not isinstance(purl, str) or not purl.startswith("pkg:"):
            errors.append(f"{prefix}.package.purl must start with 'pkg:'")
        has_ranges = "ranges" in item
        has_versions = "versions" in item
        if has_ranges:
            ranges = item["ranges"]
            if not isinstance(ranges, list) or not ranges:
                errors.append(f"{prefix}.ranges must be a non-empty list")
            else:
                errors.extend(_validate_ranges(ranges, prefix))
        if has_versions:
            versions = item["versions"]
            if (
                not isinstance(versions, list)
                or not versions
                or not all(
                    isinstance(entry, str) and entry.strip() for entry in versions
                )
            ):
                errors.append(
                    f"{prefix}.versions must be a non-empty list of "
                    "non-empty strings"
                )
        if not has_ranges and not has_versions:
            errors.append(
                f"{prefix} must contain a non-empty 'ranges' or 'versions' list"
            )
    return errors


def _validate_references(references: Any) -> list[str]:
    """Validate the typed ``references`` entries of an OSV record."""
    if references is None:
        return []
    if not isinstance(references, list):
        return ["references must be a list"]
    errors: list[str] = []
    for index, ref in enumerate(references):
        if not isinstance(ref, dict):
            errors.append(f"references[{index}] must be a JSON object")
            continue
        ref_type = ref.get("type")
        if ref_type not in ALLOWED_OSV_REFERENCE_TYPES:
            errors.append(
                f"references[{index}].type is not an allowed reference type: "
                f"{ref_type!r}"
            )
        url = ref.get("url")
        if not isinstance(url, str) or not url.strip():
            errors.append(f"references[{index}].url must be a non-empty string")
    return errors


def _validate_alias_lists(record: dict[str, Any]) -> list[str]:
    """Validate ``aliases`` / ``related`` lists and their non-overlap invariant."""
    errors: list[str] = []
    aliases = record.get("aliases")
    related = record.get("related")
    for key, value in (("aliases", aliases), ("related", related)):
        if value is None:
            continue
        if not isinstance(value, (list, tuple)) or not all(
            isinstance(entry, str) for entry in value
        ):
            errors.append(f"{key} must be a list of strings")
    if isinstance(aliases, (list, tuple)) and isinstance(related, (list, tuple)):
        overlap = set(aliases) & set(related)
        if overlap:
            errors.append(f"aliases and related must not overlap: {sorted(overlap)}")
    return errors


def validate_osv_v160_record(record: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate a record against the OSV v1.6.0 publishing contract."""
    if not isinstance(record, dict):
        return False, ["OSV record must be a JSON object"]
    errors: list[str] = []
    if record.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            f"schema_version is required and must be {SCHEMA_VERSION!r}"
        )
    vuln_id = record.get("id")
    if not isinstance(vuln_id, str) or not vuln_id.strip():
        errors.append("id must be a non-empty string")
    affected = record.get("affected")
    if not isinstance(affected, list) or not affected:
        errors.append("affected must be a non-empty list")
    else:
        errors.extend(_validate_affected(affected))
    errors.extend(_validate_references(record.get("references")))
    errors.extend(_validate_alias_lists(record))
    return (not errors, errors)


def _load_json_file(path: Path) -> Any:
    """Load a plain or gzip-compressed JSON document from disk."""
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            return json.load(handle)
    return json.loads(path.read_text(encoding="utf-8"))


def _collect_from_mapping(mapping: Any) -> dict[str, dict[str, Any]]:
    """Normalise a mapping (or a ``{"vulnerabilities": ...}`` payload) to records."""
    if not isinstance(mapping, dict):
        raise ValueError("OSV source must be a JSON object or directory path")
    inner = mapping.get("vulnerabilities")
    if isinstance(inner, dict):
        mapping = inner
    records: dict[str, dict[str, Any]] = {}
    for key, value in mapping.items():
        if not isinstance(value, dict):
            raise ValueError(f"OSV record {key!r} must be a JSON object")
        vuln_id = value.get("id") or key
        records[str(vuln_id)] = value
    return records


def _is_ignored_metadata_file(path: Path) -> bool:
    """Return True for non-advisory metadata or backup files in a vuln directory."""
    name = path.name.lower()
    return name in _IGNORED_METADATA_FILENAMES or name.endswith(
        _IGNORED_METADATA_SUFFIXES
    )


def _collect_from_path(path: Path) -> dict[str, dict[str, Any]]:
    """Load OSV records from a directory, JSON file, or gzip-compressed JSON file."""
    if path.is_dir():
        records: dict[str, dict[str, Any]] = {}
        for file_path in sorted(path.glob("*.json")):
            if not file_path.is_file() or _is_ignored_metadata_file(file_path):
                continue
            data = _load_json_file(file_path)
            if isinstance(data, dict):
                vuln_id = data.get("id") or file_path.stem
                records[str(vuln_id)] = data
        return records
    return _collect_from_mapping(_load_json_file(path))


def export_osv_records(
    source: dict[str, dict[str, Any]] | Path,
    output_dir: Path,
) -> list[Path]:
    """Validate and write deterministic per-record OSV v1.6.0 JSON files."""
    if isinstance(source, (str, Path)):
        records = _collect_from_path(Path(source))
    elif isinstance(source, dict):
        records = _collect_from_mapping(source)
    else:
        raise ValueError(f"Unsupported OSV source type: {type(source)!r}")

    errors: list[str] = []
    for vuln_id in sorted(records):
        ok, record_errors = validate_osv_v160_record(records[vuln_id])
        if not ok:
            errors.append(f"{vuln_id}: " + "; ".join(record_errors))
    if errors:
        raise ValueError("Invalid OSV record(s): " + " | ".join(errors))

    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for vuln_id in sorted(records):
        target = destination / f"{vuln_id}.json"
        payload = json.dumps(records[vuln_id], indent=2, sort_keys=True) + "\n"
        target.write_text(payload, encoding="utf-8")
        written.append(target)
    return written


def _build_zip_bytes(records_dir: Path) -> bytes:
    """Build a byte-deterministic ZIP archive of sorted OSV record files."""
    buffer = io.BytesIO()
    files = sorted(
        path
        for path in records_dir.glob("*.json")
        if path.is_file() and not _is_ignored_metadata_file(path)
    )
    with zipfile.ZipFile(
        buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as archive:
        for file_path in files:
            info = zipfile.ZipInfo(filename=file_path.name, date_time=_ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = _FILE_MODE << 16
            info.create_system = _ZIP_CREATE_SYSTEM
            archive.writestr(info, file_path.read_bytes())
    return buffer.getvalue()


def package_osv_feed(
    records_dir: Path,
    output_dir: Path,
    *,
    compat_alias: bool = True,
) -> dict[str, Path]:
    """Package OSV records into a deterministic ZIP and a ``SHA256SUMS`` file."""
    source = Path(records_dir)
    if not source.is_dir():
        raise ValueError(f"OSV records directory does not exist: {source}")
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)

    payload = _build_zip_bytes(source)
    zip_path = destination / "osv-records.zip"
    zip_path.write_bytes(payload)
    artifacts: dict[str, Path] = {"zip": zip_path}

    if compat_alias:
        compat_path = destination / "mcp-vulnerabilities-osv.zip"
        compat_path.write_bytes(payload)
        artifacts["compat_zip"] = compat_path
        all_zip_path = destination / "all.zip"
        all_zip_path.write_bytes(payload)
        artifacts["all_zip"] = all_zip_path

    sums_path = destination / "SHA256SUMS"
    lines: list[str] = []
    for artifact in sorted(artifacts.values(), key=lambda path: path.name):
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        lines.append(f"{digest}  {artifact.name}\n")
    sums_path.write_text("".join(lines), encoding="utf-8")
    artifacts["sha256sums"] = sums_path
    return artifacts


def validate_curated_list_submission(text: str) -> tuple[bool, list[str]]:
    """Reject noisy ``@username`` pings, promotional hype, and recurring cadence."""
    if not isinstance(text, str):
        return False, ["submission must be a string"]
    errors: list[str] = []
    scrubbed = _BACKTICK_RE.sub(" ", text)
    scrubbed = _EMAIL_RE.sub(" ", scrubbed)
    for match in _HANDLE_RE.finditer(scrubbed):
        errors.append(f"unquoted @username mention: @{match.group(1)}")
    lowered = text.lower()
    for phrase in _PROMOTIONAL_PHRASES:
        if phrase in lowered:
            errors.append(f"promotional language detected: {phrase!r}")
    for phrase in _RECURRING_CADENCE_PHRASES:
        if phrase in lowered:
            errors.append(f"recurring submission cadence detected: {phrase!r}")
    return (not errors, errors)


def main(argv: list[str] | None = None) -> int:
    """Export OSV v1.6.0 records and build a deterministic release bundle."""
    parser = argparse.ArgumentParser(
        description="Export and package deterministic OSV v1.6.0 records."
    )
    parser.add_argument("records", type=Path, help="Records directory or JSON file")
    parser.add_argument(
        "--output", type=Path, default=Path("dist"), help="Output directory"
    )
    parser.add_argument(
        "--no-compat-alias",
        action="store_true",
        help=(
            "Skip the mcp-vulnerabilities-osv.zip and all.zip "
            "compatibility aliases"
        ),
    )
    args = parser.parse_args(argv)

    records_out = args.output / "osv"
    exported = export_osv_records(args.records, records_out)
    artifacts = package_osv_feed(
        records_out, args.output, compat_alias=not args.no_compat_alias
    )
    sys.stdout.write(f"Exported {len(exported)} record(s) to {records_out}\n")
    sys.stdout.write(f"Archive: {artifacts['zip']}\n")
    sys.stdout.write(f"Checksums: {artifacts['sha256sums']}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
