#!/usr/bin/env python3
"""Render upstream sync artifacts and verify snapshot checksums.

Stdlib-only helper used by ``.github/workflows/upstream-sync.yml``:

``verify``
    Compare a downloaded snapshot against the digest listed in an upstream
    ``SHA256SUMS.txt`` manifest.

``format``
    Render the upstream sync pull-request body and commit message, embedding
    upstream ``RELEASE_DELTA.md`` files verbatim while enforcing mention
    hygiene and a hard character cap.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

DEFAULT_VULN_SNAPSHOT = Path("src/verity/data/vulnerabilities.json.gz")
DEFAULT_FP_SNAPSHOT = Path("src/verity/data/passports.json.gz")
DEFAULT_MAX_CHARS = 50_000

VULN_REPO_URL = "https://github.com/JMartynov/mcp-vulnerabilities"
FP_REPO_URL = "https://github.com/JMartynov/mcp-fingerprints"
COMMIT_SUBJECT = "chore: sync upstream data packages"
TRUNCATION_NOTICE = (
    "> _Truncated to fit the size limit; see the upstream release notes for "
    "the complete delta._"
)
MISSING_DELTA_LINE = "_No upstream `RELEASE_DELTA.md` was published for this release._"

_CHECKSUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")
_CODE_SPAN_RE = re.compile(r"```.*?```|`[^`\n]*`", re.DOTALL)
_MENTION_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])@[A-Za-z0-9][A-Za-z0-9_.\-]*(?:/[A-Za-z0-9_.\-]+)?"
)
_HYGIENE_RE = re.compile(
    r"```.*?```"
    r"|`[^`\n]*`"
    r"|(?<![A-Za-z0-9._%+\-])@[A-Za-z0-9][A-Za-z0-9_.\-]*(?:/[A-Za-z0-9_.\-]+)?",
    re.DOTALL,
)


def _normalize_entry_name(name: str) -> str:
    """Strip ``./`` prefixes, leading ``*`` markers and quoting from a name."""
    name = name.strip().strip('"').lstrip("*").strip()
    while name.startswith("./"):
        name = name[2:]
    return name.lstrip("/")


def parse_sha256sums(text: str) -> dict[str, str]:
    """Parse ``sha256sum`` output into a ``{name: digest}`` mapping."""
    entries: dict[str, str] = {}
    for line in text.splitlines():
        match = _CHECKSUM_LINE_RE.match(line.strip())
        if match is None:
            continue
        name = _normalize_entry_name(match.group(2))
        if name:
            entries[name] = match.group(1).lower()
    return entries


def compute_sha256(path: Path) -> str:
    """Return the hex SHA-256 digest of ``path``."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_sha256(
    checksum_file: Path, artifact: Path, name: str | None = None
) -> str:
    """Return the verified digest, raising ``ValueError`` on any mismatch."""
    checksum_path = Path(checksum_file)
    artifact_path = Path(artifact)
    try:
        entries = parse_sha256sums(checksum_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"unable to read checksum file {checksum_path}: {exc}") from exc
    if not entries:
        raise ValueError(f"no SHA-256 entries found in {checksum_path}")

    target = _normalize_entry_name(name or artifact_path.name)
    expected = entries.get(target)
    if expected is None:
        basename = Path(target).name
        candidates = {
            digest for entry, digest in entries.items() if Path(entry).name == basename
        }
        if len(candidates) == 1:
            expected = candidates.pop()
    if expected is None:
        raise ValueError(
            f"no SHA-256 entry for {artifact_path.name!r} in {checksum_path}"
        )
    if not artifact_path.is_file():
        raise ValueError(f"artifact not found: {artifact_path}")

    actual = compute_sha256(artifact_path)
    if actual != expected:
        raise ValueError(
            f"checksum mismatch for {artifact_path}: expected {expected}, got {actual}"
        )
    return actual


def load_snapshot(path: Path | str | None) -> dict[str, Any] | None:
    """Load a gzipped (or plain) JSON snapshot, returning ``None`` if absent."""
    if path is None:
        return None
    candidate = Path(path)
    if not candidate.is_file():
        return None
    raw = candidate.read_bytes()
    try:
        text = gzip.decompress(raw).decode("utf-8")
    except OSError:
        text = raw.decode("utf-8")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"snapshot {candidate} must decode to a JSON object")
    return data


def _records(data: dict[str, Any] | None, key: str) -> dict[str, Any]:
    if not data:
        return {}
    value = data.get(key)
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        return {str(index): item for index, item in enumerate(value)}
    return {}


def vulnerability_records(data: dict[str, Any] | None) -> dict[str, Any]:
    """Return the vulnerability records keyed by advisory id."""
    return _records(data, "vulnerabilities")


def passport_records(data: dict[str, Any] | None) -> dict[str, Any]:
    """Return the server passport records keyed by server name."""
    return _records(data, "passports")


def snapshot_count(data: dict[str, Any] | None, key: str, total_key: str) -> int:
    """Count records, preferring the mapping length over the total field."""
    if not data:
        return 0
    value = data.get(key)
    if isinstance(value, (dict, list)):
        return len(value)
    total = data.get(total_key)
    return total if isinstance(total, int) else 0


def _has_fixed_event(record: Any) -> bool:
    if not isinstance(record, dict):
        return False
    affected = record.get("affected")
    if not isinstance(affected, list):
        return False
    for entry in affected:
        if not isinstance(entry, dict):
            continue
        ranges = entry.get("ranges")
        if not isinstance(ranges, list):
            continue
        for item in ranges:
            if not isinstance(item, dict):
                continue
            events = item.get("events")
            if not isinstance(events, list):
                continue
            for event in events:
                if isinstance(event, dict) and "fixed" in event:
                    return True
    return False


def _is_withdrawn(record: Any) -> bool:
    if not isinstance(record, dict):
        return False
    return record.get("withdrawn") not in (None, "", False)


def fixed_vulnerability_ids(
    old_records: dict[str, Any], new_records: dict[str, Any]
) -> set[str]:
    """Return ids removed upstream or newly fixed/withdrawn since ``old_records``."""
    fixed = set(old_records) - set(new_records)
    for vuln_id in set(old_records) & set(new_records):
        old_record = old_records[vuln_id]
        new_record = new_records[vuln_id]
        if _is_withdrawn(new_record) and not _is_withdrawn(old_record):
            fixed.add(vuln_id)
            continue
        if _has_fixed_event(new_record) and not _has_fixed_event(old_record):
            fixed.add(vuln_id)
    return fixed


def updated_server_ids(
    old_records: dict[str, Any], new_records: dict[str, Any]
) -> set[str]:
    """Return existing server ids whose passport payload changed."""
    return {
        name
        for name, payload in new_records.items()
        if name in old_records and old_records[name] != payload
    }


def sanitize_mentions(text: str) -> str:
    """Wrap unquoted ``@handle`` mentions in backticks outside code spans."""
    if not text:
        return text

    def _replace(match: re.Match[str]) -> str:
        value = match.group(0)
        return value if value.startswith("`") else f"`{value}`"

    return _HYGIENE_RE.sub(_replace, text)


def _fence_is_open(text: str) -> bool:
    return text.count("```") % 2 == 1


def _find_safe_cut(text: str, budget: int) -> int:
    """Return the last line break inside ``budget`` that is not in inline code."""
    limit = min(budget, len(text))
    index = 0
    in_fence = False
    in_inline = False
    last_line_break = -1
    while index < limit:
        if text.startswith("```", index):
            in_fence = not in_fence
            index += 3
            continue
        char = text[index]
        if char == "`" and not in_fence:
            in_inline = not in_inline
            index += 1
            continue
        if char == "\n" and not in_inline:
            last_line_break = index
        index += 1
    return last_line_break if last_line_break > 0 else limit


def truncate_text(text: str, max_chars: int, notice: str = TRUNCATION_NOTICE) -> str:
    """Truncate ``text`` to ``max_chars`` at a safe line boundary."""
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    marker = f"\n\n{notice}\n"
    budget = max_chars - len(marker) - 8
    if budget <= 0:
        return text[:max_chars]
    cut = _find_safe_cut(text, budget)
    prefix = text[:cut].rstrip("\n")
    if _fence_is_open(prefix):
        prefix = f"{prefix}\n```"
    elif prefix.count("`") % 2 == 1:
        prefix = prefix[: prefix.rfind("`")].rstrip("\n")
    result = sanitize_mentions(f"{prefix}{marker}")
    if len(result) > max_chars:
        result = result[:max_chars]
    return result


def _count_text(value: int | None) -> str:
    return "n/a (no baseline snapshot)" if value is None else str(value)


def render_summary(
    *,
    vuln_version: str,
    fp_version: str,
    vuln_total: int,
    fp_total: int,
    new_vulnerabilities: int | None,
    fixed_vulnerabilities: int | None,
    added_servers: int | None,
    updated_servers: int | None,
    vuln_sha: str,
    fp_sha: str,
) -> str:
    return "\n".join(
        [
            "## Top Summary",
            "",
            f"- **mcp-vulnerabilities**: synced to `v{vuln_version}` "
            f"({vuln_total} records)",
            f"- **mcp-fingerprints**: synced to `v{fp_version}` "
            f"({fp_total} server passports)",
            f"- New vulnerabilities: {_count_text(new_vulnerabilities)}",
            f"- Fixed vulnerabilities: {_count_text(fixed_vulnerabilities)}",
            f"- Added servers: {_count_text(added_servers)}",
            f"- Updated servers: {_count_text(updated_servers)}",
            f"- `vulnerabilities.json.gz` SHA-256: `{vuln_sha}`",
            f"- `passports.json.gz` SHA-256: `{fp_sha}`",
            f"- Release notes: {VULN_REPO_URL}/releases/tag/v{vuln_version}",
            f"- Release notes: {FP_REPO_URL}/releases/tag/v{fp_version}",
        ]
    )


def _render_delta_section(title: str, delta: str | None) -> str:
    if delta is None or not delta.strip():
        return f"### {title}\n\n{MISSING_DELTA_LINE}"
    return f"### {title}\n\n{delta.strip()}"


def build_pr_body(
    *,
    summary: str,
    vuln_version: str,
    fp_version: str,
    vuln_delta: str | None,
    fp_delta: str | None,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> str:
    """Render the PR body with verbatim upstream deltas and mention hygiene."""
    parts = [
        summary,
        "",
        "## Verbatim Upstream Deltas",
        "",
        _render_delta_section(
            f"mcp-vulnerabilities `v{vuln_version}` `RELEASE_DELTA.md`", vuln_delta
        ),
    ]
    fp_text = (fp_delta or "").strip()
    if fp_text and fp_text not in (vuln_delta or ""):
        parts.extend(
            [
                "",
                _render_delta_section(
                    f"mcp-fingerprints `v{fp_version}` `RELEASE_DELTA.md`", fp_delta
                ),
            ]
        )
    body = sanitize_mentions("\n".join(parts).rstrip() + "\n")
    return truncate_text(body, max_chars)


def build_commit_message(
    *,
    body: str,
    vuln_version: str,
    fp_version: str,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> str:
    """Render the commit message, truncating only the body, never trailers."""
    trailers = "\n".join(
        [
            f"Upstream-Repo: {VULN_REPO_URL}",
            f"Upstream-Repo: {FP_REPO_URL}",
            f"Package-PURL: pkg:pypi/mcp-vulnerabilities@{vuln_version}",
            f"Package-PURL: pkg:pypi/mcp-fingerprints@{fp_version}",
        ]
    )
    fixed = f"{COMMIT_SUBJECT}\n\n{trailers}\n"
    budget = max_chars - len(fixed) - 2
    if budget <= 0:
        return fixed
    commit_body = truncate_text(body.strip(), budget)
    return f"{COMMIT_SUBJECT}\n\n{commit_body}\n\n{trailers}\n"


def build_outputs(
    *,
    vuln_version: str,
    fp_version: str,
    vuln_snapshot: Path | str | None = DEFAULT_VULN_SNAPSHOT,
    fp_snapshot: Path | str | None = DEFAULT_FP_SNAPSHOT,
    old_vuln_snapshot: Path | str | None = None,
    old_fp_snapshot: Path | str | None = None,
    vuln_delta: str | None = None,
    fp_delta: str | None = None,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> tuple[str, str]:
    """Return ``(pr_body, commit_message)`` for the refreshed snapshots."""
    new_vuln = load_snapshot(vuln_snapshot)
    new_fp = load_snapshot(fp_snapshot)
    if new_vuln is None:
        raise ValueError(f"vulnerability snapshot not found: {vuln_snapshot}")
    if new_fp is None:
        raise ValueError(f"passport snapshot not found: {fp_snapshot}")
    old_vuln = load_snapshot(old_vuln_snapshot)
    old_fp = load_snapshot(old_fp_snapshot)

    vuln_records = vulnerability_records(new_vuln)
    fp_records = passport_records(new_fp)

    new_vulnerabilities: int | None = None
    fixed_vulnerabilities: int | None = None
    if old_vuln is not None:
        old_records = vulnerability_records(old_vuln)
        new_vulnerabilities = len(set(vuln_records) - set(old_records))
        fixed_vulnerabilities = len(fixed_vulnerability_ids(old_records, vuln_records))

    added_servers: int | None = None
    updated_servers: int | None = None
    if old_fp is not None:
        old_servers = passport_records(old_fp)
        added_servers = len(set(fp_records) - set(old_servers))
        updated_servers = len(updated_server_ids(old_servers, fp_records))

    summary = render_summary(
        vuln_version=vuln_version,
        fp_version=fp_version,
        vuln_total=snapshot_count(
            new_vuln, "vulnerabilities", "total_vulnerabilities"
        ),
        fp_total=snapshot_count(new_fp, "passports", "total_passports"),
        new_vulnerabilities=new_vulnerabilities,
        fixed_vulnerabilities=fixed_vulnerabilities,
        added_servers=added_servers,
        updated_servers=updated_servers,
        vuln_sha=compute_sha256(Path(vuln_snapshot)),
        fp_sha=compute_sha256(Path(fp_snapshot)),
    )
    pr_body = build_pr_body(
        summary=summary,
        vuln_version=vuln_version,
        fp_version=fp_version,
        vuln_delta=vuln_delta,
        fp_delta=fp_delta,
        max_chars=max_chars,
    )
    commit_message = build_commit_message(
        body=pr_body,
        vuln_version=vuln_version,
        fp_version=fp_version,
        max_chars=max_chars,
    )
    return pr_body, commit_message


def read_lock_versions(lock_path: Path | str | None) -> dict[str, str]:
    """Return ``{package: version}`` from a ``uv.lock`` file, if readable."""
    if lock_path is None:
        return {}
    path = Path(lock_path)
    if not path.is_file():
        return {}
    with path.open("rb") as handle:
        lock = tomllib.load(handle)
    versions: dict[str, str] = {}
    for package in lock.get("package", []) or []:
        if not isinstance(package, dict):
            continue
        name = package.get("name")
        if isinstance(name, str):
            versions[name] = str(package.get("version", ""))
    return versions


def read_optional_text(path: Path | str | None) -> str | None:
    """Return the file contents, or ``None`` when the file does not exist."""
    if path is None:
        return None
    candidate = Path(path)
    if not candidate.is_file():
        return None
    return candidate.read_text(encoding="utf-8")


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        digest = verify_sha256(
            Path(args.checksum_file), Path(args.artifact), name=args.name
        )
    except ValueError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    print(digest)
    return 0


def _cmd_format(args: argparse.Namespace) -> int:
    lock_versions = read_lock_versions(args.uv_lock)
    vuln_version = args.vuln_version or lock_versions.get("mcp-vulnerabilities")
    fp_version = args.fp_version or lock_versions.get("mcp-fingerprints")
    if not vuln_version or not fp_version:
        print(
            "::error::unable to resolve upstream versions "
            "(pass --vuln-version/--fp-version or a valid --uv-lock)",
            file=sys.stderr,
        )
        return 1
    try:
        pr_body, commit_message = build_outputs(
            vuln_version=vuln_version,
            fp_version=fp_version,
            vuln_snapshot=args.vuln_snapshot,
            fp_snapshot=args.fp_snapshot,
            old_vuln_snapshot=args.old_vuln_snapshot,
            old_fp_snapshot=args.old_fp_snapshot,
            vuln_delta=read_optional_text(args.vuln_delta_file),
            fp_delta=read_optional_text(args.fp_delta_file),
            max_chars=args.max_chars,
        )
    except ValueError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    if args.pr_body_file:
        Path(args.pr_body_file).write_text(pr_body, encoding="utf-8")
    else:
        print(pr_body)
    if args.commit_msg_file:
        Path(args.commit_msg_file).write_text(commit_message, encoding="utf-8")
    else:
        print(commit_message, file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="format_upstream_delta",
        description="Verify upstream snapshots and format sync artifacts.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    verify = subparsers.add_parser("verify", help="verify a SHA-256 checksum")
    verify.add_argument("--checksum-file", required=True)
    verify.add_argument("--artifact", required=True)
    verify.add_argument("--name")
    verify.set_defaults(func=_cmd_verify)

    fmt = subparsers.add_parser("format", help="render PR body and commit message")
    fmt.add_argument("--vuln-version")
    fmt.add_argument("--fp-version")
    fmt.add_argument("--uv-lock", type=Path, default=Path("uv.lock"))
    fmt.add_argument("--vuln-snapshot", type=Path, default=DEFAULT_VULN_SNAPSHOT)
    fmt.add_argument("--fp-snapshot", type=Path, default=DEFAULT_FP_SNAPSHOT)
    fmt.add_argument("--old-vuln-snapshot", type=Path)
    fmt.add_argument("--old-fp-snapshot", type=Path)
    fmt.add_argument("--vuln-delta-file", type=Path)
    fmt.add_argument("--fp-delta-file", type=Path)
    fmt.add_argument("--commit-msg-file", type=Path)
    fmt.add_argument("--pr-body-file", type=Path)
    fmt.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS)
    fmt.set_defaults(func=_cmd_format)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
