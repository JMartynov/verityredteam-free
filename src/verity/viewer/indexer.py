"""Artifact classification, paginated retrieval, and secret scrubbing."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from verity.scanner.credential_patterns import (
    CREDENTIAL_VALUE_PATTERNS,
    PEM_PRIVATE_KEY_BLOCK_PATTERN,
    is_placeholder_value,
)

__all__ = ["ArtifactIndex", "scrub_payload"]


_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        ".worktrees",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)
_SKIP_FILES = frozenset(
    {
        ".verity-baseline.json",
        "package.json",
        "package-lock.json",
        "tsconfig.json",
        "pyproject.toml",
    }
)


def _dsn_scrub(text: str) -> str:
    from verity.discovery.config_scanner import MultiClientConfigScanner

    def _repl(match: re.Match[str]) -> str:
        pwd = match.group(1) if match.groups() else ""
        if not pwd or pwd.startswith("$") or is_placeholder_value(pwd):
            return match.group(0)
        s, _e = match.span(0)
        ps, pe = match.span(1)
        full = match.group(0)
        return full[: ps - s] + "****" + full[pe - s :]

    return MultiClientConfigScanner.DSN_CREDENTIAL_PATTERN.sub(_repl, text)


def _scrub_string(text: str, extra: list[str]) -> str:
    for secret in extra:
        if secret:
            text = text.replace(secret, "****")
    text = PEM_PRIVATE_KEY_BLOCK_PATTERN.sub("****", text)
    for pattern in CREDENTIAL_VALUE_PATTERNS:
        text = pattern.sub("****", text)
    return _dsn_scrub(text)


def _harvest(node: Any, extra: list[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("_raw_secret", "raw_secret_value") and value:
                extra.append(str(value))
            elif key == "_redaction_secrets" and isinstance(
                value, (list, tuple, set)
            ):
                extra.extend(str(item) for item in value if item)
            elif isinstance(value, (dict, list)):
                _harvest(value, extra)
    elif isinstance(node, list):
        for item in node:
            _harvest(item, extra)


def scrub_payload(obj: Any, extra_secrets: list[str] | None = None) -> Any:
    """Return a deep-scrubbed copy of ``obj`` without mutating the input."""
    extra: list[str] = list(extra_secrets or [])
    _harvest(obj, extra)
    extra = [s for s in dict.fromkeys(extra) if s]

    def _walk(node: Any) -> Any:
        if isinstance(node, dict):
            return {
                key: _walk(value)
                for key, value in node.items()
                if not (isinstance(key, str) and key.startswith("_"))
            }
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, tuple):
            return [_walk(item) for item in node]
        if isinstance(node, str):
            return _scrub_string(node, extra)
        return node

    return _walk(obj)


@dataclass
class _RunRecord:
    id: str
    kind: str
    path: str
    title: str
    summary: dict[str, Any]
    payload: dict[str, Any]
    mtime_ns: int
    size: int
    audit_records: list[Any] = field(default_factory=list)
    source: str = "file"

    def meta(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "path": self.path,
            "title": self.title,
            "summary": dict(self.summary),
            "source": self.source,
        }


class ArtifactIndex:
    """Discovers, classifies, and pages Verity and third-party artifacts."""

    def __init__(
        self,
        artifact_paths: Sequence[Path | str] | None = None,
        *,
        registry: Any = None,
        workspace_root: Path | None = None,
    ) -> None:
        self._paths = [Path(p) for p in (artifact_paths or [])]
        self._registry = registry
        self._workspace = workspace_root
        self._runs: dict[str, _RunRecord] = {}
        self._by_path: dict[str, str] = {}
        self._id_seq = 0
        self.refresh()

    def _new_mem_id(self) -> str:
        self._id_seq += 1
        return f"mem-{self._id_seq:06d}"

    def _id_for_path(self, path: Path) -> str:
        key = str(path.resolve())
        existing = self._by_path.get(key)
        if existing:
            return existing
        self._id_seq += 1
        rid = f"run-{self._id_seq:06d}"
        self._by_path[key] = rid
        return rid

    def _iter_files(self, base: Path) -> list[Path]:
        if not base.exists():
            return []
        if base.is_file():
            return [base] if base.name not in _SKIP_FILES else []
        results: list[Path] = []
        stack: list[Path] = [base]
        while stack:
            current = stack.pop()
            try:
                children = list(current.iterdir())
            except OSError:
                continue
            for child in children:
                if child.is_dir():
                    if child.name in _SKIP_DIRS:
                        continue
                    stack.append(child)
                elif child.is_file() and child.name not in _SKIP_FILES:
                    results.append(child)
        return results

    def _classify(
        self, path: Path, text: str
    ) -> tuple[str, dict[str, Any], dict[str, Any], str] | None:
        if self._registry is not None:
            for kind, predicate, parser in self._registry.artifact_parsers:
                try:
                    if not predicate(path, text):
                        continue
                    payload = parser(path, text)
                except Exception:
                    continue
                if not isinstance(payload, dict):
                    payload = {"items": payload}
                return self._normalize(kind, payload, path)

        data: Any = None
        suffix = path.suffix.lower()
        if suffix == ".json" or text.lstrip().startswith(("{", "[")):
            try:
                data = json.loads(text)
            except Exception:
                data = None

        if suffix == ".sarif" and isinstance(data, dict):
            return self._normalize("sarif.v2.1.0", data, path)
        if isinstance(data, dict):
            if data.get("version") == "2.1.0" and isinstance(data.get("runs"), list):
                return self._normalize("sarif.v2.1.0", data, path)
            if data.get("bomFormat") == "CycloneDX" or "spdxVersion" in data:
                return self._normalize("verity.sbom.v1", data, path)
            if isinstance(data.get("findings"), list) and isinstance(
                data.get("summary"), dict
            ):
                return self._normalize("verity.scan.v1", data, path)
            if isinstance(data.get("results"), list):
                return self._normalize("verity.test.v1", data, path)

        if suffix == ".jsonl" or path.name == "mcp_stream.log" or suffix == ".log":
            events: list[Any] = []
            valid = True
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except Exception:
                    valid = False
                    break
            if valid and events:
                payload = {"events": events, "items": events}
                return self._normalize("verity.stream.jsonl", payload, path)
        return None

    def _normalize(
        self, kind: str, payload: dict[str, Any], path: Path
    ) -> tuple[str, dict[str, Any], dict[str, Any], str]:
        summary: dict[str, Any] = {}
        title = path.name
        if kind == "verity.scan.v1":
            summary = dict(payload.get("summary") or {})
            summary.setdefault(
                "total_findings", len(payload.get("findings") or [])
            )
            title = f"Scan — {summary['total_findings']} finding(s)"
        elif kind == "verity.test.v1":
            total = len(payload.get("results") or [])
            summary = {"total_results": total}
            title = f"Test — {total} result(s)"
        elif kind == "verity.sbom.v1":
            title = "SBOM"
        elif kind == "sarif.v2.1.0":
            runs = payload.get("runs") or []
            total = sum(len((run or {}).get("results") or []) for run in runs)
            summary = {"runs": len(runs), "results": total}
            title = f"SARIF — {total} result(s)"
        elif kind == "verity.stream.jsonl":
            summary = {"events": len(payload.get("events") or [])}
            title = "MCP stream"
        return kind, payload, summary, title

    def refresh(self) -> tuple[list[str], list[str]]:
        added: list[str] = []
        updated: list[str] = []
        for base in self._paths:
            for path in self._iter_files(base):
                try:
                    st = path.stat()
                except OSError:
                    continue
                rid = self._id_for_path(path)
                existing = self._runs.get(rid)
                if (
                    existing is not None
                    and existing.mtime_ns == st.st_mtime_ns
                    and existing.size == st.st_size
                ):
                    continue
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                classified = self._classify(path, text)
                if classified is None:
                    continue
                kind, payload, summary, title = classified
                record = _RunRecord(
                    id=rid,
                    kind=kind,
                    path=str(path),
                    title=title,
                    summary=summary,
                    payload=payload,
                    mtime_ns=st.st_mtime_ns,
                    size=st.st_size,
                    audit_records=list(existing.audit_records) if existing else [],
                )
                if existing is None:
                    added.append(rid)
                else:
                    updated.append(rid)
                self._runs[rid] = record
        return added, updated

    def add_run(
        self,
        kind: str,
        payload: dict[str, Any],
        *,
        run_id: str | None = None,
        path: str | None = None,
        title: str = "",
        summary: dict[str, Any] | None = None,
        audit_records: list[Any] | None = None,
    ) -> str:
        if run_id is None:
            run_id = (
                self._id_for_path(Path(path)) if path else self._new_mem_id()
            )
        elif path:
            self._by_path[str(Path(path).resolve())] = run_id
        mtime_ns = 0
        size = 0
        if path:
            try:
                st = Path(path).stat()
                mtime_ns = st.st_mtime_ns
                size = st.st_size
            except OSError:
                pass
        self._runs[run_id] = _RunRecord(
            id=run_id,
            kind=kind,
            path=path or "",
            title=title or kind,
            summary=dict(summary or {}),
            payload=payload,
            mtime_ns=mtime_ns,
            size=size,
            audit_records=list(audit_records or []),
            source="memory",
        )
        return run_id

    def list_runs(self) -> list[dict[str, Any]]:
        return [record.meta() for record in self._runs.values()]

    def get_run(
        self, run_id: str, *, offset: int = 0, limit: int = 200
    ) -> dict[str, Any] | None:
        offset = max(0, int(offset))
        limit = max(0, int(limit))
        record = self._runs.get(run_id)
        if record is None:
            return None
        payload = scrub_payload(record.payload)
        base: dict[str, Any] = {
            "id": record.id,
            "kind": record.kind,
            "path": record.path,
            "title": record.title,
            "summary": dict(record.summary),
        }
        kind = record.kind
        if kind == "verity.scan.v1":
            items = list(payload.get("findings") or [])
            base["findings"] = items[offset : offset + limit] if limit else items[offset:]
            base["total_findings"] = len(items)
            for key in ("compliance", "components", "packages"):
                if key in payload:
                    base[key] = payload[key]
            if not base.get("components") and record.audit_records:
                from verity.reporting.sbom import render_scan_cyclonedx

                base["components"] = (
                    render_scan_cyclonedx(
                        record.audit_records, items, include_vulns=False
                    ).get("components")
                    or []
                )
        elif kind == "verity.test.v1":
            items = list(payload.get("results") or [])
            base["results"] = items[offset : offset + limit] if limit else items[offset:]
            base["total_results"] = len(items)
        elif kind == "verity.stream.jsonl":
            items = list(payload.get("events") or payload.get("items") or [])
            page = items[offset : offset + limit] if limit else items[offset:]
            base["events"] = page
            base["items"] = page
        elif kind == "verity.sbom.v1":
            base["components"] = payload.get("components") or []
            base["packages"] = payload.get("packages") or []
            for key, value in payload.items():
                base.setdefault(key, value)
        elif kind == "sarif.v2.1.0":
            base["runs"] = payload.get("runs") or []
            for key, value in payload.items():
                base.setdefault(key, value)
        else:
            items = list(payload.get("items") or payload.get("findings") or [])
            base["items"] = items[offset : offset + limit] if limit else items[offset:]
            for key, value in payload.items():
                base.setdefault(key, value)
        return base

    def get_raw_run(self, run_id: str) -> dict[str, Any] | None:
        record = self._runs.get(run_id)
        if record is None:
            return None
        return record.payload

    def get_audit_records(self, run_id: str) -> list[Any]:
        record = self._runs.get(run_id)
        if record is None:
            return []
        return list(record.audit_records)

    def apply_baseline_to_runs(self, workspace_root: Path) -> None:
        """Sync baseline suppression state onto all indexed scan runs."""
        baseline_path = Path(workspace_root) / ".verity-baseline.json"
        entries: dict[str, dict[str, Any]] = {}
        if baseline_path.is_file():
            try:
                data = json.loads(baseline_path.read_text(encoding="utf-8"))
                raw = data.get("entries") if isinstance(data, dict) else None
                if isinstance(raw, dict):
                    entries = {
                        str(k): (v if isinstance(v, dict) else {})
                        for k, v in raw.items()
                    }
                elif isinstance(raw, list):
                    for entry in raw:
                        if isinstance(entry, dict) and entry.get("fingerprint"):
                            entries[str(entry["fingerprint"])] = entry
            except Exception:
                entries = {}

        for record in self._runs.values():
            if record.kind != "verity.scan.v1":
                continue
            payload = record.payload
            findings = payload.get("findings")
            if not isinstance(findings, list):
                continue
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                fp = str(finding.get("fingerprint") or "")
                if fp and fp in entries:
                    entry = entries[fp] or {}
                    finding["suppressed"] = True
                    finding["suppression"] = {
                        "kind": "external",
                        "source": "baseline",
                        "reason": str(entry.get("reason") or "present in baseline"),
                    }
                else:
                    sup = finding.get("suppression")
                    if isinstance(sup, dict) and sup.get("source") == "baseline":
                        finding.pop("suppression", None)
                    if "suppressed" in finding:
                        finding["suppressed"] = False
