"""Optional YARA signature engine with graceful absence fallback."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from verity.scanner.models import AstFinding, ScannerSeverity

logger = logging.getLogger("verity.scanner.yara_engine")

_YARA_SUFFIXES: frozenset[str] = frozenset({".yar", ".yara"})


def _import_yara() -> Any | None:
    try:
        import yara
    except Exception:
        return None
    return yara


def is_yara_available() -> bool:
    """Return True when the optional 'yara-python' package can be imported."""
    return _import_yara() is not None


@dataclass(frozen=True)
class YaraScanStatus:
    """Availability and load status of the optional YARA engine."""

    available: bool
    status: str
    rules_loaded: int = 0
    detail: str = ""


def _parse_severity(raw: Any) -> ScannerSeverity:
    if isinstance(raw, ScannerSeverity):
        return raw
    if isinstance(raw, str):
        try:
            return ScannerSeverity(raw.strip().upper())
        except ValueError:
            return ScannerSeverity.HIGH
    return ScannerSeverity.HIGH


def _entry_offset(entry: Any) -> int | None:
    offset = getattr(entry, "offset", None)
    if isinstance(offset, int):
        return offset
    instances = getattr(entry, "instances", None)
    if instances:
        off = getattr(instances[0], "offset", None)
        if isinstance(off, int):
            return off
    if isinstance(entry, (tuple, list)) and entry and isinstance(entry[0], int):
        return entry[0]
    return None


def _entry_preview(entry: Any, payload: bytes | None, offset: int) -> str:
    instances = getattr(entry, "instances", None)
    if instances:
        data = getattr(instances[0], "matched_data", None)
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)[:64].decode("utf-8", errors="replace").strip()
    if payload is not None and 0 <= offset < len(payload):
        return payload[offset : offset + 64].decode("utf-8", errors="replace").strip()
    return ""


def _extract_location(match: Any, payload: bytes | None) -> tuple[int, str]:
    strings = getattr(match, "strings", None) or []
    for entry in strings:
        offset = _entry_offset(entry)
        if offset is None:
            continue
        preview = _entry_preview(entry, payload, offset)
        line = payload.count(b"\n", 0, offset) + 1 if payload is not None else 1
        return line, preview
    return 1, ""


class YaraSignatureEngine:
    """Compiles optional YARA rule packs and converts matches into AstFindings."""

    def __init__(
        self,
        rules_dir: str | Path | None = None,
        rule_paths: Sequence[str | Path] | None = None,
    ) -> None:
        self._rules: Any | None = None
        self.available = False
        self.status = YaraScanStatus(
            available=False,
            status="yara_unavailable",
            detail="yara-python is not installed.",
        )

        yara = _import_yara()
        if yara is None:
            return

        rule_files = self._discover_rules(rules_dir, rule_paths)
        if not rule_files:
            self.available = True
            self.status = YaraScanStatus(
                available=True,
                status="no_rules",
                detail="No YARA rule files discovered.",
            )
            return

        filepaths = {str(path): str(path) for path in rule_files}
        try:
            self._rules = yara.compile(filepaths=filepaths)
        except Exception as exc:
            self.available = True
            self.status = YaraScanStatus(
                available=True,
                status="compile_error",
                detail=f"YARA compilation failed: {exc}",
            )
            return

        self.available = True
        self.status = YaraScanStatus(
            available=True,
            status="ready",
            rules_loaded=len(rule_files),
            detail=f"Loaded {len(rule_files)} YARA rule file(s).",
        )

    @staticmethod
    def _discover_rules(
        rules_dir: str | Path | None,
        rule_paths: Sequence[str | Path] | None,
    ) -> list[Path]:
        discovered: list[Path] = []
        if rules_dir is not None:
            base = Path(rules_dir)
            if base.is_dir():
                for path in sorted(base.rglob("*")):
                    if path.is_file() and path.suffix.lower() in _YARA_SUFFIXES:
                        discovered.append(path)
            elif base.is_file():
                discovered.append(base)
        for raw in rule_paths or ():
            path = Path(raw)
            if path.is_file():
                discovered.append(path)
        return discovered

    def scan_file(self, file_path: str | Path) -> list[AstFinding]:
        """Scan a file for YARA matches, returning [] when the engine is unavailable."""
        if not self.available or self._rules is None:
            return []
        path = Path(file_path)
        try:
            payload = path.read_bytes()
        except OSError:
            payload = None
        try:
            matches = self._rules.match(filepath=str(path))
        except Exception as exc:
            logger.debug("YARA scan failed for %s: %s", path, exc)
            return []
        return self._to_findings(matches, file_path=str(path), payload=payload)

    def scan_bytes(
        self, data: bytes | str, file_path: str = "<bytes>"
    ) -> list[AstFinding]:
        """Scan an in-memory payload for YARA matches."""
        if not self.available or self._rules is None:
            return []
        payload = data.encode("utf-8") if isinstance(data, str) else data
        try:
            matches = self._rules.match(data=payload)
        except Exception as exc:
            logger.debug("YARA byte scan failed: %s", exc)
            return []
        return self._to_findings(matches, file_path=file_path, payload=payload)

    def _to_findings(
        self, matches: Any, *, file_path: str, payload: bytes | None
    ) -> list[AstFinding]:
        findings: list[AstFinding] = []
        for match in matches or []:
            meta = dict(getattr(match, "meta", {}) or {})
            rule_name = str(getattr(match, "rule", "unknown"))
            line_number, snippet = _extract_location(match, payload)
            findings.append(
                AstFinding(
                    rule_id=f"VERITY-YARA-{rule_name}",
                    cwe_id=str(meta.get("cwe_id") or meta.get("cwe") or "CWE-200"),
                    severity=_parse_severity(meta.get("severity")),
                    title=f"YARA signature match: {rule_name}",
                    message=str(
                        meta.get("description") or f"Matched YARA rule {rule_name}"
                    ),
                    file_path=file_path,
                    line_number=line_number,
                    snippet=snippet,
                    remediation=str(
                        meta.get("remediation")
                        or "Review and remove or sanitize the matched signature."
                    ),
                )
            )
        return findings
