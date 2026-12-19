"""Drift snapshot builder and deterministic differ for MCP configurations."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from verity.discovery.config_scanner import MultiClientConfigScanner
from verity.discovery.models import ClientType
from verity.drift.models import (
    DriftEvent,
    DriftEventType,
    DriftReport,
    DriftSnapshot,
)
from verity.scanner.credential_patterns import (
    CREDENTIAL_VALUE_PATTERNS,
    PEM_PRIVATE_KEY_BLOCK_PATTERN,
    is_placeholder_value,
)

_RISKY_FLAGS = frozenset(
    {
        "--allow-all",
        "--dangerously-skip-permissions",
        "--yolo",
        "--unsafe",
        "--no-sandbox",
        "--rw",
    }
)
_BROAD_ROOTS = frozenset({"/", "*", "/*", "/**"})
_SEVERITY_RANK = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _contains_embedded_secret(text: str) -> bool:
    """Return True if *text* embeds a recognizable raw credential."""
    if not text:
        return False
    if PEM_PRIVATE_KEY_BLOCK_PATTERN.search(text):
        return True
    if any(pattern.search(text) for pattern in CREDENTIAL_VALUE_PATTERNS):
        return True
    dsn_match = MultiClientConfigScanner.DSN_CREDENTIAL_PATTERN.search(text)
    if dsn_match:
        password = dsn_match.group(1)
        if (
            password
            and not password.startswith("$")
            and not is_placeholder_value(password)
        ):
            return True
    return False


def _redact_arg(value: str) -> str:
    """Redact a command argument if it embeds a raw credential."""
    if value and _contains_embedded_secret(value):
        return "[REDACTED]"
    return value


def _redact_url(url: str | None) -> str | None:
    """Strip URL userinfo and embedded credentials before storing."""
    if not url:
        return url
    sanitized = re.sub(r"(://)[^/\s]+@", r"\1[REDACTED]@", url)
    if _contains_embedded_secret(sanitized):
        return "[REDACTED]"
    return sanitized


def _enum_value(value: Any) -> str:
    raw = getattr(value, "value", None)
    if raw is not None:
        return str(raw)
    return str(value)


def _split_key(key: str, entry: dict[str, Any]) -> tuple[str, str]:
    client = str(entry.get("client") or "")
    name = str(entry.get("server_name") or "")
    if (not client or not name) and "::" in key:
        client, _, name = key.partition("::")
    return client, name


def _secret_keys(entry: dict[str, Any]) -> set[str]:
    return set(entry.get("env_secret_keys", []) or []) | set(
        entry.get("header_secret_keys", []) or []
    )


def _invocation(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "command": entry.get("command"),
        "args": list(entry.get("args") or []),
        "url": entry.get("url"),
        "transport": entry.get("transport"),
    }


def _arg_mutated(baseline: dict[str, Any], current: dict[str, Any]) -> bool:
    return _invocation(baseline) != _invocation(current)


def _permission_expanded(
    baseline: dict[str, Any], current: dict[str, Any]
) -> bool:
    base_args = [str(a) for a in (baseline.get("args") or [])]
    cur_args = [str(a) for a in (current.get("args") or [])]
    new_tokens = set(cur_args) - set(base_args)
    if not new_tokens:
        return False
    if new_tokens & _RISKY_FLAGS:
        return True
    return any(token in _BROAD_ROOTS for token in new_tokens)


def _newly_exposed_secrets(
    baseline: dict[str, Any], current: dict[str, Any]
) -> list[str]:
    base_fp = baseline.get("secret_fingerprints") or {}
    cur_fp = current.get("secret_fingerprints") or {}
    if not cur_fp:
        return sorted(_secret_keys(current) - _secret_keys(baseline))
    exposed: list[str] = []
    for key, digest in cur_fp.items():
        if base_fp.get(key) != digest:
            exposed.append(str(key))
    return exposed


def _build_audit_summary(events: list[DriftEvent]) -> dict[str, Any]:
    by_type: dict[str, int] = {}
    highest = "INFO"
    for event in events:
        name = event.event_type.value
        by_type[name] = by_type.get(name, 0) + 1
        if _SEVERITY_RANK.get(event.severity, 0) > _SEVERITY_RANK.get(
            highest, 0
        ):
            highest = event.severity
    auditor_available = (
        importlib.util.find_spec("verity.discovery.auditor") is not None
    )
    return {
        "total_events": len(events),
        "events_by_type": by_type,
        "highest_severity": highest,
        "auditor_available": auditor_available,
    }


class DriftDetector:
    """Builds canonical config snapshots and diffs them for drift events."""

    def __init__(self, sandbox_root: Path | None = None) -> None:
        self.sandbox_root = Path(sandbox_root) if sandbox_root else None

    def _discover(self) -> tuple[list[Any], set[str]]:
        scanner = MultiClientConfigScanner
        std_configs, std_files = scanner.scan_all(sandbox_root=self.sandbox_root)
        configs = list(std_configs)
        files = set(std_files)

        root = self.sandbox_root or Path.cwd()
        try:
            workspace_paths = scanner.discover_workspace_configs(root)
        except Exception:
            workspace_paths = []

        for path in workspace_paths:
            resolved = str(path.resolve())
            if resolved in files:
                continue
            files.add(resolved)
            configs.extend(
                scanner.parse_config_file(path, client_type=ClientType.WORKSPACE)
            )
        return configs, files

    def _server_entry(self, config: Any) -> dict[str, Any]:
        raw = getattr(config, "raw_config", None)
        if not isinstance(raw, dict):
            raw = {}

        raw_env = raw.get("env")
        if not isinstance(raw_env, dict):
            raw_env = getattr(config, "env", {}) or {}
        raw_headers = raw.get("headers")
        if not isinstance(raw_headers, dict):
            raw_headers = getattr(config, "headers", {}) or {}

        raw_env_map = {str(k): raw_env[k] for k in raw_env}
        raw_header_map = {str(k): raw_headers[k] for k in raw_headers}

        env_out: dict[str, str] = {}
        env_secret_keys: list[str] = []
        for key in sorted(raw_env_map):
            value = raw_env_map[key]
            text = "" if value is None else str(value)
            redact = bool(
                MultiClientConfigScanner.is_secret_env_entry(key, text)
                or (text and _contains_embedded_secret(text))
            )
            if redact:
                env_out[key] = "[REDACTED]"
                env_secret_keys.append(key)
            else:
                env_out[key] = text

        headers_out: dict[str, str] = {}
        header_secret_keys: list[str] = []
        for key in sorted(raw_header_map):
            value = raw_header_map[key]
            text = "" if value is None else str(value)
            redact = bool(
                MultiClientConfigScanner.is_secret_header_entry(key, text)
                or (text and _contains_embedded_secret(text))
            )
            if redact:
                headers_out[key] = "[REDACTED]"
                header_secret_keys.append(key)
            else:
                headers_out[key] = text

        fingerprints: dict[str, str] = {}
        for key in env_secret_keys:
            value = raw_env_map.get(key)
            text = "" if value is None else str(value)
            fingerprints[f"env::{key}"] = hashlib.sha256(
                text.encode("utf-8")
            ).hexdigest()
        for key in header_secret_keys:
            value = raw_header_map.get(key)
            text = "" if value is None else str(value)
            fingerprints[f"header::{key}"] = hashlib.sha256(
                text.encode("utf-8")
            ).hexdigest()

        args = [_redact_arg(str(a)) for a in (getattr(config, "args", ()) or ())]
        raw_command = getattr(config, "command", None)
        command: str | None = (
            _redact_arg(str(raw_command)) if raw_command else None
        )
        return {
            "client": _enum_value(getattr(config, "client_type", "")),
            "server_name": str(getattr(config, "server_name", "") or ""),
            "command": command,
            "args": args,
            "url": _redact_url(getattr(config, "url", None)),
            "transport": _enum_value(getattr(config, "transport_type", "")),
            "config_path": str(getattr(config, "config_path", "") or ""),
            "is_disabled": bool(getattr(config, "is_disabled", False)),
            "env": env_out,
            "env_secret_keys": env_secret_keys,
            "headers": headers_out,
            "header_secret_keys": header_secret_keys,
            "secret_fingerprints": fingerprints,
        }

    def build_snapshot(self) -> DriftSnapshot:
        """Build a canonical, redacted snapshot of all discovered configurations."""
        configs, scanned_files = self._discover()

        servers: dict[str, dict[str, Any]] = {}
        for config in configs:
            entry = self._server_entry(config)
            key = f"{entry['client']}::{entry['server_name']}"
            servers[key] = entry
        servers = {key: servers[key] for key in sorted(servers)}

        config_files: dict[str, dict[str, Any]] = {}
        for path_str in sorted(scanned_files):
            path = Path(path_str)
            try:
                stat_result = path.stat()
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                continue
            config_files[path_str] = {
                "mtime_ns": stat_result.st_mtime_ns,
                "size": stat_result.st_size,
                "sha256": digest,
            }

        canonical = json.dumps(servers, sort_keys=True, separators=(",", ":"))
        content_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

        return DriftSnapshot(
            timestamp=_now_iso(),
            sandbox_root=str(self.sandbox_root) if self.sandbox_root else None,
            servers=servers,
            content_hash=content_hash,
            config_files=config_files,
        )

    def diff(
        self,
        baseline: DriftSnapshot,
        current: DriftSnapshot,
        *,
        audit: bool = False,
    ) -> DriftReport:
        """Diff a current snapshot against a baseline and emit drift events."""
        events: list[DriftEvent] = []
        base_servers = baseline.servers or {}
        cur_servers = current.servers or {}

        for key in sorted(set(base_servers) | set(cur_servers)):
            base_entry = base_servers.get(key)
            cur_entry = cur_servers.get(key)

            if base_entry is None and cur_entry is not None:
                client, name = _split_key(key, cur_entry)
                events.append(
                    DriftEvent(
                        event_type=DriftEventType.SERVER_ADDED,
                        client=client,
                        server_name=name,
                        severity="MEDIUM",
                        message=f"Server '{name}' was added.",
                        details={"server_key": key},
                    )
                )
                if _secret_keys(cur_entry) or cur_entry.get(
                    "secret_fingerprints"
                ):
                    events.append(
                        DriftEvent(
                            event_type=DriftEventType.ENV_SECRET_EXPOSED,
                            client=client,
                            server_name=name,
                            severity="HIGH",
                            message=(
                                f"Server '{name}' exposes plaintext secrets."
                            ),
                            details={
                                "secret_keys": sorted(_secret_keys(cur_entry))
                            },
                        )
                    )
                continue

            if cur_entry is None and base_entry is not None:
                client, name = _split_key(key, base_entry)
                events.append(
                    DriftEvent(
                        event_type=DriftEventType.SERVER_REMOVED,
                        client=client,
                        server_name=name,
                        severity="LOW",
                        message=f"Server '{name}' was removed.",
                        details={"server_key": key},
                    )
                )
                continue

            assert base_entry is not None and cur_entry is not None
            client, name = _split_key(key, cur_entry)

            if _arg_mutated(base_entry, cur_entry):
                events.append(
                    DriftEvent(
                        event_type=DriftEventType.ARG_MUTATED,
                        client=client,
                        server_name=name,
                        severity="MEDIUM",
                        message=f"Server '{name}' invocation changed.",
                        details={
                            "baseline": _invocation(base_entry),
                            "current": _invocation(cur_entry),
                        },
                    )
                )

            if _permission_expanded(base_entry, cur_entry):
                events.append(
                    DriftEvent(
                        event_type=DriftEventType.PERMISSION_EXPANDED,
                        client=client,
                        server_name=name,
                        severity="HIGH",
                        message=f"Server '{name}' gained broader permissions.",
                        details={
                            "baseline_args": list(base_entry.get("args") or []),
                            "current_args": list(cur_entry.get("args") or []),
                        },
                    )
                )

            exposed = _newly_exposed_secrets(base_entry, cur_entry)
            if exposed:
                events.append(
                    DriftEvent(
                        event_type=DriftEventType.ENV_SECRET_EXPOSED,
                        client=client,
                        server_name=name,
                        severity="HIGH",
                        message=(
                            f"Server '{name}' exposes new plaintext secrets."
                        ),
                        details={
                            "secret_keys": sorted(
                                k.split("::", 1)[-1] for k in exposed
                            )
                        },
                    )
                )

        status = "DRIFT_DETECTED" if events else "NO_DRIFT"
        audit_summary = _build_audit_summary(events) if audit else None
        return DriftReport(
            status=status,
            events=events,
            timestamp=_now_iso(),
            baseline_hash=baseline.content_hash,
            current_hash=current.content_hash,
            audit_summary=audit_summary,
        )
