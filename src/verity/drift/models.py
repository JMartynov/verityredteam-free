"""Data models for continuous MCP configuration drift detection."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class DriftEventType(StrEnum):
    """Categories of configuration drift events."""

    SERVER_ADDED = "SERVER_ADDED"
    SERVER_REMOVED = "SERVER_REMOVED"
    ARG_MUTATED = "ARG_MUTATED"
    ENV_SECRET_EXPOSED = "ENV_SECRET_EXPOSED"
    PERMISSION_EXPANDED = "PERMISSION_EXPANDED"


@dataclass
class DriftEvent:
    """A single discrete drift event."""

    event_type: DriftEventType
    client: str
    server_name: str
    severity: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the event to a JSON-serializable dictionary."""
        return {
            "event_type": str(self.event_type.value),
            "client": self.client,
            "server_name": self.server_name,
            "severity": self.severity,
            "message": self.message,
            "details": self.details,
        }


@dataclass
class DriftSnapshot:
    """A canonical, redacted point-in-time snapshot of all discovered servers."""

    version: str = "1.0"
    timestamp: str = ""
    sandbox_root: str | None = None
    servers: dict[str, dict[str, Any]] = field(default_factory=dict)
    content_hash: str = ""
    config_files: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the snapshot to a JSON-serializable dictionary."""
        return {
            "version": self.version,
            "timestamp": self.timestamp,
            "sandbox_root": self.sandbox_root,
            "servers": copy.deepcopy(self.servers),
            "content_hash": self.content_hash,
            "config_files": copy.deepcopy(self.config_files),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DriftSnapshot:
        """Deserialize a snapshot, validating basic schema."""
        if not isinstance(data, dict):
            raise ValueError("Drift snapshot must be a JSON object")
        servers = data.get("servers") or {}
        if not isinstance(servers, dict):
            raise ValueError("Drift snapshot 'servers' must be an object")
        config_files = data.get("config_files") or {}
        if not isinstance(config_files, dict):
            config_files = {}
        return cls(
            version=str(data.get("version") or "1.0"),
            timestamp=str(data.get("timestamp") or ""),
            sandbox_root=data.get("sandbox_root"),
            servers=dict(servers),
            content_hash=str(data.get("content_hash") or ""),
            config_files=dict(config_files),
        )


@dataclass
class DriftReport:
    """Result of diffing a current snapshot against a baseline snapshot."""

    status: str
    events: list[DriftEvent] = field(default_factory=list)
    timestamp: str = ""
    baseline_hash: str = ""
    current_hash: str = ""
    audit_summary: dict[str, Any] | None = None

    @property
    def has_drift(self) -> bool:
        """Return True when at least one drift event was detected."""
        return bool(self.events)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report to a JSON-serializable dictionary."""
        payload: dict[str, Any] = {
            "status": self.status,
            "has_drift": self.has_drift,
            "events": [event.to_dict() for event in self.events],
            "timestamp": self.timestamp,
            "baseline_hash": self.baseline_hash,
            "current_hash": self.current_hash,
        }
        if self.audit_summary is not None:
            payload["audit_summary"] = self.audit_summary
        return payload
