"""Zero-dependency W3C Trace Context primitives and Span model."""

from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

_TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_SPAN_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_ZERO_TRACE_ID = "0" * 32
_ZERO_SPAN_ID = "0" * 16

ATTR_SERVICE_NAME = "service.name"
ATTR_COMMAND = "verity.command"
ATTR_TARGET = "verity.target"
ATTR_STATUS_CODE = "verity.status_code"
ATTR_FINDINGS_COUNT = "verity.findings_count"
ATTR_OTEL_ENDPOINT = "verity.otel_endpoint"
ATTR_ERROR_TYPE = "exception.type"
ATTR_ERROR_MESSAGE = "exception.message"


def generate_trace_id() -> str:
    """Return a random 128-bit trace id as 32 lowercase hex chars (never all zeros)."""
    while True:
        token = secrets.token_hex(16)
        if token != _ZERO_TRACE_ID:
            return token


def generate_span_id() -> str:
    """Return a random 64-bit span id as 16 lowercase hex chars (never all zeros)."""
    while True:
        token = secrets.token_hex(8)
        if token != _ZERO_SPAN_ID:
            return token


def is_valid_trace_id(trace_id: str) -> bool:
    """Return True when ``trace_id`` is a valid 32-hex non-zero W3C trace id."""
    return bool(_TRACE_ID_RE.match(trace_id or "")) and trace_id != _ZERO_TRACE_ID


def is_valid_span_id(span_id: str) -> bool:
    """Return True when ``span_id`` is a valid 16-hex non-zero W3C span id."""
    return bool(_SPAN_ID_RE.match(span_id or "")) and span_id != _ZERO_SPAN_ID


def format_traceparent(trace_id: str, span_id: str, *, sampled: bool = True) -> str:
    """Build a W3C ``traceparent`` header value."""
    flags = "01" if sampled else "00"
    return f"00-{trace_id}-{span_id}-{flags}"


@dataclass
class Span:
    """Mutable W3C-compatible span record."""

    name: str
    trace_id: str = field(default_factory=generate_trace_id)
    span_id: str = field(default_factory=generate_span_id)
    parent_span_id: str | None = None
    kind: str = "INTERNAL"
    start_time_ns: int = field(default_factory=time.time_ns)
    end_time_ns: int | None = None
    status: str = "UNSET"
    attributes: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)

    def set_attribute(self, key: str, value: Any) -> None:
        """Set a span attribute."""
        self.attributes[key] = value

    def add_event(self, name: str, attributes: dict[str, Any] | None = None) -> None:
        """Append a timestamped event with optional attributes."""
        self.events.append(
            {
                "name": name,
                "time_ns": time.time_ns(),
                "attributes": dict(attributes or {}),
            }
        )

    def set_status(self, status: str, description: str | None = None) -> None:
        """Set the span status and optional human-readable description."""
        self.status = status.upper()
        if description is not None:
            self.attributes["status.description"] = description

    def end(self, end_time_ns: int | None = None) -> None:
        """Mark the span ended, defaulting to the current wall-clock time."""
        self.end_time_ns = end_time_ns if end_time_ns is not None else time.time_ns()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the span into a JSON-compatible dictionary."""
        duration_ms = 0.0
        if self.end_time_ns is not None:
            duration_ms = (self.end_time_ns - self.start_time_ns) / 1_000_000
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "traceparent": format_traceparent(self.trace_id, self.span_id),
            "name": self.name,
            "kind": self.kind,
            "start_time_ns": self.start_time_ns,
            "end_time_ns": self.end_time_ns,
            "duration_ms": round(duration_ms, 4),
            "status": self.status,
            "attributes": dict(self.attributes),
            "events": list(self.events),
        }
