"""Span exporters with comprehensive secret scrubbing."""

from __future__ import annotations

import importlib.util
import json
import re
import threading
from contextlib import suppress
from pathlib import Path
from typing import Any

from verity.scanner.credential_patterns import (
    CREDENTIAL_VALUE_PATTERNS,
    PEM_PRIVATE_KEY_BLOCK_PATTERN,
    is_placeholder_value,
)
from verity.telemetry.spans import Span
from verity.viewer.activity import sanitize_activity_text

_REDACTED: str = "[REDACTED]"

_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "auth",
    "bearer",
    "cookie",
    "dsn",
    "credential",
    "private_key",
    "access_key",
)

_EXTRA_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)Bearer\s+[A-Za-z0-9._\-+/=]{6,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{10,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^:@\s]+:[^@\s]+@[^\s]+"),
)


def scrub_text(text: str) -> str:
    """Scrub credentials and control characters from arbitrary text."""
    if not text:
        return ""
    cleaned = PEM_PRIVATE_KEY_BLOCK_PATTERN.sub(_REDACTED, text)
    for pattern in _EXTRA_PATTERNS:
        cleaned = pattern.sub(_REDACTED, cleaned)
    cleaned = sanitize_activity_text(cleaned)
    for pattern in CREDENTIAL_VALUE_PATTERNS:
        cleaned = pattern.sub(_REDACTED, cleaned)
    return cleaned


def _is_sensitive_key(key: str) -> bool:
    """Return True when ``key`` looks like a credential field name."""
    lowered = key.lower()
    return any(token in lowered for token in _SENSITIVE_KEY_TOKENS)


def scrub_value(value: Any, *, key: str = "") -> Any:
    """Recursively scrub secrets from arbitrary structured span data."""
    if isinstance(value, str):
        if key and _is_sensitive_key(key) and not is_placeholder_value(value):
            return _REDACTED
        return scrub_text(value)
    if isinstance(value, dict):
        return {k: scrub_value(v, key=str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_value(v) for v in value]
    return value


def scrub_span_dict(span_dict: dict[str, Any]) -> dict[str, Any]:
    """Return a scrubbed copy of a serialized span payload."""
    return {
        "trace_id": span_dict.get("trace_id"),
        "span_id": span_dict.get("span_id"),
        "parent_span_id": span_dict.get("parent_span_id"),
        "traceparent": span_dict.get("traceparent"),
        "name": scrub_text(str(span_dict.get("name") or "")),
        "kind": span_dict.get("kind", "INTERNAL"),
        "start_time_ns": span_dict.get("start_time_ns"),
        "end_time_ns": span_dict.get("end_time_ns"),
        "duration_ms": span_dict.get("duration_ms"),
        "status": span_dict.get("status"),
        "attributes": scrub_value(span_dict.get("attributes") or {}),
        "events": scrub_value(span_dict.get("events") or []),
    }


class JsonlSpanExporter:
    """Append scrubbed spans as one compact JSON document per line."""

    def __init__(self, path: str | Path = "artifacts/traces.jsonl") -> None:
        """Create an exporter that appends spans to ``path``."""
        self.path = Path(path)
        self._lock = threading.Lock()

    def export(self, span: Span) -> None:
        """Append one scrubbed span as a compact JSON line."""
        payload = scrub_span_dict(span.to_dict())
        line = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")


def is_otel_available() -> bool:
    """Return True when the optional OpenTelemetry OTLP HTTP exporter is importable."""
    try:
        return (
            importlib.util.find_spec("opentelemetry.sdk.trace") is not None
            and importlib.util.find_spec(
                "opentelemetry.exporter.otlp.proto.http.trace_exporter"
            )
            is not None
        )
    except (ImportError, ValueError):
        return False


def _otel_attr_value(value: Any) -> Any:
    """Coerce a span attribute value into an OTel-safe scalar or sequence."""
    if isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, (list, tuple)):
        converted = [_otel_attr_value(v) for v in value]
        if all(isinstance(item, (str, bool, int, float)) for item in converted):
            return converted
        return [str(v) for v in value]
    return str(value)


class OtlpSpanExporter:
    """Best-effort OTLP/HTTP exporter; no-op when the ``otel`` extra is absent."""

    def __init__(self, endpoint: str, service_name: str = "verity-redteam-core") -> None:
        """Configure the exporter; wires the OTel SDK only when available."""
        self.endpoint = endpoint
        self.service_name = service_name
        self._provider: Any = None
        self._tracer: Any = None
        if is_otel_available():
            self._setup()

    def _setup(self) -> None:
        """Create the OTel tracer provider and batch span processor."""
        try:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import (
                OTLPSpanExporter,
            )
            from opentelemetry.sdk.resources import Resource
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor
        except ImportError:
            return
        try:
            provider = TracerProvider(
                resource=Resource.create({"service.name": self.service_name})
            )
            provider.add_span_processor(
                BatchSpanProcessor(OTLPSpanExporter(endpoint=self.endpoint))
            )
            self._provider = provider
            self._tracer = provider.get_tracer("verity.telemetry")
        except Exception:
            self._provider = None
            self._tracer = None

    @property
    def enabled(self) -> bool:
        """True only when the OpenTelemetry SDK and exporter are usable."""
        return self._tracer is not None

    def export(self, span: Span) -> bool:
        """Attempt to export ``span`` over OTLP; never raises."""
        if not self.enabled:
            return False
        try:
            attributes = {
                str(key): _otel_attr_value(value)
                for key, value in scrub_value(span.attributes).items()
            }
            otel_span = self._tracer.start_span(
                name=scrub_text(span.name), attributes=attributes
            )
            with suppress(Exception):
                from opentelemetry.trace import Status, StatusCode

                code = {
                    "OK": StatusCode.OK,
                    "ERROR": StatusCode.ERROR,
                }.get(span.status, StatusCode.UNSET)
                otel_span.set_status(Status(code))
            otel_span.end()
            return True
        except Exception:
            return False


class CompositeSpanExporter:
    """Forward every span to several exporters, isolating individual failures."""

    def __init__(self, exporters: list[Any]) -> None:
        """Store the child exporters to fan spans out to."""
        self._exporters = list(exporters)

    def export(self, span: Span) -> None:
        """Export ``span`` to every child, isolating individual failures."""
        for exporter in self._exporters:
            try:
                exporter.export(span)
            except Exception:
                continue
