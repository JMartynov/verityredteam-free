"""Zero-dependency W3C-compatible tracer with contextvars propagation."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar, Token
from pathlib import Path
from typing import Any

from verity.telemetry.exporter import (
    CompositeSpanExporter,
    JsonlSpanExporter,
    OtlpSpanExporter,
    scrub_text,
)
from verity.telemetry.spans import (
    ATTR_ERROR_MESSAGE,
    ATTR_ERROR_TYPE,
    ATTR_OTEL_ENDPOINT,
    ATTR_SERVICE_NAME,
    Span,
)

_CURRENT_SPAN: ContextVar[Span | None] = ContextVar("verity_current_span", default=None)
_DEFAULT_TRACE_FILE: str = "artifacts/traces.jsonl"


class Tracer:
    """Minimal W3C tracer producing scrubbed JSONL and optional OTLP spans."""

    def __init__(
        self,
        service_name: str = "verity-redteam-core",
        *,
        enabled: bool = False,
        exporter: Any = None,
        otel_endpoint: str | None = None,
        trace_file: str | Path = _DEFAULT_TRACE_FILE,
    ) -> None:
        """Create a tracer; no exporter is built until a span is exported."""
        self.service_name = service_name
        self.enabled = enabled
        self._exporter = exporter
        self._otel_endpoint = otel_endpoint
        self._trace_file = Path(trace_file)

    def _build_exporter(self) -> Any:
        """Lazily create the JSONL (and optional OTLP) exporter chain."""
        exporters: list[Any] = []
        if self._exporter is not None:
            exporters.append(self._exporter)
        else:
            exporters.append(JsonlSpanExporter(self._trace_file))
        if self._otel_endpoint:
            exporters.append(
                OtlpSpanExporter(self._otel_endpoint, self.service_name)
            )
        if not exporters:
            return None
        if len(exporters) == 1:
            return exporters[0]
        return CompositeSpanExporter(exporters)

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        kind: str = "INTERNAL",
        attributes: dict[str, Any] | None = None,
    ) -> Iterator[Span | None]:
        """Yield the active span; yields ``None`` with zero overhead when disabled."""
        if not self.enabled:
            yield None
            return

        parent = _CURRENT_SPAN.get()
        if parent is not None:
            span = Span(
                name=name,
                trace_id=parent.trace_id,
                parent_span_id=parent.span_id,
                kind=kind,
            )
        else:
            span = Span(name=name, kind=kind)

        span.set_attribute(ATTR_SERVICE_NAME, self.service_name)
        if self._otel_endpoint:
            span.set_attribute(ATTR_OTEL_ENDPOINT, scrub_text(self._otel_endpoint))
        if attributes:
            for key, value in attributes.items():
                span.set_attribute(str(key), value)

        token: Token[Span | None] = _CURRENT_SPAN.set(span)
        try:
            yield span
        except BaseException as exc:
            span.set_attribute(ATTR_ERROR_TYPE, type(exc).__name__)
            span.set_attribute(ATTR_ERROR_MESSAGE, scrub_text(str(exc)))
            span.set_status("ERROR", scrub_text(str(exc)))
            span.end()
            self._export(span)
            raise
        else:
            if span.status == "UNSET":
                span.set_status("OK")
            if span.end_time_ns is None:
                span.end()
            self._export(span)
        finally:
            _CURRENT_SPAN.reset(token)

    def _export(self, span: Span) -> None:
        """Send a finished span to the exporter, swallowing export failures."""
        exporter = self._exporter
        if exporter is None:
            exporter = self._build_exporter()
            self._exporter = exporter
        if exporter is None:
            return
        with suppress(Exception):
            exporter.export(span)

    def current_span(self) -> Span | None:
        """Return the span currently bound in the active context, if any."""
        return _CURRENT_SPAN.get()


_TRACER: Tracer | None = None
_TRACER_LOCK = threading.Lock()


def get_tracer() -> Tracer:
    """Return the process-wide tracer, creating a disabled default if needed."""
    global _TRACER
    if _TRACER is None:
        with _TRACER_LOCK:
            if _TRACER is None:
                _TRACER = Tracer(enabled=False)
    return _TRACER


def configure_tracer(
    *,
    enabled: bool = False,
    trace_file: str | Path = _DEFAULT_TRACE_FILE,
    otel_endpoint: str | None = None,
    service_name: str = "verity-redteam-core",
) -> Tracer:
    """Replace the process-wide tracer with a fresh configuration."""
    global _TRACER
    with _TRACER_LOCK:
        _TRACER = Tracer(
            service_name=service_name,
            enabled=enabled,
            otel_endpoint=otel_endpoint,
            trace_file=trace_file,
        )
    return _TRACER


def reset_tracer() -> None:
    """Discard the process-wide tracer (primarily for tests)."""
    global _TRACER
    with _TRACER_LOCK:
        _TRACER = None
