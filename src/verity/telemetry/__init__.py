"""Zero-dependency W3C OpenTelemetry-compatible tracing for Verity."""

from __future__ import annotations

from verity.telemetry.exporter import (
    CompositeSpanExporter,
    JsonlSpanExporter,
    OtlpSpanExporter,
    is_otel_available,
    scrub_span_dict,
    scrub_text,
    scrub_value,
)
from verity.telemetry.spans import (
    ATTR_COMMAND,
    ATTR_ERROR_MESSAGE,
    ATTR_ERROR_TYPE,
    ATTR_FINDINGS_COUNT,
    ATTR_OTEL_ENDPOINT,
    ATTR_SERVICE_NAME,
    ATTR_STATUS_CODE,
    ATTR_TARGET,
    Span,
    format_traceparent,
    generate_span_id,
    generate_trace_id,
    is_valid_span_id,
    is_valid_trace_id,
)
from verity.telemetry.tracer import (
    Tracer,
    configure_tracer,
    get_tracer,
    reset_tracer,
)

__all__ = [
    "ATTR_COMMAND",
    "ATTR_ERROR_MESSAGE",
    "ATTR_ERROR_TYPE",
    "ATTR_FINDINGS_COUNT",
    "ATTR_OTEL_ENDPOINT",
    "ATTR_SERVICE_NAME",
    "ATTR_STATUS_CODE",
    "ATTR_TARGET",
    "CompositeSpanExporter",
    "JsonlSpanExporter",
    "OtlpSpanExporter",
    "Span",
    "Tracer",
    "configure_tracer",
    "format_traceparent",
    "generate_span_id",
    "generate_trace_id",
    "get_tracer",
    "is_otel_available",
    "is_valid_span_id",
    "is_valid_trace_id",
    "reset_tracer",
    "scrub_span_dict",
    "scrub_text",
    "scrub_value",
]
