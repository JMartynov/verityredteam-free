"""Deterministic, zero-mock tests for the stdlib W3C tracer."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest

from verity.telemetry.exporter import OtlpSpanExporter, is_otel_available
from verity.telemetry.spans import (
    Span,
    format_traceparent,
    generate_span_id,
    generate_trace_id,
    is_valid_span_id,
    is_valid_trace_id,
)
from verity.telemetry.tracer import Tracer, reset_tracer

_TRACEPARENT_RE = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")


@pytest.fixture(autouse=True)
def _reset_global_tracer() -> None:
    reset_tracer()
    yield
    reset_tracer()


def test_generate_ids_are_valid_w3c() -> None:
    trace_id = generate_trace_id()
    assert len(trace_id) == 32
    assert trace_id == trace_id.lower()
    assert trace_id != "0" * 32
    assert is_valid_trace_id(trace_id)

    span_id = generate_span_id()
    assert len(span_id) == 16
    assert span_id == span_id.lower()
    assert span_id != "0" * 16
    assert is_valid_span_id(span_id)

    traceparent = format_traceparent(trace_id, span_id)
    assert _TRACEPARENT_RE.match(traceparent)
    assert traceparent.endswith("-01")
    assert format_traceparent(trace_id, span_id, sampled=False).endswith("-00")

    assert not is_valid_trace_id("0" * 32)
    assert not is_valid_span_id("0" * 16)


def test_parent_child_linking_contextvars(tmp_path: Path) -> None:
    tracer = Tracer(enabled=True, trace_file=tmp_path / "traces.jsonl")
    assert tracer.current_span() is None

    with tracer.start_span("parent") as parent:
        assert parent is not None
        assert tracer.current_span() is parent
        with tracer.start_span("child") as child:
            assert child is not None
            assert child.trace_id == parent.trace_id
            assert child.parent_span_id == parent.span_id
            assert tracer.current_span() is child
        assert tracer.current_span() is parent
    assert tracer.current_span() is None


def test_disabled_tracer_performs_no_io(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    tracer = Tracer(enabled=False)
    with tracer.start_span("root") as span:
        assert span is None
    assert not (tmp_path / "artifacts").exists()


def test_jsonl_exporter_writes_valid_lines(tmp_path: Path) -> None:
    path = tmp_path / "traces.jsonl"
    tracer = Tracer(enabled=True, trace_file=path)
    with tracer.start_span("root", attributes={"foo": "bar"}) as span:
        assert span is not None
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    data = json.loads(lines[0])
    for key in (
        "trace_id",
        "span_id",
        "parent_span_id",
        "traceparent",
        "name",
        "start_time_ns",
        "end_time_ns",
        "duration_ms",
        "status",
        "attributes",
        "events",
    ):
        assert key in data
    assert data["status"] == "OK"
    assert data["name"] == "root"
    assert _TRACEPARENT_RE.match(data["traceparent"])


def test_secret_redaction(tmp_path: Path) -> None:
    path = tmp_path / "traces.jsonl"
    tracer = Tracer(enabled=True, trace_file=path)
    aws = "AKIAIOSFODNN7EXAMPLE"
    openai = "sk-proj-1234567890abcdefghijklmnop"
    gh = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
    bearer = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def"
    dsn = "postgresql://admin:supersecretpass@db.example.com:5432/prod"
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOg\n-----END RSA PRIVATE KEY-----"

    with tracer.start_span(
        "secret-span",
        attributes={
            "aws": aws,
            "openai": openai,
            "gh": gh,
            "auth": bearer,
            "dsn": dsn,
            "pem": pem,
            "api_key": "my-super-secret-value",
            "password": "hunter2",
            "token": "tok_abc123",
        },
    ) as span:
        assert span is not None
        span.add_event("log", {"msg": aws})

    text = path.read_text(encoding="utf-8")
    for leaked in (
        aws,
        openai,
        gh,
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def",
        "supersecretpass",
        "MIIBOg",
        "my-super-secret-value",
        "hunter2",
        "tok_abc123",
    ):
        assert leaked not in text


def test_exception_recording(tmp_path: Path) -> None:
    path = tmp_path / "traces.jsonl"
    tracer = Tracer(enabled=True, trace_file=path)
    secret = "sk-proj-1234567890abcdefghijklmnop"
    with pytest.raises(RuntimeError), tracer.start_span("boom") as span:
        assert span is not None
        raise RuntimeError(f"failed with token {secret}")

    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    data = json.loads(lines[0])
    assert data["status"] == "ERROR"
    assert secret not in json.dumps(data)
    message = data["attributes"].get("exception.message", "")
    assert "sk-proj" not in message
    assert data["attributes"].get("exception.type") == "RuntimeError"


def test_otlp_exporter_degrades_gracefully() -> None:
    assert isinstance(is_otel_available(), bool)
    exporter = OtlpSpanExporter(endpoint="http://127.0.0.1:4318/v1/traces")
    assert isinstance(exporter.enabled, bool)
    span = Span(name="unused")
    span.end()
    result = exporter.export(span)
    assert isinstance(result, bool)


def test_pyproject_declares_otel_extra() -> None:
    pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    optional = data["project"]["optional-dependencies"]
    assert "otel" in optional
    assert any("opentelemetry-api" in dep for dep in optional["otel"])
    required = data["project"].get("dependencies", [])
    assert not any("opentelemetry" in dep for dep in required)


def test_cli_parsers_accept_telemetry_flags() -> None:
    from verity.cli import build_parser

    parser = build_parser()
    endpoint = "http://127.0.0.1:4318/v1/traces"
    for sub in ("scan", "test", "serve"):
        args = parser.parse_args([sub, "--enable-telemetry", "--otel-endpoint", endpoint])
        assert args.enable_telemetry is True
        assert args.otel_endpoint == endpoint


def test_cli_disabled_telemetry_no_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from verity.cli import _cmd_test, build_parser

    monkeypatch.chdir(tmp_path)
    parser = build_parser()
    args = parser.parse_args(["test", "--sql", "SELECT 1", "--format", "json"])
    rc = _cmd_test(args)
    assert isinstance(rc, int)
    assert not (tmp_path / "artifacts" / "traces.jsonl").exists()


def test_cli_enabled_telemetry_writes_trace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from verity.cli import _cmd_test, build_parser

    monkeypatch.chdir(tmp_path)
    parser = build_parser()
    args = parser.parse_args(
        ["test", "--sql", "SELECT 1", "--format", "json", "--enable-telemetry"]
    )
    _cmd_test(args)
    trace_path = tmp_path / "artifacts" / "traces.jsonl"
    assert trace_path.exists()
    first = json.loads(trace_path.read_text(encoding="utf-8").splitlines()[0])
    assert first["name"] == "verity.test"
    assert first["attributes"].get("verity.command") == "test"
