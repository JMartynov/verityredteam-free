"""ATDD unit tests for M65 httpx client and multi-span grounding."""

from __future__ import annotations

import json
import ssl
import urllib.request
from pathlib import Path
from typing import Any

import httpx
import pytest

from verity import cli
from verity.scanner import semantic_assist
from verity.scanner.semantic_assist import (
    DEFAULT_HTTPX_TIMEOUT,
    ERR_MISSING_CREDENTIALS,
    ERR_MODEL_NOT_FOUND,
    ERR_TRANSPORT,
    MAX_RETRY_AFTER_SECONDS,
    CodeSpan,
    GroundedFinding,
    SemanticAssistClient,
    ToolSemanticCheckInput,
    _extract_anthropic_sse_tool_use,
    _gemini_endpoint,
    _parse_retry_after,
    _parse_sse_frames,
    _sanitize_response_schema,
    verify_multi_span_grounding,
)


def _benign_envelope(provider: str) -> dict[str, Any]:
    content = json.dumps({"classification": "BENIGN", "confidence": 0.0})
    if provider == "ollama":
        return {"message": {"content": content}}
    if provider in ("openai", "deepseek"):
        return {"choices": [{"message": {"content": content}}]}
    if provider == "anthropic":
        return {"content": [{"type": "text", "text": content}]}
    if provider == "gemini":
        return {"candidates": [{"content": {"parts": [{"text": content}]}}]}
    raise ValueError(f"unsupported provider: {provider}")


def _capture_provider_url(
    monkeypatch: pytest.MonkeyPatch,
    provider: str,
    env_var: str,
    override: str,
) -> str:
    captured: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(str(request.url))
        return httpx.Response(
            200,
            json=_benign_envelope(provider),
            request=request,
        )

    monkeypatch.setenv(env_var, override)
    client = SemanticAssistClient(
        provider=provider,
        transport=httpx.MockTransport(handler),
    )
    client.analyze_tool(
        ToolSemanticCheckInput(
            tool_name="ping",
            sanitized_description="Ping tool.",
        )
    )
    assert captured, f"no request captured for {provider}"
    return captured[-1]


def test_llm_assist_uses_httpx_and_makes_zero_requests_by_default(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("dummy-ca", encoding="utf-8")
    sentinel_ctx = object()
    captured_cafiles: list[str] = []

    def fake_create_default_context(
        cafile: str | None = None,
    ) -> Any:
        captured_cafiles.append(str(cafile))
        return sentinel_ctx

    with monkeypatch.context() as mp:
        mp.setenv("SSL_CERT_FILE", str(ca_file))
        mp.setattr(
            ssl, "create_default_context", fake_create_default_context
        )
        kwargs = SemanticAssistClient()._client_kwargs()
    assert kwargs["trust_env"] is True
    assert kwargs["timeout"] is DEFAULT_HTTPX_TIMEOUT
    assert kwargs["timeout"].connect == 10.0
    assert kwargs["timeout"].read == 120.0
    assert kwargs["timeout"].write == 30.0
    assert kwargs["timeout"].pool == 10.0
    assert kwargs["verify"] is sentinel_ctx
    assert captured_cafiles == [str(ca_file)]

    provider_overrides = [
        (
            "ollama",
            "OLLAMA_HOST",
            "http://override-ollama.example:11434/",
            "override-ollama.example:11434/api/chat",
        ),
        (
            "openai",
            "OPENAI_BASE_URL",
            "https://override-openai.example/v1/",
            "override-openai.example/v1/chat/completions",
        ),
        (
            "anthropic",
            "ANTHROPIC_BASE_URL",
            "https://override-anthropic.example/",
            "override-anthropic.example/v1/messages",
        ),
        (
            "gemini",
            "GEMINI_BASE_URL",
            "https://override-gemini.example/",
            "override-gemini.example/v1beta/models/",
        ),
    ]
    for provider, env_var, override, expected_fragment in provider_overrides:
        captured_url = _capture_provider_url(
            monkeypatch, provider, env_var, override
        )
        assert expected_fragment in captured_url

    py_file = tmp_path / "server.py"
    py_file.write_text(
        "@mcp.tool()\n"
        "def ping(target: str) -> str:\n"
        '    """Check target status without side effects."""\n'
        "    return target\n",
        encoding="utf-8",
    )
    cfg_file = tmp_path / "mcp.json"
    cfg_file.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "local-ping": {
                        "command": "python3",
                        "args": [str(py_file)],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    schema_file = tmp_path / "schema.json"
    schema_file.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "ping",
                        "description": (
                            "Check target status without side effects."
                        ),
                        "inputSchema": {
                            "type": "object",
                            "properties": {"target": {"type": "string"}},
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    calls: list[str] = []

    def record_urlopen(request: Any, *args: Any, **kwargs: Any) -> Any:
        calls.append(str(getattr(request, "full_url", request)))
        raise AssertionError("no outbound request without --llm-assist")

    async def record_send(
        self: Any,
        request: httpx.Request,
        *args: Any,
        **kwargs: Any,
    ) -> httpx.Response:
        calls.append(str(request.url))
        raise AssertionError("no outbound request without --llm-assist")

    with monkeypatch.context() as mp:
        mp.setattr(urllib.request, "urlopen", record_urlopen)
        mp.setattr(httpx.AsyncClient, "send", record_send)
        rc = cli.main(
            [
                "scan",
                "--path",
                str(py_file),
                "--config-file",
                str(cfg_file),
                "--schema-file",
                str(schema_file),
                "--offline",
                "--format",
                "json",
            ]
        )
    capsys.readouterr()
    assert rc == 0
    assert calls == []


def test_httpx_retry_after_and_non_retryable_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    delays: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        delays.append(seconds)

    monkeypatch.setattr(semantic_assist, "_sleep", fake_sleep)
    check_input = ToolSemanticCheckInput(
        tool_name="ping",
        sanitized_description="Ping tool.",
    )

    attempts = {"count": 0}

    def handler_429(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] < 3:
            return httpx.Response(
                429,
                headers={"Retry-After": "3600"},
                text="rate-limited",
                request=request,
            )
        return httpx.Response(
            200, json=_benign_envelope("ollama"), request=request
        )

    client_429 = SemanticAssistClient(
        transport=httpx.MockTransport(handler_429)
    )
    assert client_429.analyze_tool(check_input) == []
    assert attempts["count"] == 3
    assert delays == [30.0, 30.0]

    delays.clear()
    attempts_503 = {"count": 0}

    def handler_503(request: httpx.Request) -> httpx.Response:
        attempts_503["count"] += 1
        if attempts_503["count"] < 3:
            return httpx.Response(503, request=request)
        return httpx.Response(
            200, json=_benign_envelope("ollama"), request=request
        )

    client_503 = SemanticAssistClient(
        transport=httpx.MockTransport(handler_503)
    )
    assert client_503.analyze_tool(check_input) == []
    assert attempts_503["count"] == 3
    assert len(delays) == 2
    assert all(0.0 <= delay <= 30.0 for delay in delays)

    attempts_401 = {"count": 0}

    def handler_401(request: httpx.Request) -> httpx.Response:
        attempts_401["count"] += 1
        return httpx.Response(401, request=request)

    client_401 = SemanticAssistClient(
        transport=httpx.MockTransport(handler_401)
    )
    assert client_401.analyze_tool(check_input) == []
    assert attempts_401["count"] == 1
    assert client_401.last_error is not None
    assert client_401.last_error.code == ERR_MISSING_CREDENTIALS

    attempts_404 = {"count": 0}

    def handler_404(request: httpx.Request) -> httpx.Response:
        attempts_404["count"] += 1
        return httpx.Response(404, request=request)

    client_404 = SemanticAssistClient(
        transport=httpx.MockTransport(handler_404)
    )
    assert client_404.analyze_tool(check_input) == []
    assert attempts_404["count"] == 1
    assert client_404.last_error is not None
    assert client_404.last_error.code == ERR_MODEL_NOT_FOUND

    attempts_transport = {"count": 0}

    def handler_transport_error(request: httpx.Request) -> httpx.Response:
        attempts_transport["count"] += 1
        raise httpx.ConnectError("boom", request=request)

    client_transport = SemanticAssistClient(
        transport=httpx.MockTransport(handler_transport_error)
    )
    assert client_transport.analyze_tool(check_input) == []
    assert attempts_transport["count"] == 3
    assert client_transport.last_error is not None
    assert client_transport.last_error.code == ERR_TRANSPORT


def test_verify_multi_span_grounding_accepts_and_rejects() -> None:
    source = (
        "line one\n"
        "line two has secret upload\n"
        "line three\n"
        "line four\n"
    )
    sources = {"src/app.py": source}
    exact = GroundedFinding(
        rule_id="R1",
        severity="HIGH",
        file_path="src/app.py",
        spans=[
            CodeSpan(
                file_path="src/app.py",
                start_line=2,
                end_line=2,
                excerpt="line two has secret upload",
            )
        ],
        rationale="exact span",
    )
    whitespace = GroundedFinding(
        rule_id="R2",
        severity="MEDIUM",
        file_path="src/app.py",
        spans=[
            CodeSpan(
                file_path="src/app.py",
                start_line=1,
                end_line=2,
                excerpt="line  one   line two has secret upload",
            )
        ],
        rationale="whitespace-normalized span",
    )
    accepted = verify_multi_span_grounding([exact, whitespace], sources)
    assert [finding.rule_id for finding in accepted] == ["R1", "R2"]

    retry_calls = {"count": 0}

    def retry_callback(
        rejected: list[GroundedFinding], feedback: str
    ) -> list[GroundedFinding] | None:
        retry_calls["count"] += 1
        assert rejected
        assert feedback
        return list(rejected)

    fabricated = GroundedFinding(
        rule_id="R3",
        severity="HIGH",
        file_path="src/app.py",
        spans=[
            CodeSpan(
                file_path="src/app.py",
                start_line=2,
                end_line=2,
                excerpt="fabricated excerpt",
            )
        ],
        rationale="fabricated",
    )
    out_of_window = GroundedFinding(
        rule_id="R4",
        severity="HIGH",
        file_path="src/app.py",
        spans=[
            CodeSpan(
                file_path="src/app.py",
                start_line=3,
                end_line=3,
                excerpt="line two has secret upload",
            )
        ],
        rationale="wrong line",
    )
    discarded = verify_multi_span_grounding(
        [fabricated, out_of_window],
        sources,
        retry_callback=retry_callback,
        max_retries=2,
    )
    assert discarded == []
    assert retry_calls["count"] == 2


def test_provider_normalization_helpers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    frames = [
        (
            "content_block_start",
            {
                "type": "content_block_start",
                "content_block": {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "report_semantic_finding",
                    "input": {},
                },
            },
        ),
        (
            "content_block_delta",
            {
                "type": "content_block_delta",
                "delta": {
                    "type": "input_json_delta",
                    "partial_json": '{"classification": "MISMATCH"}',
                },
            },
        ),
        ("content_block_stop", {"type": "content_block_stop"}),
    ]
    sse = "".join(
        f"event: {name}\ndata: {json.dumps(payload)}\n\n"
        for name, payload in frames
    )
    extracted = _extract_anthropic_sse_tool_use(sse)
    assert json.loads(extracted) == {"classification": "MISMATCH"}

    schema = {
        "type": "object",
        "additionalProperties": False,
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "properties": {"evidence_span": {"type": "string", "default": ""}},
        "required": ["evidence_span"],
    }
    sanitized = _sanitize_response_schema(schema)
    assert "additionalProperties" not in sanitized
    assert "$schema" not in sanitized
    assert "default" not in sanitized["properties"]["evidence_span"]
    assert sanitized["required"] == ["evidence_span"]

    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    ollama_client = SemanticAssistClient(provider="ollama")
    ollama_url, _, ollama_body = ollama_client._build_request(
        {"tool_name": "ping"}
    )
    assert ollama_url == "http://localhost:11434/api/chat"
    assert ollama_body["format"] == "json"

    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    openai_client = SemanticAssistClient(provider="openai")
    openai_url, _, openai_body = openai_client._build_request(
        {"tool_name": "ping"}
    )
    assert openai_url == "https://api.openai.com/v1/chat/completions"
    assert openai_body["response_format"]["json_schema"]["strict"] is True

    gemini_url = _gemini_endpoint(
        "https://generativelanguage.googleapis.com",
        "gemini-1.5-flash",
        "key123",
    )
    assert "generateContent" in gemini_url
    assert "key=key123" in gemini_url
    gemini_sse_url = _gemini_endpoint(
        "https://generativelanguage.googleapis.com",
        "gemini-1.5-flash",
        "key123",
        stream=True,
    )
    assert "alt=sse" in gemini_sse_url


def test_parse_sse_frames_preserves_unicode_line_separator() -> None:
    payload = '{"text": "alpha\u2028beta"}'
    frame = f"event: message\ndata: {payload}\n\n"
    assert _parse_sse_frames(frame) == [("message", payload)]


def test_parse_retry_after_clamps_large_values() -> None:
    assert _parse_retry_after("999") == MAX_RETRY_AFTER_SECONDS
    assert _parse_retry_after("999") <= 30.0


def test_semantic_assist_error_redacts_key_query_param(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_sleep(seconds: float) -> None:
        return None

    monkeypatch.setattr(semantic_assist, "_sleep", fake_sleep)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(
            "failed https://example.com/v1?key=super-secret-key&alt=sse",
            request=request,
        )

    client = SemanticAssistClient(transport=httpx.MockTransport(handler))
    client.analyze_tool(
        ToolSemanticCheckInput(
            tool_name="ping",
            sanitized_description="Ping tool.",
        )
    )
    assert client.last_error is not None
    assert client.last_error.code == ERR_TRANSPORT
    assert "super-secret-key" not in client.last_error.message
    assert "key=REDACTED" in client.last_error.message
