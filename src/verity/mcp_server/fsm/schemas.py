"""Pure-stdlib payload schemas and validators for the in-server FSM workflow gatekeeper."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

_MCP_TYPE_VALUES: tuple[str, ...] = ("stdio", "sse", "stream")


@dataclass
class Step1DetectTypePayload:
    """Payload for the ``DETECT_TYPE`` step."""

    mcp_type: Literal["stdio", "sse", "stream"]
    manifest_path: str
    command: str | None = None
    args: list[str] | None = None

    @classmethod
    def json_schema(cls) -> dict[str, Any]:
        """Return the JSON Schema describing this payload."""
        return {
            "type": "object",
            "properties": {
                "mcp_type": {"type": "string", "enum": list(_MCP_TYPE_VALUES)},
                "manifest_path": {"type": "string", "minLength": 1},
                "command": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["mcp_type", "manifest_path"],
        }


@dataclass
class Step2ClassifyCapabilitiesPayload:
    """Payload for the ``CLASSIFY_*`` capability classification steps."""

    tools_count: int
    resources_count: int
    prompts_count: int
    requires_network: bool
    requires_filesystem: bool

    @classmethod
    def json_schema(cls) -> dict[str, Any]:
        """Return the JSON Schema describing this payload."""
        return {
            "type": "object",
            "properties": {
                "tools_count": {"type": "integer", "minimum": 0},
                "resources_count": {"type": "integer", "minimum": 0},
                "prompts_count": {"type": "integer", "minimum": 0},
                "requires_network": {"type": "boolean"},
                "requires_filesystem": {"type": "boolean"},
            },
            "required": [
                "tools_count",
                "resources_count",
                "prompts_count",
                "requires_network",
                "requires_filesystem",
            ],
        }


@dataclass
class Step3SecurityAuditPayload:
    """Payload for the ``AUDIT_*`` security audit steps."""

    cwe_findings: list[str]
    permission_boundary_score: int
    untrusted_sinks: list[str]

    @classmethod
    def json_schema(cls) -> dict[str, Any]:
        """Return the JSON Schema describing this payload."""
        return {
            "type": "object",
            "properties": {
                "cwe_findings": {"type": "array", "items": {"type": "string"}},
                "permission_boundary_score": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 10,
                },
                "untrusted_sinks": {"type": "array", "items": {"type": "string"}},
            },
            "required": [
                "cwe_findings",
                "permission_boundary_score",
                "untrusted_sinks",
            ],
        }


@dataclass
class Step4RemediationPayload:
    """Payload for the ``REMEDIATION_PLAN`` step."""

    remediation_steps: list[str]
    patch_diff: str | None = None

    @classmethod
    def json_schema(cls) -> dict[str, Any]:
        """Return the JSON Schema describing this payload."""
        return {
            "type": "object",
            "properties": {
                "remediation_steps": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "patch_diff": {"type": "string"},
            },
            "required": ["remediation_steps"],
        }


STEP_SCHEMA_MAP: dict[str, type[Any]] = {
    "DETECT_TYPE": Step1DetectTypePayload,
    "CLASSIFY_STDIO": Step2ClassifyCapabilitiesPayload,
    "CLASSIFY_SSE": Step2ClassifyCapabilitiesPayload,
    "AUDIT_LOCAL_PERMISSIONS": Step3SecurityAuditPayload,
    "AUDIT_NETWORK_SECURITY": Step3SecurityAuditPayload,
    "REMEDIATION_PLAN": Step4RemediationPayload,
}


def get_step_schema(step_name: str) -> dict[str, Any]:
    """Return the JSON Schema for ``step_name``."""
    payload_cls = STEP_SCHEMA_MAP.get(step_name)
    if payload_cls is None:
        raise ValueError(f"Unknown workflow step: {step_name}")
    return payload_cls.json_schema()


def _validate_step1(payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    normalized: dict[str, Any] = {}

    if "mcp_type" not in payload:
        errors.append("mcp_type: Field required")
    else:
        value = payload["mcp_type"]
        if not isinstance(value, str) or value not in _MCP_TYPE_VALUES:
            errors.append("mcp_type: Input should be 'stdio', 'sse' or 'stream'")
        else:
            normalized["mcp_type"] = value

    if "manifest_path" not in payload:
        errors.append("manifest_path: Field required")
    else:
        value = payload["manifest_path"]
        if not isinstance(value, str) or not value:
            errors.append("manifest_path: Input should be a valid non-empty string")
        else:
            normalized["manifest_path"] = value

    if "command" in payload and payload["command"] is not None:
        if not isinstance(payload["command"], str):
            errors.append("command: Input should be a valid string")
        else:
            normalized["command"] = payload["command"]

    if "args" in payload and payload["args"] is not None:
        args = payload["args"]
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            errors.append("args: Input should be a valid list of strings")
        else:
            normalized["args"] = list(args)

    return normalized, errors


def _validate_step2(payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    normalized: dict[str, Any] = {}

    for name in ("tools_count", "resources_count", "prompts_count"):
        if name not in payload:
            errors.append(f"{name}: Field required")
            continue
        value = payload[name]
        if isinstance(value, bool) or not isinstance(value, int):
            errors.append(f"{name}: Input should be a valid integer")
        elif value < 0:
            errors.append(f"{name}: Input should be greater than or equal to 0")
        else:
            normalized[name] = value

    for name in ("requires_network", "requires_filesystem"):
        if name not in payload:
            errors.append(f"{name}: Field required")
            continue
        value = payload[name]
        if not isinstance(value, bool):
            errors.append(f"{name}: Input should be a valid boolean")
        else:
            normalized[name] = value

    return normalized, errors


def _validate_step3(payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    normalized: dict[str, Any] = {}

    for name in ("cwe_findings", "untrusted_sinks"):
        if name not in payload:
            errors.append(f"{name}: Field required")
            continue
        value = payload[name]
        if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
            errors.append(f"{name}: Input should be a valid list of strings")
        else:
            normalized[name] = list(value)

    if "permission_boundary_score" not in payload:
        errors.append("permission_boundary_score: Field required")
    else:
        value = payload["permission_boundary_score"]
        if isinstance(value, bool) or not isinstance(value, int):
            errors.append("permission_boundary_score: Input should be a valid integer")
        elif not (1 <= value <= 10):
            errors.append("permission_boundary_score: Input should be between 1 and 10")
        else:
            normalized["permission_boundary_score"] = value

    return normalized, errors


def _validate_step4(payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    normalized: dict[str, Any] = {}

    if "remediation_steps" not in payload:
        errors.append("remediation_steps: Field required")
    else:
        value = payload["remediation_steps"]
        if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
            errors.append("remediation_steps: Input should be a valid list of strings")
        else:
            normalized["remediation_steps"] = list(value)

    if "patch_diff" in payload and payload["patch_diff"] is not None:
        if not isinstance(payload["patch_diff"], str):
            errors.append("patch_diff: Input should be a valid string")
        else:
            normalized["patch_diff"] = payload["patch_diff"]

    return normalized, errors


def validate_step_payload(
    step_name: str, payload: dict[str, Any]
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Validate ``payload`` against the schema for ``step_name``.

    Returns ``(ok, normalized_payload, error_message)``.
    """
    if not isinstance(step_name, str) or step_name not in STEP_SCHEMA_MAP:
        return False, None, f"Unknown step: {step_name}"

    if not isinstance(payload, dict):
        return False, None, "payload: Input should be a valid dictionary"

    if step_name == "DETECT_TYPE":
        normalized, errors = _validate_step1(payload)
    elif step_name in ("CLASSIFY_STDIO", "CLASSIFY_SSE"):
        normalized, errors = _validate_step2(payload)
    elif step_name in ("AUDIT_LOCAL_PERMISSIONS", "AUDIT_NETWORK_SECURITY"):
        normalized, errors = _validate_step3(payload)
    else:
        normalized, errors = _validate_step4(payload)

    if errors:
        return False, None, "; ".join(errors)
    return True, normalized, None
