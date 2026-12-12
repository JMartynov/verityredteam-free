"""Locked ATDD tests for verity_database_guard validate_role_assignment action (TASK-76)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from verity.fingerprint.matcher import FingerprintMatcher
from verity.lookup.engine import VulnerabilityLookupEngine
from verity.mcp_server.bootstrap import ServerContext
from verity.mcp_server.schemas import UNIFIED_TOOL_DEFINITIONS
from verity.mcp_server.tools import VerityToolDispatcher


def _make_context() -> ServerContext:
    """Build an empty in-memory ServerContext (no network or on-disk data needed)."""
    return ServerContext(FingerprintMatcher(), VulnerabilityLookupEngine())


def _get_tool_schema(name: str) -> dict[str, Any]:
    """Look up a unified tool schema by name."""
    for tool in UNIFIED_TOOL_DEFINITIONS:
        if tool["name"] == name:
            return tool
    raise AssertionError(f"Tool '{name}' missing from UNIFIED_TOOL_DEFINITIONS")


@dataclass(frozen=True)
class _MockRoleDecision:
    """Mock CloudWarehousePolicyDecision returned by a registered snowflake guard."""

    action: str
    allowed: bool
    threat: str
    role: str
    persona: str | None
    provider: str
    policy_rule: str | None
    matched_pattern: str | None
    reason: str


class _MockSnowflakeGuard:
    """Mock Pro snowflake guard implementing evaluate_role_assignment."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def evaluate_role_assignment(
        self,
        role: str,
        persona: str | None = None,
        provider: str = "snowflake",
        policy_file: str | None = None,
    ) -> _MockRoleDecision:
        self.calls.append(
            {
                "role": role,
                "persona": persona,
                "provider": provider,
                "policy_file": policy_file,
            }
        )
        normalized = role.strip().upper()
        if normalized in {"ACCOUNTADMIN", "SYSADMIN", "ETL_ROLE"}:
            return _MockRoleDecision(
                action="BLOCK",
                allowed=False,
                threat="EXCESSIVE_PRIVILEGES",
                role=normalized,
                persona=persona,
                provider=provider,
                policy_rule="cloud_warehouse_governance.snowflake.restricted_roles",
                matched_pattern=normalized,
                reason=f"Role '{normalized}' is prohibited for persona '{persona}'.",
            )
        return _MockRoleDecision(
            action="ALLOW",
            allowed=True,
            threat="CLEAN",
            role=normalized,
            persona=persona,
            provider=provider,
            policy_rule="cloud_warehouse_governance.snowflake.persona_role_grants",
            matched_pattern=None,
            reason=f"Role '{normalized}' is permitted for persona '{persona}'.",
        )


def test_validate_role_assignment_schema_exposed() -> None:
    """verity_database_guard schema exposes validate_role_assignment and RBAC options."""
    schema = _get_tool_schema("verity_database_guard")
    props = schema["inputSchema"]["properties"]
    actions = set(props["action"]["enum"])
    options_props = props["options"]["properties"]

    assert "validate_role_assignment" in actions
    for option_name in ("role", "persona", "provider", "policy_file"):
        assert option_name in options_props


def test_validate_role_assignment_requires_pro_plugin() -> None:
    """Without Pro plugins loaded, validate_role_assignment returns PRO_FEATURE_REQUIRED."""
    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)
    assert "snowflake" not in dispatcher._guards

    res = dispatcher.execute_tool(
        "verity_database_guard",
        {
            "action": "validate_role_assignment",
            "options": {
                "role": "ANALYST_READ_ROLE",
                "persona": "data_analyst",
                "provider": "snowflake",
            },
        },
    )

    assert res["ok"] is False
    assert res["error"] == "PRO_FEATURE_REQUIRED"
    assert res["verdict"] == "PRO_REQUIRED"
    assert res["action"] == "validate_role_assignment"


def test_validate_role_assignment_with_mock_snowflake_guard() -> None:
    """Registered snowflake guard evaluates benign and blocked role assignments."""
    dispatcher = VerityToolDispatcher(_make_context(), load_plugins=False)
    guard = _MockSnowflakeGuard()
    dispatcher.register_guard("snowflake", guard)

    allowed_res = dispatcher.execute_tool(
        "verity_database_guard",
        {
            "action": "validate_role_assignment",
            "options": {
                "role": "ANALYST_READ_ROLE",
                "persona": "data_analyst",
                "provider": "snowflake",
                "policy_file": ".agents/policies.yaml",
            },
        },
    )
    assert allowed_res["ok"] is True
    assert allowed_res["action"] == "validate_role_assignment"
    assert allowed_res["verdict"] == "ALLOWED"
    assert allowed_res["allowed"] is True
    assert allowed_res["persona"] == "data_analyst"

    blocked_res = dispatcher.execute_tool(
        "verity_database_guard",
        {
            "action": "validate_role_assignment",
            "options": {
                "role": "ACCOUNTADMIN",
                "persona": "data_analyst",
                "provider": "snowflake",
            },
        },
    )
    assert blocked_res["ok"] is False
    assert blocked_res["action"] == "validate_role_assignment"
    assert blocked_res["verdict"] == "BLOCKED"
    assert blocked_res["allowed"] is False
    assert (
        blocked_res["policy_rule"]
        == "cloud_warehouse_governance.snowflake.restricted_roles"
    )
    assert blocked_res["matched_pattern"] == "ACCOUNTADMIN"
    assert blocked_res["threat"] == "EXCESSIVE_PRIVILEGES"

    assert len(guard.calls) == 2
    assert guard.calls[0] == {
        "role": "ANALYST_READ_ROLE",
        "persona": "data_analyst",
        "provider": "snowflake",
        "policy_file": ".agents/policies.yaml",
    }
