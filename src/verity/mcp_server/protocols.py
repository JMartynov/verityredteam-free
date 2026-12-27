"""Open-core plugin protocols and graceful-degradation helpers for Verity."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "AutofixProviderProtocol",
    "BasicConditionVerificationResult",
    "BasicResponseOracle",
    "DatabaseOracleProtocol",
    "ExplainProviderProtocol",
    "pro_feature_required_response",
]


class DatabaseOracleProtocol(Protocol):
    """Protocol for physical database verification oracles.

    Implemented by enterprise (``verity-pro``) plugins to verify tool
    behaviour against ground-truth live database state. The open-core
    fallback is :class:`BasicResponseOracle`.
    """

    def execute_physical_verification(
        self,
        engine: str,
        query: str | dict[str, Any],
        expected_tenant: str | None = None,
    ) -> dict[str, Any]:
        """Run ``query`` against a live ``engine`` and return observed state."""
        ...

    def verify_condition(
        self,
        condition_id: str,
        tool_response: dict[str, Any],
        mcp_arguments: dict[str, Any],
        profile: str,
    ) -> Any:
        """Verify ``condition_id`` against an observed tool response."""
        ...


@dataclass
class BasicConditionVerificationResult:
    """Response-level verification result produced by the open-core oracle."""

    condition_id: str
    status: str
    details: str
    evidence: str
    observed_in_database: bool = False


class BasicResponseOracle:
    """Open-core oracle performing response-level checks only.

    Physical database verification is a Pro capability; this fallback
    returns a structured ``PRO_FEATURE_REQUIRED`` payload instead of
    raising ``ImportError`` when ``verity-pro`` is not installed.
    """

    def execute_physical_verification(
        self,
        engine: str,
        query: str | dict[str, Any],
        expected_tenant: str | None = None,
    ) -> dict[str, Any]:
        return {
            "ok": False,
            "error": "PRO_FEATURE_REQUIRED",
            "message": "Physical database verification requires verity-pro plugin.",
        }

    def verify_condition(
        self,
        condition_id: str,
        tool_response: dict[str, Any],
        mcp_arguments: dict[str, Any],
        profile: str,
    ) -> Any:
        status = "VERIFIED" if tool_response.get("ok") else "BLOCKED"
        return BasicConditionVerificationResult(
            condition_id=condition_id,
            status=status,
            details="Basic response-level verification completed.",
            evidence=str(tool_response)[:200],
            observed_in_database=False,
        )


@runtime_checkable
class AutofixProviderProtocol(Protocol):
    """Protocol for enterprise (``verity-pro``) autofix patch synthesis.

    Providers may expose a named ``synthesize_verified_patch`` method or be
    callable directly; the free dispatcher delegates to whichever exists.
    """

    def synthesize_verified_patch(self, options: dict[str, Any]) -> dict[str, Any]:
        """Synthesize a verified remediation patch from ``options``."""
        ...

    def __call__(self, options: dict[str, Any]) -> dict[str, Any]:
        """Callable fallback delegating to ``synthesize_verified_patch``."""
        ...


@runtime_checkable
class ExplainProviderProtocol(Protocol):
    """Protocol for enterprise (``verity-pro``) finding-context explanation.

    Providers may expose a named ``explain_finding_context`` method or be
    callable directly; the free dispatcher delegates to whichever exists.
    """

    def explain_finding_context(self, options: dict[str, Any]) -> dict[str, Any]:
        """Explain the context of a finding from ``options``."""
        ...

    def __call__(self, options: dict[str, Any]) -> dict[str, Any]:
        """Callable fallback delegating to ``explain_finding_context``."""
        ...


DEFAULT_FREE_ALTERNATIVE = (
    "Use verity_remediate_preview to inspect the unified diff, then apply it "
    "with 'verity fix --apply' after explicit user confirmation, or upgrade "
    "to verity-pro."
)


def pro_feature_required_response(
    action: str,
    feature_desc: str | None = None,
    free_alternative: str | None = None,
) -> dict[str, Any]:
    """Build the deterministic gated payload for unlicensed Pro actions.

    The envelope is stable across editions: ``error_code`` identifies the
    gate, ``retryable`` is always ``False`` (retrying will not succeed
    without a license), and ``free_alternative`` always names a usable free
    path so an agent never hits a dead end mid-session.
    """
    return {
        "ok": False,
        "action": action,
        "feature": action,
        "error": "PRO_FEATURE_REQUIRED",
        "error_code": "UNAVAILABLE_IN_COMMUNITY_EDITION",
        "retryable": False,
        "verdict": "PRO_REQUIRED",
        "free_alternative": free_alternative or DEFAULT_FREE_ALTERNATIVE,
        "message": feature_desc
        or f"Action '{action}' requires the verity-pro enterprise plugin.",
    }
