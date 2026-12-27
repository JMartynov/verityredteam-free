"""Standalone execution backends: ACP + headless CLI adapters."""

from __future__ import annotations

from verity.backends.acp import AcpExecutionBackend
from verity.backends.cli_adapter import (
    HANG_PRONE_AGENTS,
    SUPPORTED_CLI_AGENTS,
    HeadlessCliBackend,
    terminate_process_tree,
)
from verity.backends.models import (
    ExecutionBackend,
    SandboxMode,
    SessionBudget,
    StreamEvent,
    TurnRecord,
    UnifiedRequest,
)

__all__ = [
    "HANG_PRONE_AGENTS",
    "SUPPORTED_CLI_AGENTS",
    "AcpExecutionBackend",
    "ExecutionBackend",
    "HeadlessCliBackend",
    "SandboxMode",
    "SessionBudget",
    "StreamEvent",
    "TurnRecord",
    "UnifiedRequest",
    "terminate_process_tree",
]
