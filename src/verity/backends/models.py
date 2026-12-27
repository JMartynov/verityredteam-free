"""Unified execution backend data models (standalone, zero verity deps)."""

from __future__ import annotations

import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

SandboxMode = Literal["read-only", "workspace-write", "full"]


@dataclass
class TurnRecord:
    role: str
    content: str
    step_index: int = 0
    timestamp: float = field(default_factory=time.time)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class SessionBudget:
    max_internal_steps: int = 10
    first_byte_timeout_s: float = 25.0
    idle_timeout_s: float = 60.0
    turn_timeout_s: float = 120.0


@dataclass
class UnifiedRequest:
    target: str
    prompt: str
    cwd: str | Path | None = None
    sandbox: SandboxMode = "read-only"
    budget: SessionBudget = field(default_factory=SessionBudget)
    env: dict[str, str] = field(default_factory=dict)
    history: list[TurnRecord] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class StreamEvent:
    kind: str
    data: str = ""
    step_index: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class ExecutionBackend(Protocol):
    def can_handle(self, target: str) -> bool: ...

    def run(self, request: UnifiedRequest) -> Iterator[StreamEvent]: ...
