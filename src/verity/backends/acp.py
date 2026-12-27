"""ACP (agent-client-protocol) execution backend over stdio JSON-RPC."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable, Iterator
from typing import Any

from verity.backends.models import StreamEvent, UnifiedRequest

try:  # pragma: no cover - optional at runtime for mocked tests
    import acp as _acp
except Exception:  # pragma: no cover
    _acp = None

ACP_PROTOCOL_VERSION = (
    getattr(_acp, "PROTOCOL_VERSION", 1) if _acp is not None else 1
)


class AcpDriver:
    """Protocol-like interface for ACP session lifecycle (mockable)."""

    async def initialize(self, protocol_version: int) -> None:  # pragma: no cover
        raise NotImplementedError

    async def session_new(self, cwd: str) -> str:  # pragma: no cover
        raise NotImplementedError

    async def session_prompt(
        self, session_id: str, prompt: str
    ) -> Any:  # pragma: no cover
        raise NotImplementedError

    async def session_cancel(
        self, session_id: str
    ) -> None:  # pragma: no cover
        raise NotImplementedError

    def stream_steps(self) -> Any:  # pragma: no cover
        raise NotImplementedError


class _LiveAcpDriver(AcpDriver):
    """Placeholder live driver; relies on an external ACP agent at runtime."""

    def __init__(
        self,
        name: str,
        request: UnifiedRequest,
        events: list[StreamEvent],
    ) -> None:
        self.name = name
        self.request = request
        self.events = events
        self._queue: asyncio.Queue[tuple[int, str] | None] = asyncio.Queue()
        self._session_steps = 0

    async def initialize(self, protocol_version: int) -> None:  # pragma: no cover
        return None

    async def session_new(self, cwd: str) -> str:  # pragma: no cover
        return f"live-{self.name}"

    async def session_prompt(
        self, session_id: str, prompt: str
    ) -> Any:  # pragma: no cover
        self._session_steps = 0
        await self._queue.put((0, prompt[:2000]))
        await self._queue.put(None)
        return None

    async def session_cancel(
        self, session_id: str
    ) -> None:  # pragma: no cover
        return None

    async def stream_steps(self):  # pragma: no cover
        while self._session_steps < self.request.budget.max_internal_steps:
            item = await self._queue.get()
            if item is None:
                break
            step_idx, text = item
            self._session_steps = step_idx + 1
            yield step_idx, text


class AcpExecutionBackend:
    """Drive an ACP-capable agent with session lifecycle & cancellation."""

    def __init__(
        self,
        *,
        prefixes: tuple[str, ...] = ("acp:",),
        driver_factory: Callable[[UnifiedRequest], AcpDriver] | None = None,
    ) -> None:
        self.prefixes = prefixes
        self._driver_factory = driver_factory

    def can_handle(self, target: str) -> bool:
        return any(target.startswith(p) for p in self.prefixes)

    def _name(self, target: str) -> str:
        for p in self.prefixes:
            if target.startswith(p):
                return target[len(p) :].strip()
        return target

    def _make_driver(
        self, request: UnifiedRequest, events: list[StreamEvent]
    ) -> Any:
        if self._driver_factory is not None:
            return self._driver_factory(request)
        return _LiveAcpDriver(self._name(request.target), request, events)

    async def arun(self, request: UnifiedRequest) -> list[StreamEvent]:
        events: list[StreamEvent] = []
        driver = self._make_driver(request, events)
        session_id: str | None = None
        step = 0
        completed = False
        cancelled = False
        try:
            await driver.initialize(ACP_PROTOCOL_VERSION)
            session_id = await driver.session_new(str(request.cwd or "."))
            await driver.session_prompt(session_id, request.prompt)
            budget = request.budget
            async for step_idx, text in driver.stream_steps():
                step = step_idx
                if step >= budget.max_internal_steps:
                    await driver.session_cancel(session_id)
                    events.append(
                        StreamEvent(
                            kind="cancelled",
                            data=text,
                            step_index=step,
                            metadata={"reason": "max_internal_steps"},
                        )
                    )
                    cancelled = True
                    break
                events.append(
                    StreamEvent(kind="text", data=text, step_index=step)
                )
            completed = True
        finally:
            if session_id is not None and not completed and not cancelled:
                with contextlib.suppress(Exception):
                    await driver.session_cancel(session_id)
        if completed and not cancelled:
            events.append(
                StreamEvent(kind="done", data="", step_index=step, metadata={})
            )
        return events

    def run(self, request: UnifiedRequest) -> Iterator[StreamEvent]:
        events = asyncio.run(self.arun(request))
        yield from events
