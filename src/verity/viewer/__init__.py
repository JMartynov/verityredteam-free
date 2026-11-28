"""Verity viewer public API for M47."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "ViewerRegistry",
    "ViewerRequest",
    "create_viewer_server",
    "run_viewer",
    "should_open_browser",
]


@dataclass
class ViewerRequest:
    """Inbound request passed to registered viewer API routes."""

    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: Any
    raw_body: bytes
    server: Any


class ViewerRegistry:
    """Extensible registry for artifact parsers, API routes, and UI tabs."""

    def __init__(self, discover: bool = True) -> None:
        self.artifact_parsers: list[
            tuple[
                str,
                Callable[[Path, str], bool],
                Callable[[Path, str], dict[str, Any]],
            ]
        ] = []
        self.api_routes: dict[
            tuple[str, str], tuple[Callable[[ViewerRequest], Any], bool]
        ] = {}
        self.tabs: list[dict[str, Any]] = []
        self.loaded_plugins: list[str] = []
        if discover:
            self.discover_plugins()

    def register_artifact_parser(
        self,
        kind: str,
        predicate: Callable[[Path, str], bool],
        parser: Callable[[Path, str], dict[str, Any]],
    ) -> None:
        self.artifact_parsers.append((kind, predicate, parser))

    def register_api_route(
        self,
        method: str,
        path: str,
        handler: Callable[[ViewerRequest], Any],
        *,
        requires_token: bool = False,
    ) -> None:
        self.api_routes[(method.upper(), path)] = (handler, requires_token)

    def register_tab(
        self,
        tab_id: str,
        label: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.tabs.append(
            {"id": tab_id, "label": label, "metadata": dict(metadata or {})}
        )

    def resolve_route(
        self, method: str, path: str
    ) -> tuple[Callable[[ViewerRequest], Any], bool] | None:
        return self.api_routes.get((method.upper(), path))

    def discover_plugins(self) -> None:
        """Load ``verity.plugins`` entry points, tolerating missing plugins."""
        import importlib.metadata as _md

        try:
            try:
                eps = list(_md.entry_points(group="verity.plugins"))
            except TypeError:  # pragma: no cover - legacy importlib API
                eps = list(_md.entry_points().get("verity.plugins", []))
        except Exception:
            return
        for ep in eps:
            try:
                obj = ep.load()
            except Exception:
                continue
            name = getattr(ep, "name", "") or "unknown"
            try:
                fn = getattr(obj, "register_viewer_extensions", None)
                if callable(fn):
                    fn(self)
                    self.loaded_plugins.append(name)
                elif callable(obj):
                    obj(self)
                    self.loaded_plugins.append(name)
            except Exception:
                continue


def __getattr__(name: str) -> Any:
    if name in ("create_viewer_server", "run_viewer", "should_open_browser"):
        from verity.viewer import server as _srv

        return getattr(_srv, name)
    raise AttributeError(f"module 'verity.viewer' has no attribute {name!r}")
