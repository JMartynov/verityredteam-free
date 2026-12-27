"""Concurrent discovery of locally authenticated coding CLIs and Ollama."""

from __future__ import annotations

import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from verity.backends.cli_adapter import SUPPORTED_CLI_AGENTS

VERSION_TIMEOUT_SECONDS = 1.5
OLLAMA_TIMEOUT_SECONDS = 0.25
PROBE_CACHE_TTL_SECONDS = 300
CACHE_NAMESPACE = "cli_agents"
OLLAMA_TAGS_URL = "http://127.0.0.1:11434/api/tags"

AUTH_ENV_BY_AGENT: dict[str, tuple[str, ...]] = {
    "claude": ("ANTHROPIC_API_KEY",),
    "codex": ("OPENAI_API_KEY",),
    "gemini": ("GEMINI_API_KEY",),
    "opencode": ("OPENAI_API_KEY", "ANTHROPIC_API_KEY"),
    "aider": ("OPENAI_API_KEY", "ANTHROPIC_API_KEY"),
    "cursor-agent": ("CURSOR_API_KEY", "OPENAI_API_KEY"),
    "agy": ("OPENAI_API_KEY", "ANTHROPIC_API_KEY"),
}
AUTH_FILE_BY_AGENT: dict[str, tuple[str, ...]] = {
    "claude": ("~/.claude",),
    "codex": ("~/.codex",),
    "gemini": ("~/.gemini",),
    "opencode": ("~/.config/opencode",),
}


class TargetStatus(StrEnum):
    NOT_INSTALLED = "NOT_INSTALLED"
    BROKEN_SHIM = "BROKEN_SHIM"
    NEEDS_AUTH = "NEEDS_AUTH"
    READY_UNVERIFIED = "READY_UNVERIFIED"
    VERIFIED = "VERIFIED"
    AUTH_FAILED = "AUTH_FAILED"
    HANG_PRONE = "HANG_PRONE"


@dataclass
class TargetProbe:
    target_id: str
    name: str
    kind: str
    status: TargetStatus
    binary_path: str | None = None
    version: str | None = None
    auth_configured: bool = False
    auth_source: str | None = None
    models: list[str] = field(default_factory=list)
    error: str | None = None
    cached: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "name": self.name,
            "kind": self.kind,
            "status": self.status.value,
            "binary_path": self.binary_path,
            "version": self.version,
            "auth_configured": self.auth_configured,
            "auth_source": self.auth_source,
            "models": list(self.models),
            "error": self.error,
            "cached": self.cached,
        }


def _get_platform(platform: str | None = None) -> str:
    return platform or sys.platform


def get_fallback_bin_dirs(
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
) -> list[Path]:
    """Return OS-aware fallback bin dirs (PATH misses, GUI launches, etc.)."""
    platform = _get_platform(platform)
    env = dict(env if env is not None else os.environ)
    home = Path(
        env.get("HOME") or env.get("USERPROFILE") or "~"
    ).expanduser()
    if platform == "win32":
        local = env.get("LOCALAPPDATA") or str(home / "AppData" / "Local")
        appdata = env.get("APPDATA") or str(home / "AppData" / "Roaming")
        return [
            Path(local) / "Programs",
            Path(appdata) / "npm",
        ]
    return [
        home / ".local" / "bin",
        home / ".npm-global" / "bin",
        home / ".cargo" / "bin",
        home / "go" / "bin",
    ]


def resolve_agent_binary(
    name: str,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> str | None:
    env = dict(env if env is not None else os.environ)
    found = shutil.which(name, path=env.get("PATH", ""))
    if found:
        return found
    exts = (
        [e for e in env.get("PATHEXT", ".EXE;.CMD;.BAT;.COM").split(";") if e]
        if _get_platform(platform) == "win32"
        else [""]
    )
    for directory in get_fallback_bin_dirs(platform=platform, env=env):
        for ext in exts:
            if ext:
                for candidate_ext in (ext.lower(), ext):
                    candidate = directory / f"{name}{candidate_ext}"
                    if candidate.is_file():
                        return str(candidate)
            else:
                candidate = directory / name
                if candidate.is_file():
                    return str(candidate)
    return None


def _check_auth_presence(
    name: str,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
) -> tuple[bool, str | None]:
    env = dict(env if env is not None else os.environ)
    for var in AUTH_ENV_BY_AGENT.get(name, ()):
        if env.get(var):
            return True, f"env:{var}"
    home_path = home or Path(
        env.get("HOME") or env.get("USERPROFILE") or "~"
    )
    for raw in AUTH_FILE_BY_AGENT.get(name, ()):
        expanded = Path(raw.replace("~", str(home_path)))
        if expanded.exists():
            return True, f"file:{raw}"
    return False, None


def probe_cli_agent(
    name: str,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
    home: Path | None = None,
) -> TargetProbe:
    env_map = dict(env if env is not None else os.environ)
    binary = resolve_agent_binary(name, env=env_map, platform=platform)
    target_id = f"agent:{name}"
    if not binary:
        return TargetProbe(
            target_id=target_id,
            name=name,
            kind="cli_agent",
            status=TargetStatus.NOT_INSTALLED,
            error="binary_not_found",
        )
    try:
        proc = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=VERSION_TIMEOUT_SECONDS,
            check=False,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        returncode = proc.returncode
    except (OSError, subprocess.SubprocessError) as exc:
        return TargetProbe(
            target_id=target_id,
            name=name,
            kind="cli_agent",
            status=TargetStatus.BROKEN_SHIM,
            binary_path=binary,
            error=str(exc),
        )

    if returncode != 0:
        return TargetProbe(
            target_id=target_id,
            name=name,
            kind="cli_agent",
            status=TargetStatus.BROKEN_SHIM,
            binary_path=binary,
            version=None,
            error=f"--version exited with code {returncode}",
        )

    version = out.splitlines()[0][:120] if out else None
    auth_ok, auth_source = _check_auth_presence(
        name, env=env_map, home=home
    )
    status = (
        TargetStatus.NEEDS_AUTH
        if not auth_ok
        else TargetStatus.READY_UNVERIFIED
    )
    return TargetProbe(
        target_id=target_id,
        name=name,
        kind="cli_agent",
        status=status,
        binary_path=binary,
        version=version,
        auth_configured=auth_ok,
        auth_source=auth_source,
    )


def probe_ollama(
    url: str = OLLAMA_TAGS_URL,
    timeout: float = OLLAMA_TIMEOUT_SECONDS,
) -> TargetProbe:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            raw = resp.read()
        data = json.loads(raw.decode("utf-8")) if raw else {}
    except (OSError, ValueError) as exc:
        return TargetProbe(
            target_id="model:ollama",
            name="ollama",
            kind="ollama",
            status=TargetStatus.NOT_INSTALLED,
            error=str(exc),
        )
    models: list[str] = []
    if isinstance(data, dict) and isinstance(data.get("models"), list):
        for item in data["models"]:
            if isinstance(item, dict) and item.get("name"):
                models.append(str(item["name"]))
    return TargetProbe(
        target_id="model:ollama",
        name="ollama",
        kind="ollama",
        status=TargetStatus.READY_UNVERIFIED,
        models=models,
    )


def _cache_path(root: Path) -> Path:
    return root / ".verity" / "probe_cache.json"


def _load_cache(root: Path) -> dict[str, Any]:
    try:
        data = json.loads(_cache_path(root).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_cache(root: Path, data: dict[str, Any]) -> None:
    path = _cache_path(root)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(data, indent=2, sort_keys=True), encoding="utf-8"
        )
    except OSError:
        return


def _probe_from_cached(
    entry: dict[str, Any], default_name: str
) -> TargetProbe | None:
    probe_data = entry.get("probe")
    if not isinstance(probe_data, dict):
        return None
    try:
        status = TargetStatus(str(probe_data.get("status", "NOT_INSTALLED")))
    except ValueError:
        status = TargetStatus.NOT_INSTALLED
    return TargetProbe(
        target_id=str(probe_data.get("target_id", f"agent:{default_name}")),
        name=str(probe_data.get("name", default_name)),
        kind=str(probe_data.get("kind", "cli_agent")),
        status=status,
        binary_path=probe_data.get("binary_path"),
        version=probe_data.get("version"),
        auth_configured=bool(probe_data.get("auth_configured", False)),
        auth_source=probe_data.get("auth_source"),
        models=list(probe_data.get("models") or []),
        error=probe_data.get("error"),
        cached=True,
    )


def discover_targets(
    root: Path | None = None,
    use_cache: bool = True,
    max_workers: int = 8,
) -> list[TargetProbe]:
    root_path = Path(root) if root is not None else Path.cwd()
    cache = _load_cache(root_path) if use_cache else {}
    cli_cache: dict[str, Any] = (
        cache.get(CACHE_NAMESPACE)
        if isinstance(cache.get(CACHE_NAMESPACE), dict)
        else {}
    )
    now = time.time()
    origin_ts: dict[str, float] = {}
    for key, entry in cli_cache.items():
        if isinstance(entry, dict) and isinstance(
            entry.get("timestamp"), (int, float)
        ):
            origin_ts[key] = float(entry["timestamp"])

    def _run_agent(name: str) -> TargetProbe:
        entry = cli_cache.get(name)
        if use_cache and isinstance(entry, dict):
            ts = entry.get("timestamp")
            if isinstance(ts, (int, float)) and (
                now - float(ts) < PROBE_CACHE_TTL_SECONDS
            ):
                cached = _probe_from_cached(entry, name)
                if cached is not None:
                    return cached
        return probe_cli_agent(name)

    def _run_ollama() -> TargetProbe:
        entry = cli_cache.get("ollama")
        if use_cache and isinstance(entry, dict):
            ts = entry.get("timestamp")
            if isinstance(ts, (int, float)) and (
                now - float(ts) < PROBE_CACHE_TTL_SECONDS
            ):
                cached = _probe_from_cached(entry, "ollama")
                if cached is not None:
                    return cached
        return probe_ollama()

    agents = sorted(SUPPORTED_CLI_AGENTS)
    results: dict[str, TargetProbe] = {}
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=max_workers
    ) as pool:
        futures = {pool.submit(_run_agent, a): a for a in agents}
        futures[pool.submit(_run_ollama)] = "ollama"
        for fut in concurrent.futures.as_completed(futures):
            key = futures[fut]
            try:
                results[key] = fut.result()
            except Exception as exc:  # pragma: no cover - defensive
                results[key] = TargetProbe(
                    target_id=f"agent:{key}",
                    name=key,
                    kind="cli_agent",
                    status=TargetStatus.NOT_INSTALLED,
                    error=str(exc),
                )

    ordered = [results[a] for a in agents if a in results]
    if "ollama" in results:
        ordered.append(results["ollama"])

    if use_cache:
        new_cli: dict[str, Any] = {}
        for probe in ordered:
            key = probe.name if probe.kind == "cli_agent" else "ollama"
            ts = origin_ts.get(key, now) if probe.cached else now
            new_cli[key] = {
                "timestamp": ts,
                "ttl_seconds": PROBE_CACHE_TTL_SECONDS,
                "probe": probe.to_dict(),
            }
        cache[CACHE_NAMESPACE] = new_cli
        _save_cache(root_path, cache)
    return ordered


def format_discovery_text(probes: list[TargetProbe]) -> str:
    lines = ["Discovered targets:"]
    for p in probes:
        lines.append(f"  - {p.target_id}: {p.status.value} ({p.kind})")
    return "\n".join(lines)


def format_discovery_json(probes: list[TargetProbe]) -> str:
    return json.dumps(
        {"targets": [p.to_dict() for p in probes]},
        indent=2,
        sort_keys=True,
    )
