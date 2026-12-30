"""Health and spawnability diagnostics for ``verity doctor``."""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

PROBE_CACHE_TTL_SECONDS = 300
OLLAMA_TIMEOUT_SECONDS = 0.25
KEYCHAIN_TIMEOUT_SECONDS = 0.5
BINARY_PROBE_TIMEOUT_SECONDS = 2.0
SMOKE_TIMEOUT_SECONDS = 5.0
OLLAMA_TAGS_URL = "http://127.0.0.1:11434/api/tags"
OLLAMA_CHAT_URL = "http://127.0.0.1:11434/api/chat"
SMOKE_PROMPT = "Reply with OK."
MINIMAL_GUI_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
_PROBE_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "SystemRoot",
    "PATHEXT",
)

CONFIG_CANDIDATES: tuple[str, ...] = (
    ".mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    "claude_desktop_config.json",
)

AUTH_ENV_VARS: tuple[str, ...] = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "DEEPSEEK_API_KEY",
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
    "OLLAMA_HOST",
)


def _probe_cache_path(root: Path) -> Path:
    return root / ".verity" / "probe_cache.json"


def _load_probe_cache(root: Path) -> dict[str, Any]:
    path = _probe_cache_path(root)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_probe_cache(root: Path, cache: dict[str, Any]) -> None:
    path = _probe_cache_path(root)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(cache, indent=2, sort_keys=True)
        path.write_text(text, encoding="utf-8")
    except OSError:
        return


def _probe_binary(
    resolved: str, cache: dict[str, Any], now: float
) -> tuple[dict[str, Any], bool]:
    """Probe a resolved binary, reusing ``cache`` when fresh and unchanged."""
    try:
        stat_result = Path(resolved).stat()
    except OSError as exc:
        return {"available": False, "error": str(exc)}, False

    key = f"{resolved}|{stat_result.st_mtime_ns}|{stat_result.st_size}"
    entry = cache.get(key)
    if isinstance(entry, dict):
        timestamp = entry.get("timestamp")
        ttl = entry.get("ttl_seconds", PROBE_CACHE_TTL_SECONDS)
        cached_result = entry.get("result")
        if (
            isinstance(timestamp, (int, float))
            and isinstance(cached_result, dict)
            and now - float(timestamp) < float(ttl)
        ):
            return {**cached_result, "cached": True}, False

    probe_env = {
        key: os.environ[key]
        for key in _PROBE_ENV_ALLOWLIST
        if key in os.environ
    }
    try:
        proc = subprocess.run(
            [resolved, "--version"],
            capture_output=True,
            text=True,
            timeout=BINARY_PROBE_TIMEOUT_SECONDS,
            check=False,
            env=probe_env,
        )
        output = (proc.stdout or proc.stderr or "").strip()
        result: dict[str, Any] = {
            "available": True,
            "returncode": proc.returncode,
            "version_output": output[:200],
        }
    except (OSError, subprocess.SubprocessError) as exc:
        result = {"available": False, "error": str(exc)}

    cache[key] = {
        "binary_path": resolved,
        "st_mtime_ns": stat_result.st_mtime_ns,
        "st_size": stat_result.st_size,
        "path_env": os.environ.get("PATH", ""),
        "timestamp": now,
        "ttl_seconds": PROBE_CACHE_TTL_SECONDS,
        "result": result,
    }
    return {**result, "cached": False}, True


def _resolve_command(command: str, gui_path: str) -> str | None:
    if not command.strip():
        return None
    candidate = Path(command)
    if candidate.is_absolute() or os.sep in command:
        return str(candidate) if candidate.is_file() else None
    found = shutil.which(command, path=os.environ.get("PATH", ""))
    if not found:
        found = shutil.which(command, path=gui_path)
    return found


def _inspect_workspace_configs(
    root: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    configs: list[dict[str, Any]] = []
    servers: list[dict[str, str]] = []
    for rel in CONFIG_CANDIDATES:
        path = root / rel
        if not path.is_file():
            continue
        entry: dict[str, Any] = {
            "path": str(path),
            "valid": False,
            "mcpServers": [],
            "server_count": 0,
            "error": None,
        }
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            entry["error"] = str(exc)
            configs.append(entry)
            continue
        if not isinstance(data, dict):
            entry["error"] = "config must be a JSON object"
            configs.append(entry)
            continue
        raw_servers = data.get("mcpServers", {})
        if raw_servers is None:
            raw_servers = {}
        if not isinstance(raw_servers, dict):
            entry["error"] = "mcpServers must be an object"
            configs.append(entry)
            continue
        names = [str(name) for name in raw_servers]
        entry["mcpServers"] = names
        entry["server_count"] = len(names)
        entry["valid"] = True
        for name, server_cfg in raw_servers.items():
            if not isinstance(server_cfg, dict):
                continue
            command = server_cfg.get("command")
            if isinstance(command, str) and command.strip():
                servers.append({"name": str(name), "command": command.strip()})
        configs.append(entry)
    return configs, servers


def _inspect_skills(root: Path) -> dict[str, Any]:
    found: list[str] = []
    candidates = [root / "SKILL.md"]
    with contextlib.suppress(OSError):
        candidates.extend(sorted(root.glob("*/SKILL.md"))[:20])
        candidates.extend(
            sorted(root.glob(".agents/skills/**/SKILL.md"))[:20]
        )
    for path in candidates:
        if path.is_file() and str(path) not in found:
            found.append(str(path))
    return {"present": bool(found), "paths": found}


def _iter_workspace_server_entries(
    root: Path,
) -> list[tuple[Path, str, dict[str, Any]]]:
    entries: list[tuple[Path, str, dict[str, Any]]] = []
    for rel in CONFIG_CANDIDATES:
        path = root / rel
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        raw_servers = data.get("mcpServers")
        if not isinstance(raw_servers, dict):
            continue
        for name, cfg in raw_servers.items():
            if isinstance(cfg, dict):
                entries.append((path, str(name), cfg))
    return entries


def _check_mcp_auth_handshake(root: Path) -> dict[str, Any]:
    from verity.mcp_server.auth import resolve_mcp_auth_token

    entries = [
        (str(path), name, cfg)
        for path, name, cfg in _iter_workspace_server_entries(root)
        if name == "verity-mcp-auditor"
    ]
    if not entries:
        return {
            "ok": True,
            "passed": True,
            "status": "not_configured",
            "message": (
                "No verity-mcp-auditor entry found in workspace MCP configs."
            ),
            "details": [],
        }

    active_token: str | None = None
    details: list[dict[str, Any]] = []
    problems: list[str] = []
    for config_path, name, cfg in entries:
        if cfg.get("command") or cfg.get("args"):
            details.append(
                {
                    "config": config_path,
                    "server": name,
                    "transport": "stdio",
                    "status": "ok",
                }
            )
            continue
        url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
        if not isinstance(url, str) or not url:
            details.append(
                {
                    "config": config_path,
                    "server": name,
                    "transport": "unknown",
                    "status": "ok",
                }
            )
            continue
        authorization = ""
        headers = cfg.get("headers")
        if isinstance(headers, dict):
            for key, value in headers.items():
                if str(key).strip().lower() == "authorization":
                    authorization = str(value or "").strip()
                    break
        if active_token is None:
            active_token = resolve_mcp_auth_token(
                None, create_if_missing=False
            )
        expected = f"Bearer {active_token}" if active_token else ""
        if (
            not authorization
            or not expected
            or not secrets.compare_digest(authorization, expected)
        ):
            problems.append(
                f"MCP server '{name}' in {config_path} has a missing or "
                "mismatched Bearer token in its Authorization header; update "
                "the Authorization header or re-register the MCP server."
            )
            details.append(
                {
                    "config": config_path,
                    "server": name,
                    "transport": "http",
                    "status": "token_mismatch",
                    "url": url,
                }
            )
        else:
            details.append(
                {
                    "config": config_path,
                    "server": name,
                    "transport": "http",
                    "status": "ok",
                    "url": url,
                }
            )

    ok = not problems
    return {
        "ok": ok,
        "passed": ok,
        "status": "ok" if ok else "token_mismatch",
        "message": (
            "; ".join(problems)
            if problems
            else "MCP Authorization header matches the active token."
        ),
        "details": details,
    }


def _check_verity_mcp() -> dict[str, Any]:
    command = f"{sys.executable} -m verity.mcp_server"
    available = False
    try:
        available = importlib.util.find_spec("verity.mcp_server") is not None
    except (ImportError, ValueError, AttributeError):
        available = False
    return {
        "command": command,
        "module_available": available,
        "spawnable": available,
    }


def _probe_ollama() -> dict[str, Any]:
    result: dict[str, Any] = {
        "reachable": False,
        "models": [],
        "timeout_ms": int(OLLAMA_TIMEOUT_SECONDS * 1000),
        "error": None,
    }
    try:
        with urllib.request.urlopen(
            OLLAMA_TAGS_URL, timeout=OLLAMA_TIMEOUT_SECONDS
        ) as response:
            raw = response.read()
        data = json.loads(raw.decode("utf-8")) if raw else {}
    except (OSError, ValueError) as exc:
        result["error"] = str(exc)
        return result

    models: list[str] = []
    if isinstance(data, dict) and isinstance(data.get("models"), list):
        for item in data["models"]:
            if isinstance(item, dict):
                name = item.get("name") or item.get("model")
                if name:
                    models.append(str(name))
    result["reachable"] = True
    result["models"] = models
    return result


def _check_auth() -> dict[str, Any]:
    env_present = {
        name: bool(os.environ.get(name)) for name in AUTH_ENV_VARS
    }
    return {
        "env_references": env_present,
        "configured_count": sum(1 for value in env_present.values() if value),
    }


def _check_keychain(check_keychain: bool) -> dict[str, Any]:
    if not check_keychain:
        return {"checked": False, "reason": "skipped_default"}
    command = ["/usr/bin/security", "find-generic-password", "-s", "verity"]
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=KEYCHAIN_TIMEOUT_SECONDS,
            check=False,
        )
        return {
            "checked": True,
            "available": proc.returncode == 0,
            "returncode": proc.returncode,
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {"checked": True, "available": False, "error": str(exc)}


def _run_smoke(enabled: bool, ollama: dict[str, Any]) -> dict[str, Any]:
    if not enabled:
        return {"ran": False, "status": "skipped"}

    models = ollama.get("models") or []
    model = str(models[0]) if models else "llama3"
    result: dict[str, Any] = {
        "ran": True,
        "status": "failed",
        "provider": "ollama",
        "model": model,
        "error": None,
    }
    with tempfile.TemporaryDirectory():
        payload = json.dumps(
            {
                "model": model,
                "messages": [
                    {"role": "user", "content": SMOKE_PROMPT}
                ],
                "stream": False,
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            OLLAMA_CHAT_URL,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                request, timeout=SMOKE_TIMEOUT_SECONDS
            ) as response:
                raw = response.read()
            data = json.loads(raw.decode("utf-8")) if raw else {}
            message = (
                data.get("message") if isinstance(data, dict) else None
            )
            content = (
                message.get("content")
                if isinstance(message, dict)
                else None
            )
            result["status"] = "passed"
            result["response_received"] = bool(content)
        except (OSError, ValueError) as exc:
            result["error"] = str(exc)
    return result


def collect_doctor_report(
    *,
    cwd: Path | None = None,
    smoke: bool = False,
    check_keychain: bool = False,
) -> dict[str, Any]:
    """Collect health, spawnability, and service diagnostics as a dict."""
    root = Path(cwd) if cwd is not None else Path.cwd()
    now = time.time()

    configs, discovered_servers = _inspect_workspace_configs(root)
    skills = _inspect_skills(root)
    status = "ok"
    if any(not cfg.get("valid") for cfg in configs):
        status = "degraded"

    gui_path = MINIMAL_GUI_PATH
    cache = _load_probe_cache(root)
    cache_dirty = False
    server_probes: list[dict[str, Any]] = []
    for server in discovered_servers:
        command = server["command"]
        resolved = _resolve_command(command, gui_path)
        entry: dict[str, Any] = {
            "server": server["name"],
            "command": command,
            "resolved": resolved,
        }
        if resolved:
            probe_result, changed = _probe_binary(resolved, cache, now)
            entry.update(probe_result)
            cache_dirty = cache_dirty or changed
        else:
            entry["available"] = False
            entry["error"] = "command_not_found"
        server_probes.append(entry)
    if cache_dirty:
        _save_probe_cache(root, cache)

    ollama = _probe_ollama()
    return {
        "status": status,
        "generated_at": now,
        "workspace": {
            "cwd": str(root),
            "configs": configs,
            "skills": skills,
        },
        "spawnability": {
            "gui_path": gui_path,
            "verity_mcp": _check_verity_mcp(),
            "mcp_servers": server_probes,
        },
        "ollama": ollama,
        "auth": _check_auth(),
        "auth_handshake": _check_mcp_auth_handshake(root),
        "keychain": _check_keychain(check_keychain),
        "smoke": _run_smoke(smoke, ollama),
    }


def format_doctor_report_text(report: dict[str, Any]) -> str:
    """Render a doctor report as a human-readable multi-line summary."""
    lines = [f"Verity doctor status: {report.get('status', 'ok')}"]
    workspace = report.get("workspace")
    if isinstance(workspace, dict):
        configs = workspace.get("configs") or []
        if isinstance(configs, list):
            lines.append(f"Workspace configs checked: {len(configs)}")
            for cfg in configs:
                if not isinstance(cfg, dict):
                    continue
                state = "ok" if cfg.get("valid") else "invalid"
                lines.append(f"  - {cfg.get('path')}: {state}")
        skills = workspace.get("skills")
        if isinstance(skills, dict):
            present = bool(skills.get("present"))
            lines.append(
                f"SKILL.md present: {'yes' if present else 'no'}"
            )
    ollama = report.get("ollama")
    if isinstance(ollama, dict):
        state = "reachable" if ollama.get("reachable") else "unreachable"
        lines.append(f"Ollama: {state}")
    keychain = report.get("keychain")
    if isinstance(keychain, dict):
        checked = bool(keychain.get("checked"))
        lines.append(f"Keychain checked: {checked}")
    smoke = report.get("smoke")
    if isinstance(smoke, dict):
        ran = bool(smoke.get("ran"))
        lines.append(f"Smoke: ran={ran} status={smoke.get('status')}")
    handshake = report.get("auth_handshake")
    if isinstance(handshake, dict):
        state = handshake.get("status", "unknown")
        message = handshake.get("message", "")
        line = f"MCP auth handshake: {state}"
        if message:
            line = f"{line} - {message}"
        lines.append(line)
    return "\n".join(lines)


def run_doctor(
    *,
    output_format: str = "text",
    smoke: bool = False,
    check_keychain: bool = False,
    cwd: Path | None = None,
) -> int:
    """Collect and print doctor diagnostics, returning a process exit code."""
    report = collect_doctor_report(
        cwd=cwd, smoke=smoke, check_keychain=check_keychain
    )
    if output_format == "json":
        text = json.dumps(report, indent=2, sort_keys=True)
    else:
        text = format_doctor_report_text(report)
    sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0
