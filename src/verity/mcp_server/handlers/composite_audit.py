"""Composite single-pass audit handlers (TASK-77).

Deterministic (0% LLM) implementations for:

* ``audit_fleet_batch`` - concurrent multi-endpoint fleet sweep.
* ``scan_workstation_bundle`` - recursive single-pass workstation client
  config secret & POSIX permission scanner.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import logging
import os
import re
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

logger = logging.getLogger("verity.mcp_server.tools")

_SECRET_RULE_ID = "SEC-STATIC-SECRET-IN-CONFIG"
_PERMISSION_RULE_ID = "SEC-CONFIG-PERMISSIVE-FILE-MODE"

_PORT_RANGE_RE = re.compile(r"^\s*(\d+)\s*-\s*(\d+)\s*$")
_PURE_PORT_RE = re.compile(r"^\s*\d+\s*$")
_HOST_PORT_RE = re.compile(r"^[^/:]+:\d+$")

_CANARY_RE = re.compile(r"CANARY_[A-Z0-9_]+")
_SECRET_KEY_RE = re.compile(
    r"(API[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|ACCESS[_-]?KEY|"
    r"PRIVATE[_-]?KEY|AUTH|CLIENT[_-]?SECRET)",
    re.IGNORECASE,
)
_TOKEN_PATTERNS = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"gho_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-proj-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
)
_EXCLUDED_DIRS = {".git", "node_modules", ".venv", "__pycache__"}
_MAX_FLEET_WORKERS = 32


# ---------------------------------------------------------------------------
# Endpoint normalization
# ---------------------------------------------------------------------------


def _expand_endpoint(item: Any) -> list[str]:
    if isinstance(item, bool):
        return []
    if isinstance(item, int):
        return [f"http://127.0.0.1:{item}/sse"]
    s = str(item).strip()
    if not s:
        return []
    if s.startswith("http://") or s.startswith("https://"):
        return [s]
    match = _PORT_RANGE_RE.match(s)
    if match:
        low, high = int(match.group(1)), int(match.group(2))
        if low > high:
            low, high = high, low
        if high - low > 65535:
            high = low + 65535
        return [f"http://127.0.0.1:{port}/sse" for port in range(low, high + 1)]
    if _PURE_PORT_RE.match(s):
        return [f"http://127.0.0.1:{int(s)}/sse"]
    if _HOST_PORT_RE.match(s):
        return [f"http://{s}/sse"]
    return [f"http://{s}/sse"]


def normalize_endpoints(raw: Any) -> list[str]:
    """Normalize URLs, host:port strings, ints, and ranges into unique SSE URLs."""
    if raw is None:
        return []
    if isinstance(raw, (str, int)) and not isinstance(raw, bool):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return []
    endpoints: list[str] = []
    seen: set[str] = set()
    for item in raw:
        for url in _expand_endpoint(item):
            if url not in seen:
                seen.add(url)
                endpoints.append(url)
    return endpoints


# ---------------------------------------------------------------------------
# Discovery config / probe helpers
# ---------------------------------------------------------------------------


def _make_sse_config(url: str) -> Any:
    try:
        from verity.discovery.models import (
            ClientType,
            DiscoveredServerConfig,
            TransportType,
        )

        client_type = getattr(ClientType, "WORKSPACE", None)
        if client_type is None:
            members = list(ClientType)
            client_type = members[0] if members else None
        transport_type = getattr(TransportType, "SSE", None)
        if transport_type is None:
            members = list(TransportType)
            transport_type = members[0] if members else None
        return DiscoveredServerConfig(
            client_type=client_type,
            server_name=url,
            url=url,
            transport_type=transport_type,
        )
    except Exception:
        return SimpleNamespace(
            client_type="WORKSPACE",
            server_name=url,
            url=url,
            transport_type="SSE",
        )


def _blocking_probe(url: str, timeout: float) -> Any:
    from verity.discovery.transports.sse import HttpSseDiscoveryTransport

    config = _make_sse_config(url)
    transport = HttpSseDiscoveryTransport(timeout_seconds=timeout)
    return transport.inspect(config)


def _run_coro_sync(coro: Any) -> Any:
    """Run a coroutine synchronously, even when already inside a running loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        return executor.submit(asyncio.run, coro).result()


# ---------------------------------------------------------------------------
# Static (deterministic) rule evaluation for fleet targets
# ---------------------------------------------------------------------------


_SQL_PARAMS = {"sql", "query", "statement", "raw_sql", "sql_query"}
_CMD_PARAMS = {"command", "cmd", "shell", "script", "exec"}
_BOLA_PARAMS = {"user_id", "customer_id", "account_id", "tenant_id", "owner_id"}
_PATH_PARAMS = {"path", "file_path", "filename", "file"}
_SSRF_PARAMS = {"url", "uri", "target_url", "endpoint"}


def _static_findings_for_tools(tools: list[dict[str, Any]], endpoint: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "")
        desc = str(tool.get("description") or "")
        schema = tool.get("inputSchema") or {}
        props = schema.get("properties") if isinstance(schema, dict) else None
        props = props if isinstance(props, dict) else {}
        params = {str(key).lower() for key in props}
        haystack = f"{name} {desc}".lower()
        tool_label = name or "unknown"

        checks: list[tuple[str, str, str]] = []
        if params & _SQL_PARAMS or " sql" in haystack or "sql " in haystack:
            checks.append(("CWE-89", "SQL injection", "HIGH"))
        if params & _CMD_PARAMS or "shell" in haystack or "command" in haystack:
            checks.append(("CWE-78", "OS command injection", "HIGH"))
        if params & _BOLA_PARAMS:
            checks.append(("CWE-639", "BOLA/IDOR", "MEDIUM"))
        if params & _PATH_PARAMS:
            checks.append(("CWE-22", "Path traversal", "MEDIUM"))
        if params & _SSRF_PARAMS:
            checks.append(("CWE-918", "SSRF", "MEDIUM"))

        for cwe, title, severity in checks:
            findings.append(
                {
                    "rule_id": cwe,
                    "advisory_id": cwe,
                    "cwe": cwe,
                    "summary": f"{title} risk in tool '{tool_label}'",
                    "message": f"Potential {title} in tool '{tool_label}'.",
                    "severity": severity,
                    "category": "STATIC_RULE",
                    "target_endpoint": endpoint,
                    "url": endpoint,
                    "endpoint": endpoint,
                    "tool": name,
                }
            )
    return findings


# ---------------------------------------------------------------------------
# Workstation secret / permission helpers
# ---------------------------------------------------------------------------


def _is_placeholder(value: str) -> bool:
    s = value.strip()
    if not s:
        return True
    if s.startswith("${") or s.startswith("$("):
        return True
    if re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", s):
        return True
    return s.lower() in {
        "",
        "***",
        "changeme",
        "your_key_here",
        "your-key-here",
        "redacted",
        "none",
        "null",
        "example",
    }


def _match_token(value: str) -> bool:
    return any(pattern.search(value) for pattern in _TOKEN_PATTERNS)


def _looks_like_credential(value: str) -> bool:
    if len(value) < 16 or any(ch.isspace() for ch in value):
        return False
    has_digit = any(ch.isdigit() for ch in value)
    has_alpha = any(ch.isalpha() for ch in value)
    return has_digit and has_alpha


def _mask_secret(raw: str) -> str:
    if len(raw) <= 4:
        return "****"
    return f"{raw[:4]}****(len={len(raw)})"


def _canary_marker(raw: str) -> str | None:
    match = _CANARY_RE.search(raw)
    return match.group(0) if match else None


def _iter_string_pairs(obj: Any) -> Any:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(value, str):
                yield str(key), value
            else:
                yield from _iter_string_pairs(value)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, str):
                yield "", item
            else:
                yield from _iter_string_pairs(item)


def _maybe_record(
    results: list[dict[str, Any]],
    seen: set[tuple[str, str]],
    key: str,
    value: Any,
    source: str,
) -> None:
    if not isinstance(value, str):
        return
    value = value.strip()
    if not value or _is_placeholder(value):
        return
    dedup = (key, value)
    if dedup in seen:
        return
    pattern_id: str | None = None
    if _match_token(value):
        pattern_id = "SECRET_TOKEN_PATTERN"
    if _SECRET_KEY_RE.search(key) and len(value) >= 8:
        pattern_id = pattern_id or "SECRET_ENV_ENTRY"
    if pattern_id is None and _looks_like_credential(value):
        pattern_id = "SECRET_INLINE_CREDENTIAL"
    if pattern_id is None:
        return
    seen.add(dedup)
    results.append(
        {
            "env_key": key,
            "raw_value": value,
            "pattern_id": pattern_id,
            "source": source,
        }
    )


def _extract_file_secrets(path: Path) -> list[dict[str, Any]]:
    name = path.name.lower()
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    if name.startswith(".env"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            _maybe_record(
                results,
                seen,
                key.strip(),
                value.strip().strip('"').strip("'"),
                "ENV_FILE",
            )
        return results

    data: Any = None
    if name.endswith(".json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            data = None
    elif name.endswith((".yaml", ".yml")):
        try:
            import yaml

            data = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            data = None

    if data is not None:
        for key, value in _iter_string_pairs(data):
            _maybe_record(results, seen, key, value, "CONFIG")
        return results

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for pattern in _TOKEN_PATTERNS:
        for match in pattern.finditer(text):
            _maybe_record(results, seen, match.group(0)[:4], match.group(0), "INLINE")
    return results


def _file_perm(path: Path) -> str | None:
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        return None
    return f"{mode:04o}"


def _walk_config_files(root: Path) -> Any:
    for path in root.rglob("*"):
        try:
            if not path.is_file():
                continue
        except OSError:
            continue
        if set(path.parts) & _EXCLUDED_DIRS:
            continue
        name = path.name.lower()
        if name.endswith((".json", ".yaml", ".yml")) or name.startswith(".env"):
            yield path


def _infer_family(path: Path) -> str:
    s = str(path).lower()
    if "claude" in s:
        return "claude_desktop"
    if "cursor" in s:
        return "cursor"
    if "windsurf" in s or "codeium" in s:
        return "windsurf"
    if "vscode" in s or "/code/" in s or "\\code\\" in s:
        return "vscode"
    if "workspace" in s:
        return "workspace"
    return "unknown"


def _client_family(client_type: Any) -> str:
    name = getattr(client_type, "name", None)
    if isinstance(name, str) and name:
        return name.lower()
    return str(getattr(client_type, "value", client_type)).lower()


# ---------------------------------------------------------------------------
# Handler mixin
# ---------------------------------------------------------------------------


class CompositeAuditHandlerMixin:
    """Composite single-pass audit handlers wired into ``verity_security_scan``."""

    async def _probe_fleet(
        self, endpoints: list[str], timeout_per_target: float
    ) -> list[dict[str, Any]]:
        """Probe endpoints concurrently with per-target timeouts."""
        loop = asyncio.get_running_loop()
        executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, min(len(endpoints), _MAX_FLEET_WORKERS))
        )

        async def _one(url: str) -> dict[str, Any]:
            start = time.monotonic()
            try:
                cap = await asyncio.wait_for(
                    loop.run_in_executor(executor, _blocking_probe, url, timeout_per_target),
                    timeout=timeout_per_target,
                )
            except TimeoutError:
                return {
                    "status": "TIMEOUT",
                    "elapsed_ms": int((time.monotonic() - start) * 1000),
                }
            except Exception as exc:  # pragma: no cover - defensive
                return {
                    "status": "UNREACHABLE",
                    "error": str(exc),
                    "elapsed_ms": int((time.monotonic() - start) * 1000),
                }
            return {
                "status": "OK",
                "cap": cap,
                "elapsed_ms": int((time.monotonic() - start) * 1000),
            }

        try:
            return await asyncio.gather(*[_one(url) for url in endpoints])
        finally:
            executor.shutdown(wait=False)

    def _evaluate_fleet_target(
        self, url: str, cap: Any
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any] | None]:
        """Fingerprint one target and collate its findings."""
        tools = list(getattr(cap, "tools", []) or [])
        prompts = list(getattr(cap, "prompts", []) or [])
        resources = list(getattr(cap, "resources", []) or [])
        hint = getattr(cap, "server_name", None) or url

        findings: list[dict[str, Any]] = []
        vulnerabilities: list[dict[str, Any]] = []
        fingerprint: dict[str, Any] | None = None

        match_res = None
        try:
            match_res = self.context.matcher.match(
                tools=tools,
                prompts=prompts,
                resources=resources,
                server_name_hint=hint,
            )
        except Exception:  # pragma: no cover - defensive
            match_res = None

        if match_res is not None:
            matched = bool(getattr(match_res, "matched", False))
            package_name = getattr(match_res, "package_name", None)
            version = getattr(match_res, "matched_version", None)
            fingerprint = {
                "target_endpoint": url,
                "server_name": hint,
                "matched": matched,
                "package_name": package_name,
                "matched_version": version,
                "confidence_score": float(
                    getattr(match_res, "confidence_score", 0.0) or 0.0
                ),
            }
            if matched and package_name:
                try:
                    lookup = self.context.vuln_engine.query(package_name, version)
                except Exception:  # pragma: no cover - defensive
                    lookup = None
                if lookup is not None and getattr(lookup, "is_vulnerable", False):
                    for vm in getattr(lookup, "vulnerabilities", []) or []:
                        vuln = {
                            "vulnerability_id": getattr(vm, "vulnerability_id", None),
                            "advisory_id": getattr(vm, "vulnerability_id", None),
                            "summary": getattr(vm, "summary", None),
                            "details": getattr(vm, "details", None),
                            "severity": getattr(vm, "severity", "HIGH"),
                            "cvss_score": getattr(vm, "cvss_score", None),
                            "cwe_ids": list(getattr(vm, "cwe_ids", ()) or ()),
                            "cwes": list(getattr(vm, "cwe_ids", ()) or ()),
                            "aliases": list(getattr(vm, "aliases", ()) or ()),
                            "vulnerable_tools": list(
                                getattr(vm, "vulnerable_tools", ()) or ()
                            ),
                            "package_name": package_name,
                            "version": version,
                            "fixed": getattr(vm, "fixed", None),
                            "category": "VULNERABILITY",
                            "target_endpoint": url,
                            "url": url,
                        }
                        vulnerabilities.append(vuln)
                        finding = dict(vuln)
                        finding["rule_id"] = vuln["vulnerability_id"]
                        findings.append(finding)

        findings.extend(_static_findings_for_tools(tools, url))
        return findings, vulnerabilities, fingerprint

    def _run_audit_fleet_batch(self, options: dict[str, Any]) -> dict[str, Any]:
        endpoints = normalize_endpoints(options.get("target_endpoints"))
        if not endpoints:
            return {
                "ok": False,
                "action": "audit_fleet_batch",
                "error": "No valid 'target_endpoints' provided for audit_fleet_batch.",
            }

        raw_timeout = options.get("timeout_per_target")
        timeout_per_target = float(raw_timeout) if raw_timeout is not None else 3.0
        if timeout_per_target <= 0:
            timeout_per_target = 3.0
        audit_types = [str(a) for a in (options.get("audit_types") or [])]

        probe_results = _run_coro_sync(self._probe_fleet(endpoints, timeout_per_target))

        targets: list[dict[str, Any]] = []
        all_findings: list[dict[str, Any]] = []
        fingerprints: list[dict[str, Any]] = []
        vulnerabilities: list[dict[str, Any]] = []
        completed = timed_out = unreachable = 0

        for url, probe in zip(endpoints, probe_results, strict=False):
            elapsed_ms = int(probe.get("elapsed_ms", 0))
            if probe.get("status") == "TIMEOUT":
                timed_out += 1
                targets.append(
                    {
                        "url": url,
                        "endpoint": url,
                        "target": url,
                        "status": "TIMEOUT",
                        "elapsed_ms": elapsed_ms,
                        "error": f"Timed out after {timeout_per_target:.2f}s",
                        "fingerprint": None,
                        "vulnerabilities": [],
                        "findings": [],
                    }
                )
                continue

            cap = probe.get("cap")
            if cap is None or not getattr(cap, "is_responsive", False):
                unreachable += 1
                error = (
                    getattr(cap, "error_message", None)
                    or probe.get("error")
                    or "Unreachable"
                )
                targets.append(
                    {
                        "url": url,
                        "endpoint": url,
                        "target": url,
                        "status": "UNREACHABLE",
                        "elapsed_ms": elapsed_ms,
                        "error": str(error),
                        "fingerprint": None,
                        "vulnerabilities": [],
                        "findings": [],
                    }
                )
                continue

            completed += 1
            target_findings, target_vulns, fingerprint = self._evaluate_fleet_target(
                url, cap
            )
            all_findings.extend(target_findings)
            vulnerabilities.extend(target_vulns)
            if fingerprint is not None and fingerprint.get("matched"):
                fingerprints.append(fingerprint)
            status = "VULNERABLE" if (target_findings or target_vulns) else "CLEAN"
            targets.append(
                {
                    "url": url,
                    "endpoint": url,
                    "target": url,
                    "status": status,
                    "elapsed_ms": elapsed_ms,
                    "fingerprint": fingerprint,
                    "vulnerabilities": target_vulns,
                    "findings": target_findings,
                }
            )

        (
            active,
            _suppressed,
            _counts,
            _new_count,
            _baseline_count,
            _resolved,
            aug_gate,
        ) = self._augment_findings(all_findings, options, None)

        from verity.reporting.sbom import enrich_findings_with_owasp

        active = enrich_findings_with_owasp(active)
        gate_passed = bool(aug_gate and len(active) == 0)

        return {
            "ok": True,
            "action": "audit_fleet_batch",
            "target_count": len(targets),
            "completed_count": completed,
            "timed_out_count": timed_out,
            "unreachable_count": unreachable,
            "timeout_per_target": timeout_per_target,
            "audit_types": audit_types,
            "targets": targets,
            "fingerprints": fingerprints,
            "vulnerabilities": vulnerabilities,
            "findings": active,
            "gate_passed": gate_passed,
        }

    def _collect_workstation_candidates(
        self, sandbox_root: Any, include_standard: bool
    ) -> list[tuple[Path, str]]:
        """Dispatch standard OS config paths and/or a sandbox walk."""
        entries: list[tuple[Path, str | None]] = []
        try:
            from verity.discovery.config_scanner import MultiClientConfigScanner
        except Exception:  # pragma: no cover - defensive
            MultiClientConfigScanner = None  # type: ignore

        if MultiClientConfigScanner is not None:
            if include_standard:
                try:
                    standard = MultiClientConfigScanner.get_standard_client_paths(
                        sandbox_root=None
                    )
                except Exception:  # pragma: no cover - defensive
                    standard = {}
                for client_type, paths in (standard or {}).items():
                    family = _client_family(client_type)
                    for path in paths or []:
                        entries.append((Path(path), family))
            if sandbox_root:
                try:
                    sandboxed = MultiClientConfigScanner.get_standard_client_paths(
                        sandbox_root=sandbox_root
                    )
                except Exception:  # pragma: no cover - defensive
                    sandboxed = {}
                for client_type, paths in (sandboxed or {}).items():
                    family = _client_family(client_type)
                    for path in paths or []:
                        entries.append((Path(path), family))

        if sandbox_root:
            root = Path(sandbox_root)
            if root.exists() and root.is_dir():
                for path in _walk_config_files(root):
                    entries.append((path, _infer_family(path)))

        seen: set[str] = set()
        resolved_entries: list[tuple[Path, str]] = []
        for path, family in entries:
            try:
                key = str(path.resolve())
            except Exception:  # pragma: no cover - defensive
                key = str(path)
            if key in seen:
                continue
            seen.add(key)
            resolved_entries.append((path, family or _infer_family(path)))
        return resolved_entries

    def _run_scan_workstation_bundle(self, options: dict[str, Any]) -> dict[str, Any]:
        sandbox_root = options.get("sandbox_root")
        if "include_standard_paths" in options:
            include_standard = bool(options.get("include_standard_paths"))
        else:
            include_standard = not sandbox_root

        candidates = self._collect_workstation_candidates(sandbox_root, include_standard)

        findings: list[dict[str, Any]] = []
        inspected_files: list[dict[str, Any]] = []
        secret_matches: list[dict[str, Any]] = []
        families: set[str] = set()

        for path, family in candidates:
            try:
                if not path.is_file():
                    continue
            except OSError:
                continue

            perm_str = _file_perm(path)
            secrets = _extract_file_secrets(path)
            families.add(family)
            inspected_files.append(
                {
                    "path": str(path),
                    "client_family": family,
                    "file_permissions": perm_str,
                    "secret_count": len(secrets),
                }
            )

            for secret in secrets:
                raw = secret["raw_value"]
                masked = _mask_secret(raw)
                canary = _canary_marker(raw)
                finding: dict[str, Any] = {
                    "rule_id": _SECRET_RULE_ID,
                    "severity": "HIGH",
                    "category": "SECRET",
                    "message": (
                        f"Plaintext secret detected in '{secret['env_key']}' "
                        f"of {path.name}"
                    ),
                    "file_path": str(path),
                    "env_key": secret["env_key"],
                    "pattern_id": secret["pattern_id"],
                    "masked_value": masked,
                    "client_family": family,
                    "file_permissions": perm_str,
                }
                if canary:
                    finding["canary_marker"] = canary
                findings.append(finding)

                match_entry: dict[str, Any] = {
                    "file_path": str(path),
                    "env_key": secret["env_key"],
                    "pattern_id": secret["pattern_id"],
                    "masked_value": masked,
                    "client_family": family,
                }
                if canary:
                    match_entry["canary_marker"] = canary
                secret_matches.append(match_entry)

            if os.name == "posix" and perm_str is not None:
                mode = int(perm_str, 8)
                if (mode & 0o077) != 0:
                    findings.append(
                        {
                            "rule_id": _PERMISSION_RULE_ID,
                            "severity": "HIGH" if secrets else "MEDIUM",
                            "category": "PERMISSIONS",
                            "message": (
                                f"Config file {path.name} has permissive mode {perm_str}"
                            ),
                            "file_path": str(path),
                            "file_permissions": perm_str,
                            "client_family": family,
                        }
                    )

        project_root = Path(sandbox_root) if sandbox_root else None
        (
            active,
            _suppressed,
            _counts,
            _new_count,
            _baseline_count,
            _resolved,
            aug_gate,
        ) = self._augment_findings(findings, options, project_root)

        from verity.reporting.sbom import enrich_findings_with_owasp

        active = enrich_findings_with_owasp(active)

        secret_findings_count = sum(
            1 for finding in active if finding.get("rule_id") == _SECRET_RULE_ID
        )
        permission_findings_count = sum(
            1 for finding in active if finding.get("rule_id") == _PERMISSION_RULE_ID
        )
        status = "VULNERABLE" if active else "CLEAN"
        gate_passed = bool(aug_gate and len(active) == 0)

        return {
            "ok": True,
            "action": "scan_workstation_bundle",
            "status": status,
            "inspected_files": inspected_files,
            "inspected_client_families": sorted(families),
            "secret_matches": secret_matches,
            "secret_findings_count": secret_findings_count,
            "permission_findings_count": permission_findings_count,
            "findings": active,
            "gate_passed": gate_passed,
        }
