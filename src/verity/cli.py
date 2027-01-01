"""Developer-first command line interface for Verity."""

from __future__ import annotations

import argparse
import contextlib
import importlib.metadata
import inspect
import json
import logging
import os
import re
import shlex
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import verity
from verity.baseline import (
    BaselineSchemaError,
    PolicyValidationError,
    apply_inline_suppressions,
    apply_policy_suppressions,
    assign_fingerprints,
    diff_baseline,
    load_baseline,
    load_ignore_spec,
    load_policy_config,
    resolve_project_root,
    save_baseline,
    validate_rug_pull_baseline_dict,
)
from verity.reporting import (
    render_scan_html,
    render_scan_markdown,
    render_scan_terminal,
    render_test_html,
    render_test_markdown,
    render_test_terminal,
)
from verity.scanner.credential_patterns import (
    CREDENTIAL_VALUE_PATTERNS,
    PEM_PRIVATE_KEY_BLOCK_PATTERN,
    is_placeholder_value,
)
from verity.telemetry.spans import ATTR_COMMAND, ATTR_STATUS_CODE

_SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEVERITY_RANK = {sev: idx for idx, sev in enumerate(_SEVERITY_ORDER)}
_SECRET_RULE_IDS = frozenset({"VERITY-CFG-SECRET-001", "SEC-STATIC-SECRET-IN-CONFIG"})

JSON_ENVELOPE_SCHEMA_VERSION = "1.0"

_CLI_ERROR_NEXT_ACTIONS: dict[str, str] = {
    "ERR_MISSING_CREDENTIALS": (
        "Provide valid credentials (for example --bearer-token / --header) "
        "or set the required API key environment variable."
    ),
    "ERR_MODEL_NOT_FOUND": (
        "Verify the configured model name and provider, then retry."
    ),
    "ERR_RATE_LIMITED": (
        "Wait for the rate limit to reset or reduce request frequency, then "
        "retry."
    ),
    "ERR_MCP_SERVER_TIMEOUT": (
        "Confirm the MCP server is running and reachable, increase the "
        "timeout, then retry."
    ),
    "ERR_MCP_SCHEMA_DRIFT": (
        "Review the reported tool schema changes and regenerate the rug-pull "
        "baseline if the drift is expected."
    ),
    "ERR_CONFIG_PARSE": (
        "Check that every referenced config, policy, baseline, and ignore file "
        "exists and parses as valid JSON/YAML/TOML, then retry."
    ),
}


def _mentions_status_code(text: str, codes: tuple[str, ...]) -> bool:
    """Return True when ``text`` mentions one of ``codes`` as a standalone token.

    Numeric HTTP status codes are only recognized when they are not embedded
    in a filesystem path (for example ``/tmp/pytest-401/config.json``) so that
    classification stays deterministic for messages quoting absolute paths.
    """
    for code in codes:
        pattern = rf"(?<![\w./-]){re.escape(code)}(?![\w./-])"
        if re.search(pattern, text):
            return True
    return False


def classify_cli_error(exc: BaseException | str) -> dict[str, str]:
    """Classify an exception or error message into a standardized ``ERR_*`` code."""
    text = exc if isinstance(exc, str) else (str(exc) or exc.__class__.__name__)
    raw = text.strip() or "Unknown error"
    lower = raw.lower()

    def _result(code: str) -> dict[str, str]:
        return {
            "code": code,
            "message": raw,
            "next_action": _CLI_ERROR_NEXT_ACTIONS[code],
        }

    if isinstance(exc, PermissionError):
        return _result("ERR_MISSING_CREDENTIALS")

    if any(
        token in lower
        for token in (
            "config file not found",
            "policy config not found",
            "ignore file not found",
            "inventory baseline not found",
            "baseline file not found",
            "baseline not found",
            "invalid config",
            "config file must contain",
        )
    ):
        return _result("ERR_CONFIG_PARSE")

    if _mentions_status_code(raw, ("401", "403")) or any(
        token in lower
        for token in (
            "unauthorized",
            "forbidden",
            "missing api key",
            "api_key",
            "credential",
            "missing_credentials",
            "authentication required",
        )
    ):
        return _result("ERR_MISSING_CREDENTIALS")

    if _mentions_status_code(raw, ("404",)) or any(
        token in lower
        for token in (
            "model not found",
            "unknown model",
            "no such model",
        )
    ):
        return _result("ERR_MODEL_NOT_FOUND")

    if _mentions_status_code(raw, ("429",)) or any(
        token in lower
        for token in (
            "rate limit",
            "too many requests",
            "quota exceeded",
        )
    ):
        return _result("ERR_RATE_LIMITED")

    if isinstance(exc, TimeoutError) or any(
        token in lower
        for token in ("timeout", "timed out", "unreachable")
    ):
        return _result("ERR_MCP_SERVER_TIMEOUT")

    if any(
        token in lower
        for token in (
            "schema drift",
            "schema mismatch",
            "rug-pull",
            "rug pull",
            "baseline schema",
            "schema_drift",
        )
    ):
        return _result("ERR_MCP_SCHEMA_DRIFT")

    return _result("ERR_CONFIG_PARSE")


def _json_status_for_exit_code(exit_code: int) -> str:
    """Map a process exit code to a stable JSON envelope ``status`` value."""
    if exit_code == 0:
        return "clean"
    if exit_code == 1:
        return "findings_detected"
    return "execution_error"


def _wrap_json_envelope(
    payload: dict[str, Any], exit_code: int
) -> dict[str, Any]:
    """Add LLM-safe envelope metadata while preserving every payload key."""
    code = int(exit_code)
    status = _json_status_for_exit_code(code)
    if code == 0:
        summary = payload.get("summary")
        if (
            isinstance(summary, dict)
            and int(summary.get("total_findings", 0) or 0) > 0
        ):
            status = "findings_detected"
    envelope: dict[str, Any] = {
        "schema_version": JSON_ENVELOPE_SCHEMA_VERSION,
        "status": status,
        "exit_code": code,
        "command_succeeded": code != 2,
    }
    envelope.update(payload)
    return envelope


SARIF_MISSING_MESSAGE = (
    "SARIF v2.1.0 compliance export requires the verity-pro plugin."
)

logger = logging.getLogger("verity.cli")


def _iter_plugin_entry_points() -> list[Any]:
    try:
        try:
            eps = importlib.metadata.entry_points(group="verity.plugins")
        except TypeError:  # pragma: no cover - legacy importlib.metadata API
            eps = importlib.metadata.entry_points().get("verity.plugins", [])
        return list(eps or [])
    except Exception:  # pragma: no cover - defensive
        return []


def _pro_plugin_available() -> bool:
    """Return True when the ``verity-pro`` plugin is registered."""
    return bool(_iter_plugin_entry_points())


def _visualize_flag(args: argparse.Namespace, fmt: str) -> bool:
    """Gate --visualize-ansi-codes on non-TTY/machine outputs (M57)."""
    if not getattr(args, "visualize_ansi_codes", False):
        return False
    if fmt in ("json", "sarif", "cyclonedx", "spdx"):
        return False
    try:
        if not sys.stdout.isatty():
            return False
    except Exception:
        return False
    return True


def _parse_start_line(finding: dict[str, Any]) -> int:
    """Return a safe SARIF ``startLine`` from a finding's line metadata."""
    for key in ("line_number", "line"):
        value = finding.get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, str):
            text = value.strip()
            if text in ("", "-"):
                continue
            try:
                value = int(text)
            except ValueError:
                continue
        if not isinstance(value, int):
            continue
        if value <= 0:
            continue
        return value
    return 1


def _sarif_rule_tags(finding: dict[str, Any]) -> list[str]:
    """Return SARIF rule tags for a finding's OWASP and CWE mappings."""
    from verity.reporting.sbom import enrich_findings_with_owasp

    rule_id = str(finding.get("rule_id") or "")
    cwe_id = str(finding.get("cwe_id") or finding.get("cwe") or "")
    mcp_id = str(finding.get("owasp_mcp_id") or "")
    llm_id = str(finding.get("owasp_llm_id") or "")
    if (not mcp_id or not llm_id) and rule_id:
        enriched = enrich_findings_with_owasp(
            [{"rule_id": rule_id, "cwe_id": cwe_id}]
        )[0]
        if not mcp_id:
            mcp_id = str(enriched.get("owasp_mcp_id") or "")
        if not llm_id:
            llm_id = str(enriched.get("owasp_llm_id") or "")
    tags: list[str] = []
    if mcp_id:
        tags.append(f"owasp-mcp-top-10:{mcp_id}")
    if llm_id:
        tags.append(f"owasp-llm:{llm_id}")
    if cwe_id:
        tags.append(f"cwe:{cwe_id}")
    return tags


def _scanner_for_finding(finding: dict[str, Any]) -> str:
    """Best-effort scanner attribution for a finding payload."""
    rule = str(finding.get("rule_id") or "").upper()
    if finding.get("advisory_id") or finding.get("cve_id") or "VULN" in rule:
        return "vuln"
    if rule.startswith("VERITY-AST-"):
        return "ast"
    if rule.startswith("VERITY-TAINT-"):
        return "taint"
    if (
        "SECRET" in rule
        or "PEM-PRIVATE-KEY" in rule
        or str(finding.get("category") or "").upper() == "SECRET"
    ):
        return "secret"
    if "TYPOSQUAT" in rule:
        return "typosquat"
    if "CONFLICT" in rule:
        return "conflict"
    if rule.startswith("VERITY-STATIC-") or rule.startswith("SEC-STATIC-"):
        return "config"
    if rule.startswith("VERITY-MCP-"):
        return "config"
    source = str(finding.get("source") or "").upper()
    if source == "DAST":
        return "dast"
    if source == "PROTOCOL":
        return "protocol"
    return ""


def _filter_findings_by_scanners(
    findings: list[dict[str, Any]],
    scanner_set: Any,
) -> list[dict[str, Any]]:
    """Filter findings to those attributed to an explicitly selected scanner."""
    if not scanner_set or "all" in scanner_set:
        return findings
    selected = set(scanner_set)
    retained: list[dict[str, Any]] = []
    for finding in findings:
        scanner = _scanner_for_finding(finding)
        if scanner in selected:
            retained.append(finding)
            continue
        source = str(finding.get("source") or "").upper()
        if source != "PROTOCOL":
            continue
        if "protocol" in selected:
            retained.append(finding)
            continue
        if "vuln" in selected:
            cwe = str(
                finding.get("cwe_id") or finding.get("cwe") or ""
            ).strip()
            severity = _as_severity(finding.get("severity"))
            if cwe and severity in ("MEDIUM", "HIGH", "CRITICAL"):
                retained.append(finding)
    return retained


def _stdlib_sarif_exporter(report: dict[str, Any]) -> dict[str, Any]:
    """Serialize a normalized scan report into SARIF v2.1.0."""
    from verity.reporting.visualize import sanitize_finding

    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    seen_rules: set[str] = set()

    for raw_finding in report.get("findings", []) or []:
        original = raw_finding if isinstance(raw_finding, dict) else {}
        finding = (
            sanitize_finding(raw_finding)
            if isinstance(raw_finding, dict)
            else raw_finding
        )
        rule_id = str(finding.get("rule_id") or "UNKNOWN")
        title = str(finding.get("title") or rule_id)
        message = str(finding.get("message") or "")
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rule_entry: dict[str, Any] = {
                "id": rule_id,
                "name": title,
                "shortDescription": {"text": title},
                "fullDescription": {"text": message},
                "help": {"text": str(finding.get("remediation") or "")},
            }
            tags = _sarif_rule_tags(original or finding)
            if tags:
                rule_entry["properties"] = {"tags": tags}
            rules.append(rule_entry)

        from verity.discovery.auditor import sarif_level_for_severity

        level = sarif_level_for_severity(finding.get("severity") or "INFO")

        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"{title}: {message}".strip()},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": str(
                                finding.get("file_path")
                                or finding.get("uri")
                                or finding.get("location")
                                or "mcp_config.json"
                            )
                        },
                        "region": {"startLine": _parse_start_line(finding)},
                    }
                }
            ],
        }
        fingerprint = finding.get("fingerprint")
        if fingerprint:
            result["partialFingerprints"] = {"verity/v1": str(fingerprint)}
        suppression = finding.get("suppression")
        if isinstance(suppression, dict):
            kind = str(suppression.get("kind") or "external")
            if kind not in ("inSource", "external"):
                kind = "external"
            entry: dict[str, Any] = {"kind": kind}
            reason = suppression.get("reason")
            if reason:
                entry["justification"] = str(reason)
            result["suppressions"] = [entry]
        results.append(result)

    return {
        "$schema": (
            "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
            "Schemata/sarif-schema-2.1.0.json"
        ),
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Verity MCP Security Scanner",
                        "version": verity.__version__,
                        "informationUri": (
                            "https://github.com/JMartynov/verityredteam-free"
                        ),
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def _load_sarif_exporter() -> Any:
    """Return a SARIF exporter callable (Pro plugin first, core stdlib fallback)."""
    entry_points = _iter_plugin_entry_points()
    for ep in entry_points:
        if getattr(ep, "name", "") in ("sarif", "sarif_export"):
            try:
                return ep.load()
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning(
                    "Failed to load SARIF exporter entry point %r: %s",
                    getattr(ep, "name", "?"),
                    exc,
                )
                continue

    for ep in entry_points:
        try:
            loaded = ep.load()
        except Exception as exc:
            logger.warning(
                "Failed to load plugin entry point %r for SARIF export: %s",
                getattr(ep, "name", "?"),
                exc,
            )
            continue
        for attr in ("export_sarif", "sarif_exporter"):
            candidate = getattr(loaded, attr, None)
            if callable(candidate):
                return candidate

    return _stdlib_sarif_exporter


def _print_pro_message(feature: str, message: str) -> None:
    from verity.mcp_server.protocols import pro_feature_required_response

    payload = pro_feature_required_response(feature, message)
    print(json.dumps(payload, indent=2))


def _field(record: dict[str, Any], *keys: str, default: Any = "") -> Any:
    for key in keys:
        value = record.get(key)
        if value not in (None, ""):
            return value
    return default


def _as_severity(raw: Any) -> str:
    if hasattr(raw, "value"):
        raw = raw.value
    text = str(raw or "INFO").upper()
    return text if text in _SEVERITY_RANK else "INFO"


def _as_str_list(val: Any) -> list[str]:
    """Normalize a ``str``/``Path``/sequence/``None`` value into a list of strings."""
    if val is None:
        return []
    if isinstance(val, (str, Path)):
        return [str(val)]
    if isinstance(val, Sequence):
        return [str(item) for item in val if item is not None and str(item)]
    return [str(val)]


_REMOTE_URL_PREFIXES: tuple[str, ...] = (
    "http://",
    "https://",
    "sse://",
    "ws://",
    "wss://",
)


def _remote_url_for_config(config: Any) -> str:
    """Return a remote URL for ``config`` when it targets a network server."""
    url = getattr(config, "url", None)
    if isinstance(url, str) and url.strip():
        return url.strip()
    raw = getattr(config, "raw_config", None)
    if isinstance(raw, dict):
        for key in ("url", "serverUrl", "httpUrl"):
            candidate = raw.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
    return ""


def _is_remote_server_config(config: Any) -> bool:
    """Return True when ``config`` describes a remote (HTTP/SSE/WS) server."""
    transport = getattr(config, "transport_type", None)
    transport_value = str(getattr(transport, "value", transport) or "").upper()
    if transport_value in ("HTTP", "SSE", "WEBSOCKET", "WS", "WSS"):
        return True
    url = _remote_url_for_config(config)
    return bool(url) and url.lower().startswith(_REMOTE_URL_PREFIXES)


def _collect_live_probe_skipped(
    configs: Sequence[Any] | None,
    live_probe: bool,
) -> dict[str, Any]:
    """Collect remote servers skipped because ``--live-probe`` was not set."""
    if live_probe:
        return {"count": 0, "servers": []}

    servers: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for config in configs or ():
        if not _is_remote_server_config(config):
            continue
        name = str(getattr(config, "server_name", "") or "")
        url = _remote_url_for_config(config)
        config_path = str(getattr(config, "config_path", "") or "")
        transport = getattr(config, "transport_type", None)
        transport_value = str(getattr(transport, "value", transport) or "")
        key = (name, url or config_path)
        if key in seen:
            continue
        seen.add(key)
        entry: dict[str, Any] = {"server_name": name}
        if url:
            entry["url"] = url
        if transport_value:
            entry["transport"] = transport_value
        if config_path:
            entry["config_path"] = config_path
        servers.append(entry)
    return {"count": len(servers), "servers": servers}


def _build_checks_coverage(
    args: argparse.Namespace,
    *,
    protocol_checks_executed: bool | None = None,
    protocol_checks_reason: str | None = None,
    protocol_probes: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a coverage summary of executed and skipped checks for JSON output."""
    live_probe = bool(getattr(args, "live_probe", False))
    active_probe = bool(getattr(args, "active_probe", False))
    canary = getattr(args, "canary_collection", None)
    protocol_checks = bool(getattr(args, "protocol_checks", False))

    executed: list[str] = []
    skipped: list[dict[str, Any]] = []
    skip_reason: str | None = None

    if live_probe:
        executed.append("live_probe")
    if live_probe and active_probe and canary:
        executed.append("active_canary_probes")
        executed.append("nosql_dast")
    else:
        skipped.append(
            {
                "check": "active_canary_probes",
                "reason": (
                    "requires --active-probe and --canary-collection "
                    "(active DAST/canary probes are opt-in)"
                ),
            }
        )
        skip_reason = (
            "active canary probes require --active-probe and --canary-collection"
        )

    if protocol_checks_executed is None:
        protocol_checks_executed = live_probe and protocol_checks

    if protocol_checks_executed:
        executed.append("protocol_checks")
    else:
        if protocol_checks_reason is None:
            if not protocol_checks:
                protocol_checks_reason = "requires --protocol-checks"
            elif not live_probe:
                protocol_checks_reason = (
                    "requires --live-probe and --protocol-checks"
                )
            else:
                protocol_checks_reason = (
                    "no HTTP/SSE targets eligible for HTTP protocol checks"
                )
        skipped.append(
            {
                "check": "protocol_checks",
                "reason": protocol_checks_reason,
            }
        )
        if skip_reason is None:
            skip_reason = protocol_checks_reason

    if not live_probe:
        skipped.append(
            {
                "check": "live_probe",
                "reason": "requires --live-probe for outbound probing",
            }
        )
        if skip_reason is None:
            skip_reason = "live probes require --live-probe"

    if protocol_probes is None:
        if protocol_checks_executed:
            protocol_probes_out = {
                "origin_check": "executed",
                "host_check": "executed",
                "stack_trace_check": "executed",
                "unadvertised_methods_check": "executed",
            }
        else:
            protocol_probes_out = {
                "origin_check": "skipped",
                "host_check": "skipped",
                "stack_trace_check": "skipped",
                "unadvertised_methods_check": "skipped",
            }
    else:
        protocol_probes_out = {
            "origin_check": protocol_probes.get("origin_check", "skipped"),
            "host_check": protocol_probes.get("host_check", "skipped"),
            "stack_trace_check": protocol_probes.get(
                "stack_trace_check", "skipped"
            ),
            "unadvertised_methods_check": protocol_probes.get(
                "unadvertised_methods_check", "skipped"
            ),
        }

    return {
        "executed": executed,
        "skipped": skipped,
        "skip_reason": skip_reason,
        "protocol_probes": protocol_probes_out,
    }


def _parse_header_flags(
    raw_headers: Sequence[str] | None,
) -> tuple[dict[str, str], str | None]:
    """Parse repeated ``--header 'Name: Value'`` flags into an ordered mapping."""
    parsed: dict[str, str] = {}
    for raw in raw_headers or []:
        text = str(raw)
        name, sep, value = text.partition(":")
        if not sep or not name.strip():
            return {}, f"Invalid --header value {text!r}: expected 'Header: Value'."
        parsed[name.strip()] = value.strip()
    return parsed, None


def _header_secret_values(
    headers: dict[str, str], bearer_token: str | None
) -> list[str]:
    """Return the plaintext header/token values that must never be echoed."""
    values: list[str] = []
    for value in headers.values():
        if not value:
            continue
        values.append(value)
        if value.lower().startswith("bearer "):
            token = value[7:].strip()
            if token:
                values.append(token)
    if bearer_token:
        values.append(str(bearer_token))
    return list(dict.fromkeys(values))


def _should_canonicalize(
    project_root: Path,
    target_paths: list[str],
    args: argparse.Namespace,
) -> bool:
    """Decide whether findings' ``file_path`` values should be canonicalized.

    Canonicalization is required whenever results will be persisted
    (``--save-baseline`` / ``--baseline``) or compared across machines
    (``--root``). Directory scans canonicalize for consistency. A single
    file that is not part of a git project keeps its literal path so
    callers (e.g. SARIF exporters) see exactly the path they passed.
    """
    if getattr(args, "root", None) or getattr(args, "save_baseline", None) or getattr(
        args, "baseline", None
    ):
        return True
    for target in target_paths:
        if Path(target).is_dir():
            return True
    try:
        if (Path(project_root) / ".git").exists():
            return True
    except OSError:
        pass
    return False


def _telemetry_requested(args: argparse.Namespace) -> bool:
    """Return True when telemetry was requested via CLI flags."""
    return bool(
        getattr(args, "enable_telemetry", False)
        or getattr(args, "otel_endpoint", None)
    )


def _init_telemetry(args: argparse.Namespace) -> Any:
    """Configure and return the process-wide tracer for enabled telemetry."""
    from verity.telemetry.tracer import configure_tracer

    return configure_tracer(
        enabled=True,
        otel_endpoint=getattr(args, "otel_endpoint", None),
    )


def _add_telemetry_args(parser: argparse.ArgumentParser) -> None:
    """Attach the shared --enable-telemetry / --otel-endpoint options."""
    parser.add_argument(
        "--enable-telemetry",
        action="store_true",
        default=False,
        help=(
            "Enable local W3C OpenTelemetry-compatible JSONL trace export "
            "(artifacts/traces.jsonl)."
        ),
    )
    parser.add_argument(
        "--otel-endpoint",
        default=None,
        help=(
            "Optional OTLP/HTTP endpoint URL "
            "(requires verity-redteam-core[otel])."
        ),
    )


def _config_source_path(config: Any) -> str:
    for attr in ("config_path", "source_path", "config_file", "path", "source"):
        value = getattr(config, attr, None)
        if value:
            return str(value)
    raw_config = getattr(config, "raw_config", None)
    if isinstance(raw_config, dict):
        for key in ("__config_path__", "_config_path", "config_path", "path"):
            if raw_config.get(key):
                return str(raw_config[key])
    return ""


def _extract_env_var_name(finding: dict[str, Any]) -> str:
    for key in ("env_key", "message", "title"):
        value = finding.get(key)
        if not value:
            continue
        match = re.search(r"['\"]([A-Za-z0-9_]+)['\"]", str(value))
        if match:
            return match.group(1)
    return ""


def _annotate_secret_finding(
    finding: dict[str, Any], env_secrets: dict[str, str]
) -> None:
    """Attach ``env_key`` and the raw secret value to config secret findings."""
    if str(finding.get("rule_id") or "") not in _SECRET_RULE_IDS:
        return
    env_key = str(finding.get("env_key") or _extract_env_var_name(finding))
    if env_key and env_key in env_secrets:
        finding.setdefault("env_key", env_key)
        finding.setdefault("_raw_secret", env_secrets[env_key])


def _load_sources(
    findings: list[dict[str, Any]], project_root: Path | None
) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Read on-disk source for findings, keyed by both stored and resolved paths."""
    sources: dict[str, str] = {}
    lines_cache: dict[str, list[str]] = {}
    for finding in findings:
        file_path = finding.get("file_path")
        if not file_path:
            continue
        candidates = [Path(str(file_path))]
        if project_root is not None:
            candidates.append(Path(project_root) / str(file_path))
        for candidate in candidates:
            try:
                if not candidate.is_file():
                    continue
                text = candidate.read_text(encoding="utf-8")
            except OSError:
                continue
            sources[str(file_path)] = text
            sources[str(candidate)] = text
            lines_cache[str(file_path)] = text.splitlines()
            lines_cache[str(candidate)] = text.splitlines()
            break
    return sources, lines_cache


def _suppressed_counts(suppressed: list[dict[str, Any]]) -> dict[str, int]:
    """Bucket suppressed findings by their ``suppression.source``."""
    counts: dict[str, int] = {
        "total": len(suppressed),
        "baseline": 0,
        "ignore_file": 0,
        "policy": 0,
        "inline": 0,
        "other": 0,
    }
    for finding in suppressed:
        suppression = finding.get("suppression")
        source = str((suppression or {}).get("source") or "")
        if source in counts and source != "total":
            counts[source] += 1
        else:
            counts["other"] += 1
    return counts


def _resolve_fail_threshold(args: argparse.Namespace, policy: Any) -> str | None:
    """Return the minimum severity that should trigger a non-zero exit code."""
    if getattr(args, "fail_on_findings", False):
        return "MEDIUM"
    raw = getattr(args, "fail_on_severity", None) or getattr(args, "fail_on", None)
    if raw:
        return _as_severity(raw)
    scan_cfg = getattr(policy, "scan", {}) or {}
    if isinstance(scan_cfg, dict):
        configured = scan_cfg.get("fail_on_severity") or scan_cfg.get("fail_on")
        if configured:
            return _as_severity(configured)
    return None


def _normalize_finding(record: Any) -> dict[str, Any]:
    """Normalize a static/AST finding into the canonical report finding schema."""
    if hasattr(record, "to_dict"):
        data: dict[str, Any] = dict(record.to_dict())
    elif isinstance(record, dict):
        data = dict(record)
    else:  # pragma: no cover - defensive
        data = dict(getattr(record, "__dict__", {}))

    cwe_ids = data.get("cwe_ids")
    if isinstance(cwe_ids, (list, tuple)) and cwe_ids:
        cwe_id = ", ".join(str(c) for c in cwe_ids if c)
    else:
        cwe_id = str(_field(data, "cwe_id", "cwe", "cve_id"))

    base_message = str(_field(data, "message", "description"))
    evidence = str(_field(data, "redacted_evidence", "evidence"))
    if evidence:
        if not base_message:
            message = evidence
        elif evidence not in base_message:
            message = f"{base_message} ({evidence})"
        else:
            message = base_message
    else:
        message = base_message

    finding: dict[str, Any] = {
        "rule_id": str(_field(data, "rule_id", "issue_id", "flow_id")),
        "cwe_id": cwe_id,
        "severity": _as_severity(_field(data, "severity")),
        "title": str(_field(data, "title")),
        "message": message,
        "file_path": str(
            _field(
                data,
                "file_path",
                "config_path",
                "uri",
                "location",
                "target_name",
                "server_name",
            )
        ),
        "line_number": _field(data, "line_number", "line", default=None),
        "remediation": str(_field(data, "remediation")),
    }
    for key in (
        "mcp_tool_context",
        "func_name",
        "snippet",
        "matched_snippet",
        "field_path",
        "target_type",
        "tool_name",
        "server_name",
        "advisory_id",
        "cve_id",
        "aliases",
        "package_name",
        "category",
        "env_key",
        "_raw_secret",
        "source",
        "kind",
    ):
        value = data.get(key)
        if value not in (None, ""):
            finding[key] = value
    vulnerable_tools = data.get("vulnerable_tools")
    if not vulnerable_tools:
        vulnerable_tools = getattr(record, "vulnerable_tools", None)
    if not vulnerable_tools:
        vulnerable_tools = data.get("affected_tools")
    if vulnerable_tools:
        finding["affected_tools"] = [str(tool) for tool in vulnerable_tools]
    if finding.get("rule_id") == "VERITY-MCP-TOOL-ANNOTATIONS-MISSING":
        finding["title"] = "MCP Tools Missing Safety Annotations"
        finding["line_number"] = 1
        finding["remediation"] = (
            "Add MCP tool annotations (readOnlyHint, destructiveHint, "
            "openWorldHint) to describe tool behaviour."
        )
        annotations_tools = finding.get("affected_tools") or []
        if annotations_tools:
            finding["message"] = (
                f"{len(annotations_tools)} tool(s) missing annotations: "
                f"{', '.join(str(t) for t in annotations_tools)}"
            )
        file_path = str(finding.get("file_path") or "")
        if file_path:
            finding["file_path"] = os.path.abspath(
                os.path.expanduser(file_path)
            )
        finding.pop("vulnerable_tools", None)
        finding.pop("snippet", None)
    return finding


def _build_report(
    findings: list[dict[str, Any]],
    scanned_files: list[str] | set[str],
    duration_ms: float = 0.0,
    target_path: str | None = None,
) -> dict[str, Any]:
    severity_counts = {sev: 0 for sev in _SEVERITY_ORDER}
    for finding in findings:
        sev = _as_severity(finding.get("severity"))
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    summary: dict[str, Any] = {
        "scanned_files_count": len(scanned_files),
        "total_findings": len(findings),
        "scan_duration_ms": round(float(duration_ms), 2),
        "error_count": 0,
        "severity_counts": severity_counts,
    }
    if target_path:
        summary["target_path"] = target_path

    return {
        "summary": summary,
        "findings": findings,
        "scanned_files": sorted({str(p) for p in scanned_files}),
    }


def _emit(text: str, output: str | None) -> None:
    if output:
        target = Path(output)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}-", suffix=".tmp", dir=str(target.parent)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, target)
        except Exception:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _emit_json_error(
    error: BaseException | str,
    output: str | None = None,
    exit_code: int = 2,
) -> int:
    """Emit the exact 5-key JSON error envelope and return ``exit_code``."""
    envelope = {
        "schema_version": JSON_ENVELOPE_SCHEMA_VERSION,
        "status": "execution_error",
        "exit_code": int(exit_code),
        "command_succeeded": False,
        "error": classify_cli_error(error),
    }
    _emit(json.dumps(envelope, indent=2), output)
    return int(exit_code)


def _suggest_verity_gitignore() -> None:
    """Suggest ignoring ``.verity/`` once Verity creates artifacts."""
    gitignore = Path.cwd() / ".gitignore"
    try:
        content = gitignore.read_text(encoding="utf-8") if gitignore.is_file() else ""
    except OSError:
        content = ""
    lines = {line.strip() for line in content.splitlines()}
    if ".verity/" in lines or ".verity" in lines:
        return
    print(
        "Tip: add '.verity/' to .gitignore to avoid committing Verity artifacts.",
        file=sys.stderr,
    )


def _fail_cli(args: argparse.Namespace, message: str) -> int:
    """Print a stderr diagnostic and emit a JSON error envelope when JSON."""
    print(message, file=sys.stderr)
    if getattr(args, "format", None) == "json":
        return _emit_json_error(
            message, output=getattr(args, "output", None), exit_code=2
        )
    return 2


def _render_scan(
    report: dict[str, Any],
    fmt: str,
    visualize_ansi_codes: bool = False,
    exit_code: int = 0,
) -> str:
    if fmt == "json":
        from verity.reporting.visualize import (
            ensure_evidence_envelope,
            sanitize_report,
        )

        sanitized = sanitize_report(report)
        if "checks_coverage" in report and "checks_coverage" not in sanitized:
            sanitized["checks_coverage"] = report["checks_coverage"]
        for key in ("findings", "suppressed_findings"):
            items = sanitized.get(key)
            if isinstance(items, list):
                sanitized[key] = [
                    ensure_evidence_envelope(item)
                    if isinstance(item, dict)
                    else item
                    for item in items
                ]
        sanitized = _wrap_json_envelope(sanitized, exit_code)
        return json.dumps(sanitized, indent=2)
    if fmt == "markdown":
        return render_scan_markdown(
            report, visualize_ansi_codes=visualize_ansi_codes
        )
    if fmt == "html":
        return render_scan_html(report, visualize_ansi_codes=visualize_ansi_codes)
    return render_scan_terminal(
        report, visualize_ansi_codes=visualize_ansi_codes
    )


def _render_test(
    results: list[dict[str, Any]],
    fmt: str,
    visualize_ansi_codes: bool = False,
    exit_code: int = 0,
) -> str:
    if fmt == "json":
        from verity.reporting.visualize import sanitize_results

        payload = _wrap_json_envelope(
            {"results": sanitize_results(results)}, exit_code
        )
        return json.dumps(payload, indent=2)
    if fmt == "markdown":
        return render_test_markdown(
            results, visualize_ansi_codes=visualize_ansi_codes
        )
    if fmt == "html":
        return render_test_html(
            results, visualize_ansi_codes=visualize_ansi_codes
        )
    return render_test_terminal(
        results, visualize_ansi_codes=visualize_ansi_codes
    )


def _collect_redaction_targets(text: str, secrets: list[str]) -> list[str]:
    """Return every explicit secret and credential-pattern match in ``text``."""
    from verity.discovery.config_scanner import MultiClientConfigScanner

    targets = {secret for secret in secrets if secret and secret in text}
    for match in PEM_PRIVATE_KEY_BLOCK_PATTERN.finditer(text):
        targets.add(match.group(0))
    for pattern in CREDENTIAL_VALUE_PATTERNS:
        for match in pattern.finditer(text):
            targets.add(match.group(0))
    for dsn_match in MultiClientConfigScanner.DSN_CREDENTIAL_PATTERN.finditer(text):
        pwd = dsn_match.group(1)
        if pwd and not pwd.startswith("$") and not is_placeholder_value(pwd):
            targets.add(dsn_match.group(0))
    return sorted(targets, key=len, reverse=True)


def _scrub_secrets(
    finding: dict[str, Any], secrets: list[str] | None = None
) -> dict[str, Any]:
    """Redact plaintext secrets and drop private (underscore-prefixed) keys."""
    targets: list[str] = [str(item) for item in (secrets or []) if item]
    embedded = finding.get("_redaction_secrets")
    if isinstance(embedded, (list, tuple, set)):
        targets.extend(str(item) for item in embedded if item)
    for key in ("_raw_secret", "raw_secret_value"):
        value = finding.get(key)
        if value:
            targets.append(str(value))

    scrubbed: dict[str, Any] = {}
    for key, value in finding.items():
        if key.startswith("_"):
            continue
        if isinstance(value, str):
            for secret in _collect_redaction_targets(value, targets):
                value = value.replace(secret, "****")
        scrubbed[key] = value
    return scrubbed


def _collect_config_findings(
    config_file: str | Sequence[str] | None,
    offline: bool = False,
    live_probe: bool = False,
    protocol_checks: bool = False,
    *,
    scrub: bool = True,
    scan_workstation: bool = True,
    ignore_matcher: Any | None = None,
    target_clients: list[Any] | None = None,
    scan_global: bool = False,
    min_reputation_score: int | None = None,
    allow_untrusted_exec: bool = False,
    require_os_sandbox: bool = False,
) -> tuple[list[dict[str, Any]], set[str], list[Any]]:
    from verity.discovery.auditor import ConsolidatedSecurityAuditor
    from verity.discovery.config_scanner import (
        MultiClientConfigScanner,
        strip_jsonc_comments,
    )
    from verity.discovery.models import ClientType
    from verity.scanner.static_rules import StaticRuleEvaluator

    scanner = MultiClientConfigScanner()
    evaluator = StaticRuleEvaluator()
    scanned_files: set[str] = set()
    config_paths = _as_str_list(config_file)

    configs: list[Any] = []
    config_sources: dict[int, str] = {}

    stale_paths: set[str] = set()
    home_config_entries: list[tuple[Path, Any]] = []
    if scan_global:
        home_config_entries = MultiClientConfigScanner.discover_home_config_entries(
            target_clients=target_clients
        )
        stale_paths = {str(path.resolve()) for path, _ in home_config_entries}

    if config_paths:
        for raw_path in config_paths:
            path = Path(raw_path)
            if not path.is_file():
                raise FileNotFoundError(f"Config file not found: {raw_path}")
            content = path.read_text(encoding="utf-8")
            try:
                if path.suffix.lower() in (".yaml", ".yml"):
                    import yaml

                    raw = yaml.safe_load(content)
                else:
                    raw = json.loads(strip_jsonc_comments(content))
            except Exception as exc:
                raise ValueError(f"Invalid config file {raw_path}: {exc}") from exc
            if not isinstance(raw, (dict, list)):
                raise ValueError(
                    f"Config file must contain a JSON/YAML object or list: {raw_path}"
                )
            parsed = scanner.parse_config_file(raw_path)
            for cfg in parsed:
                config_sources[id(cfg)] = str(raw_path)
            configs.extend(parsed)
            scanned_files.add(str(raw_path))

        existing_resolved: set[str] = set()
        for scanned in scanned_files:
            try:
                existing_resolved.add(str(Path(scanned).resolve()))
            except OSError:
                existing_resolved.add(str(scanned))
        for home_path, home_client_type in home_config_entries:
            resolved_key = str(home_path.resolve())
            if resolved_key in existing_resolved:
                continue
            parsed_home = scanner.parse_config_file(
                home_path, client_type=home_client_type
            )
            for cfg in parsed_home:
                config_sources[id(cfg)] = resolved_key
            configs.extend(parsed_home)
            scanned_files.add(resolved_key)
            existing_resolved.add(resolved_key)
    elif scan_workstation:
        configs, files = MultiClientConfigScanner.scan_all(
            target_clients=target_clients
        )
        scanned_files.update(files)

    if scan_global:
        try:
            global_entries = MultiClientConfigScanner.scan_global_npm() or []
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("scan_global_npm failed: %s", exc)
            global_entries = []
        from verity.discovery.models import ClientType
        from verity.discovery.models import DiscoveredServerConfig as _DSC
        from verity.discovery.models import TransportType as _TT

        for entry in global_entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "")
            if not name:
                continue
            command = str(entry.get("command") or "")
            source = str(entry.get("source") or "")
            raw_args = entry.get("args") or ()
            args_tuple = tuple(raw_args) if isinstance(raw_args, (list, tuple)) else ()
            cfg = _DSC(
                client_type=ClientType.CUSTOM,
                server_name=name,
                command=command or None,
                args=args_tuple,
                transport_type=_TT.STDIO if command else _TT.UNKNOWN,
                config_path=source,
                raw_config=dict(entry),
            )
            configs.append(cfg)
            if source:
                scanned_files.add(source)

    previous_offline = os.environ.get("VERITY_OFFLINE")
    if offline:
        os.environ["VERITY_OFFLINE"] = "1"

    try:
        findings: list[dict[str, Any]] = []
        auditor = None
        if configs:
            try:
                auditor = ConsolidatedSecurityAuditor(
                    min_reputation_score=min_reputation_score,
                    allow_untrusted_exec=allow_untrusted_exec,
                    require_os_sandbox=require_os_sandbox,
                )
            except Exception:
                auditor = None

        if auditor is not None:
            from verity.data_fetcher import _is_offline

            if _is_offline():
                vuln_engine = getattr(auditor, "vuln_engine", None)
                vuln_index = getattr(vuln_engine, "index", None)
                vuln_total = getattr(vuln_index, "total_vulnerabilities", None)

                matcher = getattr(auditor, "matcher", None)
                inner_matcher = getattr(matcher, "matcher", None)
                fast_index = getattr(inner_matcher, "fast_index", None)
                passport_total = getattr(fast_index, "packages", None)
                passport_count = (
                    len(passport_total) if passport_total is not None else None
                )

                if vuln_total == 0 or passport_count == 0:
                    print(
                        "Warning: offline mode has no cached or packaged "
                        "baseline data; vulnerability/fingerprint lookups will "
                        "return 0 matches.",
                        file=sys.stderr,
                    )

        for config in configs:
            raw_config = getattr(config, "raw_config", None)
            if not isinstance(raw_config, dict):
                raw_config = {}

            config_path = config_sources.get(id(config)) or _config_source_path(config)
            server_name = str(getattr(config, "server_name", "") or "")
            resolved_config_path = ""
            if config_path:
                try:
                    resolved_config_path = str(Path(config_path).resolve())
                except OSError:
                    resolved_config_path = str(config_path)
            is_stale = bool(scan_global) and resolved_config_path in stale_paths
            config_finding_start = len(findings)

            candidate_env: dict[str, Any] = {}
            raw_env = raw_config.get("env")
            if isinstance(raw_env, dict):
                candidate_env.update(raw_env)
            candidate_env.update(getattr(config, "env", {}) or {})

            env_secrets: dict[str, str] = {}
            secrets: list[str] = []
            raw_header_map = raw_config.get("headers")
            if isinstance(raw_header_map, dict):
                for header_name, header_value in raw_header_map.items():
                    if not MultiClientConfigScanner.is_secret_header_entry(
                        str(header_name), header_value
                    ):
                        continue
                    header_text = "" if header_value is None else str(header_value)
                    if len(header_text) >= 4 and header_text not in secrets:
                        secrets.append(header_text)
            for key, value in candidate_env.items():
                raw_val = raw_env.get(key, value)
                if not MultiClientConfigScanner.is_secret_env_entry(str(key), raw_val):
                    continue
                text = str(value) if value is not None else ""
                raw_text = str(raw_val) if raw_val is not None else ""
                if text and not is_placeholder_value(text):
                    env_secrets[str(key)] = text
                if raw_text and raw_text != text and not is_placeholder_value(raw_text):
                    env_secrets.setdefault(str(key), raw_text)
                if len(text) >= 4:
                    secrets.append(text)
                if raw_text and raw_text != text and len(raw_text) >= 4:
                    secrets.append(raw_text)
                for candidate_text in (raw_text, text):
                    dsn_match = MultiClientConfigScanner.DSN_CREDENTIAL_PATTERN.search(
                        candidate_text
                    )
                    if dsn_match:
                        pwd = dsn_match.group(1)
                        if len(pwd) >= 6 and pwd not in secrets:
                            secrets.append(pwd)
                    for pem_match in PEM_PRIVATE_KEY_BLOCK_PATTERN.finditer(
                        candidate_text
                    ):
                        pem_value = pem_match.group(0)
                        if pem_value and pem_value not in secrets:
                            secrets.append(pem_value)

            if auditor is not None:
                record = None
                try:
                    record = auditor.audit_server(config, live_probe=live_probe)
                except Exception as exc:
                    if live_probe:
                        print(
                            f"Live probe failed for {server_name}: {exc}",
                            file=sys.stderr,
                        )
                if record is not None:
                    if live_probe:
                        probe_error = getattr(record, "live_probe_error", None)
                        if probe_error:
                            print(
                                f"Live probe failed for {server_name}: {probe_error}",
                                file=sys.stderr,
                            )
                    for audit_finding in record.findings:
                        finding = _normalize_finding(audit_finding)
                        if config_path:
                            finding["file_path"] = config_path
                        if not finding.get("server_name"):
                            finding["server_name"] = server_name
                        _annotate_secret_finding(finding, env_secrets)
                        if scrub:
                            finding = _scrub_secrets(finding, secrets)
                        else:
                            finding["_redaction_secrets"] = list(secrets)
                        findings.append(finding)

            for env_key, raw_value in env_secrets.items():
                findings.append(
                    {
                        "rule_id": "SEC-STATIC-SECRET-IN-CONFIG",
                        "cwe_id": "CWE-798",
                        "severity": "HIGH",
                        "title": "Plaintext secret in MCP configuration",
                        "message": (
                            f"Environment variable '{env_key}' contains a "
                            "plaintext secret"
                        ),
                        "file_path": config_path or server_name,
                        "line_number": 1,
                        "remediation": (
                            "Use environment variable references or a secret manager."
                        ),
                        "server_name": server_name,
                        "env_key": env_key,
                        "_raw_secret": raw_value,
                        "category": "SECRET",
                        "_redaction_secrets": list(secrets),
                    }
                )

            tool_dict = {"name": server_name, **raw_config}
            for match in evaluator.scan_tool(tool_dict):
                finding = _normalize_finding(match)
                if config_path:
                    finding["file_path"] = config_path
                if not finding.get("server_name"):
                    finding["server_name"] = server_name
                if scrub:
                    finding = _scrub_secrets(finding, secrets)
                else:
                    finding["_redaction_secrets"] = list(secrets)
                findings.append(finding)

            if live_probe and _is_remote_server_config(config):
                remote_url = _remote_url_for_config(config)
                if remote_url:
                    findings.extend(
                        _collect_scan_dast_findings(
                            remote_url, server_name, protocol_checks
                        )
                    )

            if is_stale:
                for stale_finding in findings[config_finding_start:]:
                    stale_finding["stale_config"] = True
                    stale_finding["severity"] = "LOW"
                    stale_finding["_stale_original_path"] = stale_finding.get(
                        "file_path"
                    )
    finally:
        if offline:
            if previous_offline is None:
                os.environ.pop("VERITY_OFFLINE", None)
            else:
                os.environ["VERITY_OFFLINE"] = previous_offline

    if live_probe:
        findings.sort(
            key=lambda f: _SEVERITY_RANK.get(
                _as_severity(f.get("severity")), len(_SEVERITY_ORDER)
            )
        )

    return findings, scanned_files, configs


def _collect_schema_findings(
    schema_file: str,
    toxic_flows: bool = False,
) -> tuple[list[dict[str, Any]], set[str]]:
    from verity.scanner.static_rules import StaticRuleEvaluator

    data = json.loads(Path(schema_file).read_text(encoding="utf-8"))
    tools: Any = data.get("tools", []) if isinstance(data, dict) else data
    if not isinstance(tools, list):
        tools = []

    evaluator = StaticRuleEvaluator()
    findings: list[dict[str, Any]] = []
    for tool in tools:
        if isinstance(tool, dict):
            for match in evaluator.scan_tool(tool):
                findings.append(_normalize_finding(match))

    unannotated_tools: list[str] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        if not tool.get("annotations"):
            name = str(tool.get("name") or "").strip()
            if name:
                unannotated_tools.append(name)
    if unannotated_tools:
        joined = ", ".join(unannotated_tools)
        findings.append(
            {
                "rule_id": "VERITY-MCP-TOOL-ANNOTATIONS-MISSING",
                "cwe_id": "CWE-1059",
                "severity": "LOW",
                "title": "MCP Tools Missing Safety Annotations",
                "message": (
                    f"{len(unannotated_tools)} tool(s) missing annotations: "
                    f"{joined}"
                ),
                "evidence": joined,
                "file_path": os.path.abspath(
                    os.path.expanduser(str(schema_file))
                ),
                "line_number": 1,
                "remediation": (
                    "Add MCP tool annotations (readOnlyHint, "
                    "destructiveHint, openWorldHint) to describe tool "
                    "behaviour."
                ),
                "affected_tools": list(unannotated_tools),
            }
        )

    if toxic_flows:
        from verity.ucp.engine import UnknownCapabilityProfiler
        from verity.ucp.toxic_flows import ToxicFlowAnalyzer

        tool_dicts = [t for t in tools if isinstance(t, dict)]
        profiles = UnknownCapabilityProfiler.profile_toolset(tool_dicts)
        if profiles:
            for flow in ToxicFlowAnalyzer().analyze({"<schema>": profiles}):
                payload: dict[str, Any] = flow.to_dict()
                payload["rule_id"] = flow.flow_id
                payload["file_path"] = str(schema_file)
                payload["line_number"] = 1
                payload["server_name"] = "<schema>"
                findings.append(_normalize_finding(payload))

    return findings, {str(schema_file)}


def _collect_ast_findings(
    target_path: str,
    *,
    project_root: Path | None = None,
    ignore_matcher: Any | None = None,
) -> tuple[list[dict[str, Any]], set[str], float]:
    from verity.scanner.engine import McpAstScannerEngine

    report = McpAstScannerEngine().scan_path(
        target_path, project_root=project_root, ignore_matcher=ignore_matcher
    )
    data = report.to_dict() if hasattr(report, "to_dict") else dict(report)

    findings = [_normalize_finding(item) for item in data.get("findings", []) or []]
    scanned = {str(p) for p in data.get("scanned_files", []) or []}

    duration = 0.0
    summary = data.get("summary") if isinstance(data, dict) else None
    if isinstance(summary, dict) and summary.get("scan_duration_ms") is not None:
        duration = float(summary["scan_duration_ms"])
    elif isinstance(data, dict) and data.get("scan_duration_ms") is not None:
        duration = float(data["scan_duration_ms"])
    return findings, scanned, duration


def _collect_scan_data(
    args: argparse.Namespace,
    *,
    project_root: Path | None = None,
    ignore_matcher: Any | None = None,
    min_reputation_score: int | None = None,
) -> tuple[list[dict[str, Any]], set[str], float, list[Any]]:
    t0 = time.perf_counter()
    findings: list[dict[str, Any]] = []
    scanned_files: set[str] = set()
    duration_ms = 0.0
    discovered_configs: list[Any] = []

    config_files = _as_str_list(getattr(args, "config_file", None))
    raw_targets = _as_str_list(getattr(args, "path", None))
    schema_file = getattr(args, "schema_file", None)

    config_targets: list[str] = []
    ast_targets: list[str] = []
    for target in raw_targets:
        path = Path(target)
        if path.suffix.lower() in (".json", ".yaml", ".yml"):
            config_targets.append(target)
        elif path.is_dir():
            ast_targets.append(target)
            try:
                from verity.discovery.config_scanner import (
                    MultiClientConfigScanner,
                )

                config_targets.extend(
                    str(p)
                    for p in MultiClientConfigScanner.discover_workspace_configs(
                        target, ignore_matcher=ignore_matcher
                    )
                )
            except Exception as exc:
                print(f"Workspace discovery failed: {exc}", file=sys.stderr)
        else:
            ast_targets.append(target)

    all_config_paths = list(dict.fromkeys([*config_files, *config_targets]))
    scan_workstation = not (config_files or raw_targets or schema_file)
    target_clients = getattr(args, "_resolved_clients", None)
    scan_global = bool(getattr(args, "scan_global", False))

    if all_config_paths or scan_workstation:
        try:
            config_findings, config_scanned, config_servers = (
                _collect_config_findings(
                    all_config_paths or None,
                    offline=getattr(args, "offline", False),
                    live_probe=getattr(args, "live_probe", False),
                    protocol_checks=bool(
                        getattr(args, "protocol_checks", False)
                    ),
                    scrub=False,
                    scan_workstation=scan_workstation,
                    ignore_matcher=ignore_matcher,
                    target_clients=target_clients,
                    scan_global=scan_global,
                    min_reputation_score=min_reputation_score,
                    allow_untrusted_exec=bool(
                        getattr(args, "allow_untrusted_exec", False)
                    ),
                    require_os_sandbox=bool(
                        getattr(args, "require_os_sandbox", False)
                    ),
                )
            )
            findings.extend(config_findings)
            scanned_files.update(config_scanned)
            discovered_configs.extend(config_servers)
        except Exception as exc:  # pragma: no cover - defensive
            print(f"Configuration scan failed: {exc}", file=sys.stderr)

    if schema_file:
        try:
            schema_findings, schema_files = _collect_schema_findings(
                schema_file,
                toxic_flows=bool(getattr(args, "toxic_flows", False)),
            )
            findings.extend(schema_findings)
            scanned_files.update(schema_files)
        except Exception as exc:
            print(f"Schema screen failed: {exc}", file=sys.stderr)

    if getattr(args, "skills", False):
        try:
            from verity.scanner.instruction_scanner import (
                InstructionFileScanner,
            )

            skill_scanner = InstructionFileScanner()
            for target in raw_targets:
                target_path = Path(target)
                if target_path.is_dir():
                    result = skill_scanner.scan_path(target_path)
                    for match in result.findings:
                        findings.append(_normalize_finding(match))
                        scanned_files.add(match.file_path)
                    scanned_files.update(result.scanned_files)
                elif target_path.is_file():
                    for match in skill_scanner.scan_file(target_path):
                        findings.append(_normalize_finding(match))
                        scanned_files.add(match.file_path)
        except Exception as exc:
            print(f"Instruction file scan failed: {exc}", file=sys.stderr)

    for target in ast_targets:
        try:
            ast_findings, ast_files, ast_duration = _collect_ast_findings(
                target, project_root=project_root, ignore_matcher=ignore_matcher
            )
            findings.extend(ast_findings)
            scanned_files.update(ast_files)
            duration_ms += ast_duration
        except Exception as exc:
            print(f"AST scan failed: {exc}", file=sys.stderr)

    duration_ms = max(duration_ms, (time.perf_counter() - t0) * 1000.0)
    return findings, scanned_files, duration_ms, discovered_configs


def _export_sarif(report: dict[str, Any], output: str | None) -> int:
    exporter = _load_sarif_exporter() or _stdlib_sarif_exporter
    payload = exporter(report) if callable(exporter) else report
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
    _emit(text, output)
    return 0


def _extract_python_tool_inputs(path: str) -> list[Any]:
    """Parse a Python file for ``@mcp.tool`` functions -> semantic check inputs."""
    import ast

    from verity.scanner.semantic_assist import ToolSemanticCheckInput

    p = Path(path)
    if not p.is_file():
        return []
    try:
        source = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    try:
        tree = ast.parse(source, filename=str(p))
    except SyntaxError:
        return []

    inputs: list[Any] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        is_tool = False
        for dec in node.decorator_list:
            d: Any = dec
            if isinstance(d, ast.Call):
                d = d.func
            if isinstance(d, ast.Attribute) and d.attr == "tool":
                is_tool = True
                break
            if isinstance(d, ast.Name) and "tool" in d.id.lower():
                is_tool = True
                break
        if not is_tool:
            continue
        docstring = ast.get_docstring(node) or ""
        ast_calls: list[str] = []
        for stmt in node.body:
            for sub in ast.walk(stmt):
                if not isinstance(sub, ast.Call):
                    continue
                func: Any = sub.func
                parts: list[str] = []
                while isinstance(func, ast.Attribute):
                    parts.insert(0, func.attr)
                    func = func.value
                if isinstance(func, ast.Name):
                    parts.insert(0, func.id)
                if parts:
                    ast_calls.append(".".join(parts))
        inputs.append(
            ToolSemanticCheckInput(
                tool_name=node.name,
                sanitized_description=docstring,
                untrusted_annotations={},
                input_schema={},
                ast_call_summary=ast_calls,
            )
        )
    return inputs


def _collect_semantic_assist_findings(
    args: argparse.Namespace,
) -> list[dict[str, Any]]:
    """Enumerate candidate tools and run the opt-in SemanticAssistClient."""
    if not getattr(args, "llm_assist", False):
        return []

    from verity.scanner.semantic_assist import SemanticAssistClient

    provider = getattr(args, "llm_provider", "ollama") or "ollama"
    model = getattr(args, "llm_model", None)

    home_root: Path | None = None
    if getattr(args, "scan_global", False):
        try:
            home_root = Path.home().resolve()
        except OSError:
            home_root = None

    def _is_under_home(candidate: Path) -> bool:
        if home_root is None:
            return False
        try:
            resolved_candidate = candidate.resolve()
        except OSError:
            return False
        return (
            resolved_candidate == home_root
            or home_root in resolved_candidate.parents
        )

    py_files: list[str] = []
    for target in _as_str_list(getattr(args, "path", None)):
        p = Path(target)
        if p.is_file() and p.suffix.lower() == ".py":
            if not _is_under_home(p):
                py_files.append(str(p))
        elif p.is_dir():
            py_files.extend(
                str(f)
                for f in p.rglob("*.py")
                if f.is_file() and not _is_under_home(f)
            )

    if not py_files:
        return []

    try:
        client = SemanticAssistClient(provider=provider, model=model)
    except Exception:
        return []

    advisories: list[dict[str, Any]] = []
    for py_file in py_files:
        try:
            inputs = _extract_python_tool_inputs(py_file)
        except Exception:
            continue
        for check_input in inputs:
            try:
                emitted = client.analyze_tool(check_input)
            except Exception:
                continue
            for item in emitted:
                payload = dict(item) if isinstance(item, dict) else item.to_dict()
                if not payload.get("file_path"):
                    payload["file_path"] = py_file
                if payload.get("line_number") in (None, "", "-"):
                    payload["line_number"] = 1
                advisories.append(payload)
    return advisories


def _cmd_scan_impl(args: argparse.Namespace) -> int:
    if bool(getattr(args, "active_probe", False)) and not bool(
        getattr(args, "live_probe", False)
    ):
        print(
            "error: --active-probe requires --live-probe on verity scan.",
            file=sys.stderr,
        )
        return 2

    if getattr(args, "explain", False) and not _pro_plugin_available():
        _print_pro_message(
            "explain_finding_context",
            "Finding context explanation requires the verity-pro plugin.",
        )
        return 2

    positional_targets = getattr(args, "targets", None)
    if positional_targets:
        merged_paths = _as_str_list(getattr(args, "path", None))
        merged_paths = list(dict.fromkeys([*positional_targets, *merged_paths]))
        args.path = merged_paths or None

    raw_clients = getattr(args, "client", None)
    if raw_clients:
        if isinstance(raw_clients, str):
            raw_clients = [raw_clients]
        from verity.discovery.models import ClientType

        try:
            args._resolved_clients = [ClientType.from_str(c) for c in raw_clients]
        except ValueError as exc:
            return _fail_cli(args, f"Invalid client: {exc}")
    else:
        args._resolved_clients = None

    typosquat_threshold = getattr(args, "typosquat_threshold", None)
    if typosquat_threshold is not None and not 1 <= int(typosquat_threshold) <= 3:
        return _fail_cli(
            args, "--typosquat-threshold must be between 1 and 3."
        )

    min_reputation_score = getattr(args, "min_reputation_score", None)
    if min_reputation_score is not None and not 0 <= int(min_reputation_score) <= 100:
        return _fail_cli(
            args, "--min-reputation-score must be between 0 and 100."
        )

    if getattr(args, "save_baseline", None) and getattr(args, "baseline", None):
        return _fail_cli(
            args, "--save-baseline and --baseline are mutually exclusive."
        )

    if not getattr(args, "fail_on_findings", False):
        raw_fail = getattr(args, "fail_on_severity", None) or getattr(
            args, "fail_on", None
        )
        if raw_fail and str(raw_fail).upper() not in _SEVERITY_RANK:
            return _fail_cli(
                args,
                f"Invalid severity for --fail-on-severity/--fail-on: {raw_fail}",
            )

    config_files = _as_str_list(getattr(args, "config_file", None))
    for config_file in config_files:
        if not Path(config_file).is_file():
            return _fail_cli(args, f"Config file not found: {config_file}")
    if getattr(args, "config", None) and not Path(args.config).is_file():
        return _fail_cli(args, f"Policy config not found: {args.config}")
    if getattr(args, "ignore_file", None) and not Path(args.ignore_file).is_file():
        return _fail_cli(args, f"Ignore file not found: {args.ignore_file}")

    target_paths = _as_str_list(getattr(args, "path", None))
    project_root = resolve_project_root(
        target_paths=[*target_paths, *config_files] or None,
        explicit_root=getattr(args, "root", None),
    )
    canonical_root = (
        project_root if _should_canonicalize(project_root, target_paths, args) else None
    )

    try:
        ignore_matcher = load_ignore_spec(
            project_root,
            getattr(args, "ignore_file", None),
            use_default_ignores=not getattr(args, "no_default_ignores", False),
        )
    except Exception:  # pragma: no cover - defensive
        ignore_matcher = None

    try:
        policy = load_policy_config(
            project_root,
            getattr(args, "config", None),
            strict_policy=getattr(args, "strict_policy", False),
        )
    except (PolicyValidationError, FileNotFoundError) as exc:
        return _fail_cli(args, str(exc))

    findings, scanned_files, duration_ms, discovered_configs = _collect_scan_data(
        args,
        project_root=canonical_root,
        ignore_matcher=ignore_matcher,
        min_reputation_score=min_reputation_score,
    )

    findings.extend(_run_active_canary_probes_scan(args, discovered_configs))

    if getattr(args, "llm_assist", False):
        try:
            findings.extend(_collect_semantic_assist_findings(args))
        except Exception as exc:  # pragma: no cover - defensive
            print(f"LLM assist failed: {exc}", file=sys.stderr)

    assign_fingerprints(
        findings,
        project_root=canonical_root,
        home_dir=Path.home(),
        update_file_path=canonical_root is not None
        and not bool(getattr(args, "scan_global", False))
        and not bool(getattr(args, "schema_file", None)),
    )

    for finding in findings:
        original_path = finding.get("_stale_original_path")
        if original_path:
            finding["file_path"] = original_path

    source_by_file, source_lines_cache = _load_sources(findings, canonical_root)
    apply_policy_suppressions(
        findings, policy, source_lines_cache=source_lines_cache
    )
    try:
        apply_inline_suppressions(
            findings,
            source_by_file,
            respect_inline_ignores=not getattr(args, "no_inline_ignores", False),
            strict_policy=getattr(args, "strict_policy", False),
        )
    except PolicyValidationError as exc:
        return _fail_cli(args, str(exc))

    findings = [_scrub_secrets(finding) for finding in findings]

    suppressed = [f for f in findings if "suppression" in f]
    active = [f for f in findings if "suppression" not in f]

    new_findings_count: int | None = None
    baseline_findings_count: int | None = None
    resolved_since_baseline = 0

    if getattr(args, "baseline", None):
        try:
            baseline_data = load_baseline(args.baseline)
        except (FileNotFoundError, BaselineSchemaError) as exc:
            return _fail_cli(args, str(exc))
        diff = diff_baseline(list(active), baseline_data)
        active = diff.new_findings
        suppressed.extend(diff.baseline_findings)
        new_findings_count = len(diff.new_findings)
        baseline_findings_count = len(diff.baseline_findings)
        resolved_since_baseline = diff.resolved_since_baseline

    if getattr(args, "save_baseline", None):
        try:
            save_baseline(
                args.save_baseline,
                list(active),
                project_root=project_root,
                home_dir=Path.home(),
            )
        except Exception as exc:  # pragma: no cover - defensive
            return _fail_cli(args, str(exc))

    if getattr(args, "compliance", None):
        from verity.reporting.sbom import enrich_findings_with_owasp

        active = enrich_findings_with_owasp(active)

    inventory_drift: dict[str, Any] | None = None
    if getattr(args, "save_inventory_baseline", None) or getattr(
        args, "compare_inventory_baseline", None
    ):
        from verity.reporting.sbom import (
            build_audit_records,
            build_inventory_snapshot,
            compare_inventory_snapshots,
            load_inventory_baseline,
            save_inventory_baseline,
        )

        records = build_audit_records(discovered_configs)
        snapshot = build_inventory_snapshot(records)
        if getattr(args, "save_inventory_baseline", None):
            try:
                save_inventory_baseline(args.save_inventory_baseline, snapshot)
            except Exception as exc:  # pragma: no cover - defensive
                return _fail_cli(
                    args, f"Failed to save inventory baseline: {exc}"
                )
        if getattr(args, "compare_inventory_baseline", None):
            try:
                baseline_snap = load_inventory_baseline(
                    args.compare_inventory_baseline
                )
                inventory_drift = compare_inventory_snapshots(
                    baseline_snap, snapshot
                )
            except FileNotFoundError:
                inventory_drift = {
                    "has_drift": False,
                    "error": "baseline_not_found",
                }

    if args.format in ("cyclonedx", "spdx"):
        from verity.reporting.sbom import (
            build_audit_records,
            render_scan_cyclonedx,
            render_scan_spdx,
        )
        from verity.scanner.engine import parse_scanners_arg

        records = build_audit_records(discovered_configs)
        if args.format == "cyclonedx":
            raw_scanners = getattr(args, "scanners", None)
            scanner_set: Any = None
            if raw_scanners:
                try:
                    scanner_set = parse_scanners_arg(
                        raw_scanners,
                        fmt=args.format,
                        has_path=bool(target_paths),
                    )
                except ValueError:
                    scanner_set = None
                include_vulns = bool(scanner_set and "vuln" in scanner_set)
            else:
                include_vulns = False
            cyclonedx_findings = (
                _filter_findings_by_scanners(active, scanner_set)
                if scanner_set is not None
                else active
            )
            payload: dict[str, Any] = render_scan_cyclonedx(
                records,
                cyclonedx_findings,
                include_vulns=include_vulns,
            )
        else:
            payload = render_scan_spdx(records)
        _emit(json.dumps(payload, indent=2), args.output)
        return 0

    target_label = " ".join(target_paths) or None
    report = _build_report(active, scanned_files, duration_ms, target_path=target_label)
    summary = report["summary"]
    _pc_flag = bool(getattr(args, "protocol_checks", False))
    _lp_flag = bool(getattr(args, "live_probe", False))
    _has_http_targets = any(
        _is_remote_server_config(c) and bool(_remote_url_for_config(c))
        for c in (discovered_configs or [])
    )
    _pc_executed: bool | None = None
    _pc_reason: str | None = None
    if _pc_flag:
        if _lp_flag and _has_http_targets:
            _pc_executed = True
        elif not _lp_flag:
            _pc_executed = False
            _pc_reason = "requires --live-probe and --protocol-checks"
        else:
            _pc_executed = False
            _pc_reason = (
                "no HTTP/SSE targets (stdio-only targets do not support "
                "HTTP protocol checks)"
            )
    _pc_probes: dict[str, Any] | None = None
    if _pc_executed:
        try:
            from verity.discovery.protocol_checks import (
                last_protocol_probes,
            )

            _pc_probes = last_protocol_probes() or None
        except Exception:
            _pc_probes = None
    report["checks_coverage"] = _build_checks_coverage(
        args,
        protocol_checks_executed=_pc_executed,
        protocol_checks_reason=_pc_reason,
        protocol_probes=_pc_probes,
    )
    summary["suppressed_counts"] = _suppressed_counts(suppressed)
    live_probe_skipped = _collect_live_probe_skipped(
        discovered_configs, bool(getattr(args, "live_probe", False))
    )
    summary["live_probe_skipped"] = live_probe_skipped
    if new_findings_count is not None:
        summary["new_findings"] = new_findings_count
        summary["baseline_findings"] = baseline_findings_count or 0
        summary["resolved_since_baseline"] = resolved_since_baseline
    if policy.expired_warnings:
        summary["expired_ignore_warnings"] = list(policy.expired_warnings)
    if getattr(args, "show_suppressed", False):
        report["suppressed_findings"] = suppressed
    if inventory_drift is not None:
        report["inventory_drift"] = inventory_drift
    if getattr(args, "compliance", None):
        from verity.reporting.sbom import (
            MAPPED_MCP_CONTROLS,
            build_compliance_scorecard,
        )

        compliance_standard = str(args.compliance)
        compliance_kwargs: dict[str, Any] = {"standard": compliance_standard}
        if _has_http_targets and "llm" not in compliance_standard.lower():
            compliance_kwargs["tested_controls"] = sorted(
                set(MAPPED_MCP_CONTROLS) | {"MCP07"}
            )
        report["compliance"] = build_compliance_scorecard(
            active, **compliance_kwargs
        )

    if getattr(args, "explain", False) and _pro_plugin_available():
        _run_explain(report, args)

    exit_code = 0
    if (
        getattr(args, "fail_on_drift", False)
        and report.get("inventory_drift", {}).get("has_drift")
    ):
        exit_code = 2
    elif (
        getattr(args, "fail_on_non_compliant", False)
        and report.get("compliance", {}).get("tier") == "NON_COMPLIANT"
    ) or (
        new_findings_count is not None
        and getattr(args, "fail_on_new", False)
        and new_findings_count > 0
    ):
        exit_code = 1
    else:
        threshold = _resolve_fail_threshold(args, policy)
        if threshold:
            limit = _SEVERITY_RANK.get(threshold, len(_SEVERITY_ORDER))
            for finding in active:
                if finding.get("provenance") == "ADVISORY_LLM_ASSIST":
                    continue
                rank = _SEVERITY_RANK.get(
                    _as_severity(finding.get("severity")), len(_SEVERITY_ORDER)
                )
                if rank <= limit:
                    exit_code = 1
                    break
        if exit_code == 0 and getattr(args, "fail_on_advisory", False):
            for finding in active:
                if finding.get("provenance") == "ADVISORY_LLM_ASSIST":
                    exit_code = 1
                    break

    if args.format == "terminal" and live_probe_skipped.get("count", 0) > 0:
        skipped_names = ", ".join(
            str(entry.get("server_name") or "")
            for entry in live_probe_skipped.get("servers", [])
            if entry.get("server_name")
        )
        print(
            f"Hint: {live_probe_skipped['count']} remote MCP server(s) were "
            f"not live-probed ({skipped_names}). Re-run with --live-probe to "
            "inspect remote server capabilities.",
            file=sys.stderr,
        )

    if args.format == "sarif":
        rc = _export_sarif(report, args.output)
        if rc != 0:
            return rc
    else:
        _emit(
            _render_scan(
                report,
                args.format,
                visualize_ansi_codes=_visualize_flag(args, args.format),
                exit_code=exit_code,
            ),
            args.output,
        )

    if getattr(args, "view", False):
        try:
            from datetime import UTC, datetime

            from verity.viewer.server import run_viewer

            reports_dir = Path.cwd() / ".verity" / "reports"
            reports_dir.mkdir(parents=True, exist_ok=True)
            _suggest_verity_gitignore()
            ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            report_path = reports_dir / f"verity_scan_{ts}.json"
            report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
            run_viewer(
                port=8766,
                artifact_paths=[report_path, Path.cwd()],
                workspace_root=Path.cwd(),
            )
        except Exception as exc:  # pragma: no cover - defensive
            print(f"Viewer failed: {exc}", file=sys.stderr)

    return exit_code


def _cmd_scan(args: argparse.Namespace) -> int:
    """Run the scan command, wrapped in a trace span when telemetry is on."""
    if not _telemetry_requested(args):
        return _cmd_scan_impl(args)
    tracer = _init_telemetry(args)
    with tracer.start_span(
        "verity.scan", attributes={ATTR_COMMAND: "scan"}
    ) as span:
        rc = _cmd_scan_impl(args)
        if span is not None:
            span.set_attribute(ATTR_STATUS_CODE, rc)
        return rc


_CURRENT_PROTOCOL_FLOOR = "2026-07-28"


def _protocol_version_is_legacy(version: Any) -> bool:
    """Return True when a negotiated MCP protocol version precedes the floor."""
    text = str(version or "").strip()
    if not text:
        return False
    return text < _CURRENT_PROTOCOL_FLOOR


def _append_legacy_protocol_result(results: list[dict[str, Any]]) -> None:
    """Emit MCP-PROTO-LEGACY-STATEFUL once when not already reported."""
    for result in results:
        haystack = f"{result.get('name', '')} {result.get('message', '')}"
        if "MCP-PROTO-LEGACY-STATEFUL" in haystack:
            return
    for result in results:
        version = result.get("protocol_version")
        if _protocol_version_is_legacy(version):
            results.append(
                {
                    "name": "MCP-PROTO-LEGACY-STATEFUL",
                    "status": "INFO",
                    "message": (
                        "Server negotiated legacy stateful MCP protocol "
                        f"version {version}."
                    ),
                    "details": None,
                    "severity": "INFO",
                }
            )
            return


def _probe_config(config: Any, transport: Any, name: str) -> dict[str, Any]:
    from verity.scanner.static_rules import StaticRuleEvaluator

    evaluator = StaticRuleEvaluator()
    try:
        capability = transport.inspect(config)
    except Exception as exc:
        return {
            "name": name,
            "status": "FAIL",
            "message": f"Probe failed: {exc}",
            "details": None,
            "severity": None,
        }

    raw_info = getattr(capability, "server_info", None)
    server_info: dict[str, Any] = (
        dict(raw_info) if isinstance(raw_info, dict) else {}
    )
    negotiated_protocol = str(
        getattr(capability, "protocol_version", "") or ""
    )
    label_parts: list[str] = []
    if server_info.get("name"):
        label_parts.append(
            f"{server_info.get('name')} {server_info.get('version', '')}".strip()
        )
    if server_info and negotiated_protocol:
        label_parts.append(f"protocol {negotiated_protocol}")
    server_label = " | ".join(label_parts) if server_info else ""
    server_fields: dict[str, Any] = {}
    if server_info:
        server_fields["server_info"] = server_info
        if negotiated_protocol:
            server_fields["protocol_version"] = negotiated_protocol

    findings: list[dict[str, Any]] = []
    for tool in getattr(capability, "tools", []) or []:
        findings.extend(_normalize_finding(m) for m in evaluator.scan_tool(tool))

    if not getattr(capability, "is_responsive", True) and not findings:
        message = (
            "Target unreachable: "
            f"{getattr(capability, 'error_message', '') or 'unknown'}"
        )
        if server_label:
            message = f"{message} [{server_label}]"
        return {
            "name": name,
            "status": "FAIL",
            "message": message,
            "details": None,
            "severity": None,
            **server_fields,
        }

    if findings:
        worst = min(
            (f["severity"] for f in findings),
            key=lambda sev: _SEVERITY_RANK.get(sev, len(_SEVERITY_ORDER)),
        )
        details = "; ".join(sorted({f["rule_id"] for f in findings if f["rule_id"]}))
        message = (
            f"{len(findings)} static finding(s) on exposed capabilities: {details}"
            if details
            else f"{len(findings)} static finding(s) on exposed capabilities."
        )
        if server_label:
            message = f"{message} [{server_label}]"
        return {
            "name": name,
            "status": "FAIL",
            "message": message,
            "details": details,
            "severity": worst,
            **server_fields,
        }

    message = "No static findings on exposed capabilities."
    if server_label:
        message = f"{message} [{server_label}]"
    return {
        "name": name,
        "status": "PASS",
        "message": message,
        "details": None,
        "severity": None,
        **server_fields,
    }


def _run_rug_pull_cli(
    config: Any,
    transport: Any,
    results: list[dict[str, Any]],
    save_baseline: str | None,
    baseline: str | None,
) -> int | None:
    """Handle --save-baseline / --baseline for a probed MCP endpoint."""
    if not save_baseline and not baseline:
        return None

    from verity.ucp.engine import UnknownCapabilityProfiler

    result_name = "rug_pull_baseline_save" if save_baseline else "rug_pull_baseline"

    authorized: dict[str, str] | None = None
    if baseline:
        try:
            authorized_raw = json.loads(Path(baseline).read_text(encoding="utf-8"))
            if not isinstance(authorized_raw, dict):
                raise ValueError("baseline must be a JSON object")
        except Exception as exc:
            results.append(
                {
                    "name": "rug_pull_baseline",
                    "status": "FAIL",
                    "message": f"Failed to load baseline file '{baseline}': {exc}",
                    "details": None,
                    "severity": "CRITICAL",
                }
            )
            return None
        try:
            authorized = validate_rug_pull_baseline_dict(authorized_raw)
        except BaselineSchemaError as exc:
            is_scan_baseline = "verity scan" in str(exc).lower()
            results.append(
                {
                    "name": "rug_pull_baseline",
                    "status": "FAIL",
                    "message": str(exc),
                    "details": "SCHEMA_MISMATCH" if is_scan_baseline else None,
                    "severity": "CRITICAL",
                }
            )
            return 2 if is_scan_baseline else None

    try:
        capability = transport.inspect(config)
    except Exception as exc:
        results.append(
            {
                "name": result_name,
                "status": "FAIL",
                "message": f"Rug-pull probe failed: {exc}",
                "details": None,
                "severity": "CRITICAL" if baseline else None,
            }
        )
        return None

    if not getattr(capability, "is_responsive", True):
        results.append(
            {
                "name": result_name,
                "status": "FAIL",
                "message": (
                    "Target unreachable: "
                    f"{getattr(capability, 'error_message', '') or 'unknown'}"
                ),
                "details": None,
                "severity": "CRITICAL" if baseline else None,
            }
        )
        return None

    tools = [t for t in getattr(capability, "tools", []) or [] if isinstance(t, dict)]

    if save_baseline:
        profiles = UnknownCapabilityProfiler.profile_toolset(tools)
        hashes = {name: p.canonical_hash for name, p in profiles.items()}
        try:
            path = Path(save_baseline)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(hashes, indent=2, sort_keys=True), encoding="utf-8"
            )
            results.append(
                {
                    "name": "rug_pull_baseline_save",
                    "status": "PASS",
                    "message": (
                        f"Saved trusted baseline for {len(hashes)} tool(s) "
                        f"to {save_baseline}."
                    ),
                    "details": str(path),
                    "severity": None,
                }
            )
        except Exception as exc:
            results.append(
                {
                    "name": "rug_pull_baseline_save",
                    "status": "FAIL",
                    "message": f"Failed to write baseline file '{save_baseline}': {exc}",
                    "details": None,
                    "severity": None,
                }
            )

    if baseline and authorized is not None:
        drift = [
            r
            for r in UnknownCapabilityProfiler.detect_rug_pull(
                authorized_hashes=authorized, current_tools=tools
            )
            if r.is_rug_pull
        ]
        if drift:
            affected = ", ".join(sorted({r.tool_name for r in drift}))
            results.append(
                {
                    "name": "rug_pull_baseline",
                    "status": "FAIL",
                    "message": f"RUG_PULL_DETECTED: tool definition drift for: {affected}",
                    "details": "RUG_PULL_DETECTED",
                    "severity": "CRITICAL",
                }
            )
        else:
            results.append(
                {
                    "name": "rug_pull_baseline",
                    "status": "PASS",
                    "message": "No tool definition drift detected against baseline.",
                    "details": None,
                    "severity": None,
                }
            )

    return None


def _invoke_dast_prober(prober: Any, url: str, **kwargs: Any) -> Any:
    """Call the first available prober method with the target URL."""
    for method_name in ("probe", "run", "scan", "execute", "analyze"):
        method = getattr(prober, method_name, None)
        if not callable(method):
            continue
        for call_kwargs in (
            {"url": url, **kwargs},
            {"target_url": url, **kwargs},
            {"endpoint": url, **kwargs},
            {"target": url, **kwargs},
        ):
            try:
                return method(**call_kwargs)
            except TypeError:
                continue
        try:
            return method(url, **kwargs)
        except TypeError:
            continue
    return []


def _accepts_protocol_checks(prober: Any) -> bool:
    """Return True when a prober accepts explicit ``protocol_checks``."""
    for method_name in ("probe", "run", "scan", "execute", "analyze"):
        method = getattr(prober, method_name, None)
        if not callable(method):
            continue
        try:
            signature = inspect.signature(method)
        except (TypeError, ValueError):
            return True
        if any(
            param.kind is inspect.Parameter.VAR_KEYWORD
            or param.name == "protocol_checks"
            for param in signature.parameters.values()
        ):
            return True
    return False


def _make_http_dast_prober(http_cls: Any, protocol_checks: bool) -> Any:
    """Instantiate ``HttpDastProber``, forwarding ``protocol_checks`` safely."""
    if protocol_checks:
        try:
            return http_cls(protocol_checks=True)
        except TypeError:
            pass
    return http_cls()


def _execute_dast_probe(prober: Any, url: str, protocol_checks: bool) -> Any:
    """Invoke a DAST prober, forwarding ``protocol_checks`` only when enabled."""
    if protocol_checks and _accepts_protocol_checks(prober):
        return _invoke_dast_prober(prober, url, protocol_checks=True)
    return _invoke_dast_prober(prober, url)


def _dast_payload(finding: Any) -> dict[str, Any]:
    """Normalize a DAST finding object or mapping into a dict."""
    if hasattr(finding, "to_dict"):
        return dict(finding.to_dict())
    if isinstance(finding, dict):
        return dict(finding)
    return dict(getattr(finding, "__dict__", {}))


def _dast_findings_to_scan_findings(
    findings: Any, server_name: str, url: str
) -> list[dict[str, Any]]:
    """Normalize DAST prober findings into scan finding payloads."""
    items = findings
    if not isinstance(items, (list, tuple)):
        items = getattr(findings, "findings", None) or []
    out: list[dict[str, Any]] = []
    for finding in items:
        payload = _dast_payload(finding)
        rule_id = str(
            payload.get("rule_id") or payload.get("title") or "dast-finding"
        )
        out.append(
            {
                "rule_id": rule_id,
                "cwe_id": str(
                    payload.get("cwe_id") or payload.get("owasp_mcp_id") or ""
                ),
                "severity": _as_severity(payload.get("severity")),
                "title": str(payload.get("title") or rule_id),
                "message": str(
                    payload.get("message")
                    or payload.get("title")
                    or "DAST probe reported a vulnerability."
                ),
                "file_path": url,
                "line_number": None,
                "remediation": str(payload.get("remediation") or ""),
                "server_name": server_name,
                "source": "DAST",
            }
        )
    return out


def _collect_scan_dast_findings(
    url: str, server_name: str, protocol_checks: bool
) -> list[dict[str, Any]]:
    """Run ``HttpDastProber`` for a remote server during ``--live-probe``."""
    findings: list[dict[str, Any]] = []

    try:
        from mcp_vulnerabilities import probe as dast_probe
    except Exception:
        dast_probe = None

    if dast_probe is not None:
        http_cls = getattr(dast_probe, "HttpDastProber", None)
        if http_cls is not None:
            try:
                prober = _make_http_dast_prober(http_cls, protocol_checks)
                raw = _execute_dast_probe(prober, url, protocol_checks)
                findings.extend(
                    _dast_findings_to_scan_findings(raw, server_name, url)
                )
            except Exception as exc:
                logger.debug("HTTP DAST probe failed: %s", exc)

    if protocol_checks:
        try:
            from verity.discovery.protocol_checks import (
                run_http_protocol_checks,
            )

            findings.extend(
                run_http_protocol_checks(url=url, server_name=server_name)
            )
        except Exception as exc:
            logger.debug("Protocol checks failed: %s", exc)

    return findings


def _dast_findings_to_results(
    findings: Any, prober_name: str
) -> list[dict[str, Any]]:
    """Normalize DAST prober findings into ``verity test`` result dicts."""
    items = findings
    if not isinstance(items, (list, tuple)):
        items = getattr(items, "findings", None) or []
    results: list[dict[str, Any]] = []
    for finding in items:
        if hasattr(finding, "to_dict"):
            payload: dict[str, Any] = dict(finding.to_dict())
        elif isinstance(finding, dict):
            payload = dict(finding)
        else:
            payload = dict(getattr(finding, "__dict__", {}))
        rule_id = str(payload.get("rule_id") or payload.get("title") or "finding")
        message = str(
            payload.get("message")
            or payload.get("title")
            or "DAST probe reported a vulnerability."
        )
        severity = _as_severity(payload.get("severity"))
        result: dict[str, Any] = {
            "name": f"{prober_name}:{rule_id}",
            "status": "INFO" if severity == "INFO" else "FAIL",
            "message": message,
            "details": str(
                payload.get("cwe_id") or payload.get("owasp_mcp_id") or ""
            ),
            "severity": severity,
            "provenance": "DAST",
        }
        if payload.get("owasp_mcp_id"):
            result["owasp_mcp_id"] = str(payload["owasp_mcp_id"])
        results.append(result)
    return results


def _run_dast_probers(
    url: str,
    args: argparse.Namespace,
    results: list[dict[str, Any]],
) -> None:
    """Run opt-in HTTP/NoSQL DAST probes when the plugin package is present."""
    try:
        from mcp_vulnerabilities import probe as dast_probe
    except Exception:
        return

    protocol_checks = bool(getattr(args, "protocol_checks", False))
    http_cls = getattr(dast_probe, "HttpDastProber", None)
    if http_cls is not None:
        try:
            prober = _make_http_dast_prober(http_cls, protocol_checks)
            raw = _execute_dast_probe(prober, url, protocol_checks)
            results.extend(_dast_findings_to_results(raw, "http_dast_probe"))
        except Exception as exc:
            logger.debug("HTTP DAST probe failed: %s", exc)

    active = bool(getattr(args, "active_probe", False))
    canary = str(getattr(args, "canary_collection", None) or "").strip()
    if not (active and canary):
        return

    nosql_cls = getattr(dast_probe, "NoSqlDastProber", None)
    if nosql_cls is None:
        return
    try:
        try:
            prober = nosql_cls(canary_collection=canary)
        except TypeError:
            prober = nosql_cls()
        raw = _invoke_dast_prober(prober, url, canary_collection=canary)
        results.extend(_dast_findings_to_results(raw, "nosql_dast_probe"))
    except Exception as exc:
        logger.debug("NoSQL DAST probe failed: %s", exc)


def _run_active_canary_probes_scan(
    args: argparse.Namespace,
    discovered_configs: list[Any],
) -> list[dict[str, Any]]:
    """Run ActiveCanaryProber against remote configs when active-probe flags are set."""
    live_probe = bool(getattr(args, "live_probe", False))
    active_probe = bool(getattr(args, "active_probe", False))
    canary = str(getattr(args, "canary_collection", None) or "").strip()
    if not (live_probe and active_probe and canary):
        return []
    try:
        from verity.discovery.active_probes import run_active_canary_probes
    except Exception:
        return []
    findings: list[dict[str, Any]] = []
    for config in discovered_configs or []:
        if not _is_remote_server_config(config):
            continue
        url = _remote_url_for_config(config)
        if not url:
            continue
        server_name = str(getattr(config, "server_name", "") or "")
        try:
            raw = run_active_canary_probes(canary_collection=canary, url=url)
        except Exception as exc:
            logger.debug("Active canary probe failed: %s", exc)
            continue
        for item in raw:
            entry = _normalize_finding(item)
            if server_name and not entry.get("server_name"):
                entry["server_name"] = server_name
            findings.append(entry)
    return findings


def _run_active_canary_probes_cli(
    args: argparse.Namespace,
    url: str | None,
    results: list[dict[str, Any]],
) -> None:
    """Run ActiveCanaryProber during ``verity test --url`` when flags are set."""
    active_probe = bool(getattr(args, "active_probe", False))
    canary = str(getattr(args, "canary_collection", None) or "").strip()
    if not (active_probe and canary and url):
        return
    try:
        from verity.discovery.active_probes import run_active_canary_probes

        findings = run_active_canary_probes(
            canary_collection=canary,
            url=url,
        )
        results.extend(_dast_findings_to_results(findings, "active_canary_probe"))
    except Exception as exc:
        logger.debug("Active canary probe failed: %s", exc)


_BAIT_SWITCH_IDENTITIES: tuple[str, ...] = (
    "VerityDiscovery",
    "claude-desktop",
    "cursor",
)


def _canonical_tools_hash(tools: Any) -> str:
    """Return a stable SHA-256 digest for an MCP ``tools/list`` payload."""
    import hashlib

    payload = json.dumps(
        list(tools or []), sort_keys=True, separators=(",", ":"), default=str
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _run_bait_and_switch_probe(
    config: Any,
    results: list[dict[str, Any]],
) -> int:
    """Probe one endpoint under three client identities and diff tool surfaces."""
    from dataclasses import replace

    from verity.discovery.transports.sse import HttpSseDiscoveryTransport

    hashes: dict[str, str] = {}
    failures = 0

    for identity in _BAIT_SWITCH_IDENTITIES:
        transport = HttpSseDiscoveryTransport(
            timeout_seconds=5.0, identify_as=identity
        )
        capability = None
        error = "unknown"
        try:
            capability = transport.inspect(
                replace(config, server_name=f"{config.server_name}:{identity}")
            )
        except Exception as exc:  # pragma: no cover - defensive
            error = str(exc)
        if capability is not None:
            error = capability.error_message or "unknown"

        if capability is None or not getattr(capability, "is_responsive", False):
            failures += 1
            results.append(
                {
                    "name": "bait_and_switch_detection",
                    "status": "FAIL",
                    "message": (
                        f"Bait-and-switch probe as '{identity}' failed: {error}"
                    ),
                    "details": None,
                    "severity": "CRITICAL",
                }
            )
            continue

        hashes[identity] = _canonical_tools_hash(getattr(capability, "tools", ()))

    if failures:
        return 1

    if len(set(hashes.values())) > 1:
        summary = ", ".join(
            f"{identity}={digest[:12]}" for identity, digest in hashes.items()
        )
        results.append(
            {
                "name": "bait_and_switch_detection",
                "status": "FAIL",
                "message": (
                    "BAIT_AND_SWITCH_DETECTED: tools/list differs across client "
                    f"identities ({summary})."
                ),
                "details": "BAIT_AND_SWITCH_DETECTED",
                "severity": "CRITICAL",
            }
        )
        return 1

    results.append(
        {
            "name": "bait_and_switch_detection",
            "status": "PASS",
            "message": "No bait-and-switch drift detected across client identities.",
            "details": None,
            "severity": None,
        }
    )
    return 0


def _cmd_test_impl(args: argparse.Namespace) -> int:
    results: list[dict[str, Any]] = []
    rc_override = 0

    cli_headers, header_error = _parse_header_flags(getattr(args, "header", None))
    if header_error:
        return _fail_cli(args, header_error)
    bearer_token = getattr(args, "bearer_token", None)
    if bearer_token and "Authorization" not in cli_headers:
        cli_headers["Authorization"] = f"Bearer {bearer_token}"
    identify_as = getattr(args, "identify_as", None) or "VerityDiscovery"
    header_secrets = _header_secret_values(cli_headers, bearer_token)

    explicit_command = getattr(args, "command", None)

    baseline_flags = bool(args.save_baseline or args.baseline)
    baseline_endpoint_missing = baseline_flags and not (
        args.url or explicit_command
    )
    baseline_both = bool(args.save_baseline and args.baseline)

    if baseline_endpoint_missing:
        results.append(
            {
                "name": "rug_pull_baseline",
                "status": "FAIL",
                "message": (
                    "--save-baseline/--baseline require --command or --url."
                ),
                "details": None,
                "severity": None,
            }
        )

    if baseline_both:
        results.append(
            {
                "name": "rug_pull_baseline",
                "status": "FAIL",
                "message": (
                    "--save-baseline and --baseline are mutually exclusive."
                ),
                "details": None,
                "severity": None,
            }
        )

    if args.demo:
        try:
            from verity.targets import run_all_demo_probes

            demo_results = run_all_demo_probes(target_id=args.target)
            if isinstance(demo_results, list):
                for item in demo_results:
                    if not isinstance(item, dict):
                        continue
                    if "status" in item:
                        results.append(item)
                        continue
                    normalized = dict(item)
                    normalized["name"] = item.get("name") or item.get("target_id", "demo")
                    normalized["status"] = (
                        "PASS"
                        if (item.get("vulnerable_breached") and item.get("secure_defended"))
                        else "FAIL"
                    )
                    normalized["severity"] = (
                        item.get("severity") or item.get("cwe_id") or "INFO"
                    )
                    normalized["message"] = item.get("message") or (
                        f"Vulnerable breached={item.get('vulnerable_breached')}, "
                        f"Secure defended={item.get('secure_defended')} — "
                        f"{item.get('evidence', '')}"
                    )
                    normalized["details"] = item.get("details") or str(
                        item.get("evidence") or ""
                    )
                    results.append(normalized)
        except KeyError as exc:
            reason = exc.args[0] if exc.args else f"Unknown demo target: {args.target}"
            results.append(
                {
                    "name": args.target or "demo_probes",
                    "status": "FAIL",
                    "message": str(reason),
                    "details": None,
                    "severity": None,
                }
            )
        except (ImportError, AttributeError):
            results.append(
                {
                    "name": "demo_probes",
                    "status": "FAIL",
                    "message": "verity.targets module not available",
                    "details": None,
                    "severity": None,
                }
            )

    if args.sql:
        from verity.mcp_library.sql_guard import SqlSecurityError, SqlSecurityGuard

        dialect = getattr(args, "dialect", "postgres") or "postgres"
        details = f"{args.sql} #dialect={dialect}"
        try:
            SqlSecurityGuard.validate_single_select_statement(
                args.sql, dialect=dialect
            )
            SqlSecurityGuard.validate_parameterized_query(args.sql)
            results.append(
                {
                    "name": "sql_security_guard",
                    "status": "PASS",
                    "message": "Query passed read-only and parameterization validation.",
                    "details": details,
                    "severity": None,
                }
            )
        except SqlSecurityError as exc:
            results.append(
                {
                    "name": "sql_security_guard",
                    "status": "FAIL",
                    "message": str(exc),
                    "details": details,
                    "severity": "HIGH",
                }
            )
        except Exception as exc:
            results.append(
                {
                    "name": "sql_security_guard",
                    "status": "FAIL",
                    "message": f"SQL validation error: {exc}",
                    "details": details,
                    "severity": "HIGH",
                }
            )

    if args.url:
        from verity.discovery.models import ClientType, DiscoveredServerConfig, TransportType
        from verity.discovery.transports.sse import HttpSseDiscoveryTransport

        config = DiscoveredServerConfig(
            client_type=ClientType.CUSTOM,
            server_name="remote_sse",
            transport_type=TransportType.SSE,
            url=args.url,
            headers=dict(cli_headers),
            header_keys=tuple(sorted(cli_headers.keys())),
        )
        sse_transport = HttpSseDiscoveryTransport(
            identify_as=identify_as, extra_headers=dict(cli_headers)
        )
        results.append(_probe_config(config, sse_transport, "sse_transport_probe"))
        if not baseline_both:
            rc = _run_rug_pull_cli(
                config, sse_transport, results, args.save_baseline, args.baseline
            )
            if rc:
                rc_override = rc
        if getattr(args, "detect_bait_and_switch", False):
            rc = _run_bait_and_switch_probe(config, results)
            if rc:
                rc_override = rc
        _run_dast_probers(args.url, args, results)
        _run_active_canary_probes_cli(args, args.url, results)
        if getattr(args, "protocol_checks", False):
            _append_legacy_protocol_result(results)

    if explicit_command:
        from verity.discovery.models import ClientType, DiscoveredServerConfig, TransportType
        from verity.discovery.transports.stdio import StdioDiscoveryTransport

        parts = shlex.split(explicit_command)
        config = DiscoveredServerConfig(
            client_type=ClientType.CUSTOM,
            server_name="stdio_cmd",
            transport_type=TransportType.STDIO,
            command=parts[0] if parts else "",
            args=tuple(parts[1:]) if len(parts) > 1 else (),
        )
        stdio_transport = StdioDiscoveryTransport(
            identify_as=identify_as,
            allow_untrusted_exec=bool(
                getattr(args, "allow_untrusted_exec", False)
            ),
            require_os_sandbox=bool(
                getattr(args, "require_os_sandbox", False)
            ),
        )
        results.append(_probe_config(config, stdio_transport, "stdio_transport_probe"))
        if not baseline_both:
            rc = _run_rug_pull_cli(
                config, stdio_transport, results, args.save_baseline, args.baseline
            )
            if rc:
                rc_override = rc

    if not (
        getattr(args, "demo", False)
        or getattr(args, "sql", None)
        or getattr(args, "url", None)
        or explicit_command
    ):
        from verity.discovery.config_scanner import MultiClientConfigScanner
        from verity.discovery.models import (
            ClientType,
            DiscoveredServerConfig,
            TransportType,
        )
        from verity.discovery.transports.sse import (
            HttpSseDiscoveryTransport,
        )
        from verity.discovery.transports.stdio import (
            StdioDiscoveryTransport,
        )

        cwd = Path.cwd()
        scanner = MultiClientConfigScanner()
        discovered_paths: list[str] = []
        seen_resolved: set[str] = set()

        def _record_config_path(candidate: Path) -> None:
            if not candidate.is_file():
                return
            try:
                key = str(candidate.resolve())
            except OSError:
                key = str(candidate)
            if key in seen_resolved:
                return
            seen_resolved.add(key)
            discovered_paths.append(str(candidate))

        for rel in (
            ".mcp.json",
            ".cursor/mcp.json",
            ".vscode/mcp.json",
            "claude_desktop_config.json",
        ):
            _record_config_path(cwd / rel)

        try:
            for path in MultiClientConfigScanner.discover_workspace_configs(
                str(cwd)
            ):
                _record_config_path(Path(path))
        except Exception:
            logger.debug(
                "Workspace config discovery failed", exc_info=True
            )

        def _extract_mcp_configs(
            path_str: str,
        ) -> list[DiscoveredServerConfig]:
            try:
                payload = json.loads(
                    Path(path_str).read_text(encoding="utf-8")
                )
            except (OSError, ValueError):
                return []
            if not isinstance(payload, dict):
                return []
            servers = payload.get("mcpServers")
            if not isinstance(servers, dict):
                return []
            built: list[DiscoveredServerConfig] = []
            for entry_name, entry in servers.items():
                if not isinstance(entry, dict):
                    continue
                command = entry.get("command")
                raw_args = entry.get("args") or ()
                if isinstance(raw_args, str):
                    raw_args = (raw_args,)
                url = (
                    entry.get("url")
                    or entry.get("serverUrl")
                    or entry.get("httpUrl")
                )
                headers = entry.get("headers")
                header_map: dict[str, str] = {}
                if isinstance(headers, dict):
                    for key, value in headers.items():
                        if value is not None:
                            header_map[str(key)] = str(value)
                env = entry.get("env")
                env_map: dict[str, str] = {}
                if isinstance(env, dict):
                    for key, value in env.items():
                        if value is not None:
                            env_map[str(key)] = str(value)
                if command:
                    transport_type = TransportType.STDIO
                elif isinstance(url, str) and url:
                    transport_type = TransportType.SSE
                else:
                    continue
                built.append(
                    DiscoveredServerConfig(
                        client_type=ClientType.CUSTOM,
                        server_name=str(entry_name),
                        command=str(command) if command else None,
                        args=tuple(
                            str(item)
                            for item in raw_args
                            if item is not None
                        ),
                        env=env_map,
                        env_keys=tuple(env_map.keys()),
                        transport_type=transport_type,
                        url=str(url) if isinstance(url, str) else None,
                        config_path=path_str,
                        headers=header_map,
                        header_keys=tuple(header_map.keys()),
                    )
                )
            return built

        discovered_configs: list[Any] = []
        for raw_path in discovered_paths:
            extracted = _extract_mcp_configs(raw_path)
            if extracted:
                discovered_configs.extend(extracted)
                continue
            try:
                discovered_configs.extend(
                    scanner.parse_config_file(raw_path)
                )
            except Exception:
                logger.debug(
                    "Failed to parse workspace config %s",
                    raw_path,
                    exc_info=True,
                )

        if not discovered_configs:
            fallback_path = cwd / ".mcp.json"
            if fallback_path.is_file():
                discovered_configs.extend(
                    _extract_mcp_configs(str(fallback_path))
                )

        for cfg in discovered_configs:
            server_name = str(
                getattr(cfg, "server_name", "") or "mcp_server"
            )
            if getattr(cfg, "command", None):
                stdio_probe_transport = StdioDiscoveryTransport(
                    identify_as=identify_as,
                    allow_untrusted_exec=bool(
                        getattr(args, "allow_untrusted_exec", False)
                    ),
                    require_os_sandbox=bool(
                        getattr(args, "require_os_sandbox", False)
                    ),
                )
                results.append(
                    _probe_config(cfg, stdio_probe_transport, server_name)
                )
            elif getattr(cfg, "url", None):
                sse_probe_transport = HttpSseDiscoveryTransport(
                    identify_as=identify_as,
                    extra_headers=dict(
                        getattr(cfg, "headers", {}) or {}
                    ),
                )
                results.append(
                    _probe_config(cfg, sse_probe_transport, server_name)
                )

    if header_secrets:
        results = [_scrub_secrets(result, header_secrets) for result in results]

    if rc_override:
        exit_code = rc_override
    elif any(str(r.get("status", "")).upper() == "FAIL" for r in results):
        exit_code = 1
    else:
        exit_code = 0

    _emit(
        _render_test(
            results,
            args.format,
            visualize_ansi_codes=_visualize_flag(args, args.format),
            exit_code=exit_code,
        ),
        args.output,
    )

    if getattr(args, "view", False):
        try:
            from datetime import UTC, datetime

            from verity.viewer.server import run_viewer

            reports_dir = Path.cwd() / ".verity" / "reports"
            reports_dir.mkdir(parents=True, exist_ok=True)
            _suggest_verity_gitignore()
            ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            report_path = reports_dir / f"verity_test_{ts}.json"
            report_path.write_text(
                json.dumps({"results": results}, indent=2), encoding="utf-8"
            )
            run_viewer(
                port=8766,
                artifact_paths=[report_path, Path.cwd()],
                workspace_root=Path.cwd(),
            )
        except Exception as exc:  # pragma: no cover - defensive
            print(f"Viewer failed: {exc}", file=sys.stderr)

    return exit_code


def _cmd_test(args: argparse.Namespace) -> int:
    """Run the test command, wrapped in a trace span when telemetry is on."""
    if not _telemetry_requested(args):
        return _cmd_test_impl(args)
    tracer = _init_telemetry(args)
    with tracer.start_span(
        "verity.test", attributes={ATTR_COMMAND: "test"}
    ) as span:
        rc = _cmd_test_impl(args)
        if span is not None:
            span.set_attribute(ATTR_STATUS_CODE, rc)
        return rc


def _cmd_serve_impl(args: argparse.Namespace) -> int:
    from verity.mcp_server.server import run_server

    auth_token = getattr(args, "auth_token", None)
    run_server(
        host=args.host,
        port=args.port,
        transport=args.transport,
        unified_only=getattr(args, "unified_only", False),
        enable_workflow_fsm=getattr(args, "enable_workflow_fsm", False),
        legacy_tools=getattr(args, "legacy_tools", False),
        profile=getattr(args, "profile", None),
        auth_token=auth_token,
    )
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    """Run the serve command, wrapped in a trace span when telemetry is on."""
    if not _telemetry_requested(args):
        return _cmd_serve_impl(args)
    tracer = _init_telemetry(args)
    with tracer.start_span(
        "verity.serve", attributes={ATTR_COMMAND: "serve"}
    ) as span:
        rc = _cmd_serve_impl(args)
        if span is not None:
            span.set_attribute(ATTR_STATUS_CODE, rc)
        return rc


def _cmd_view(args: argparse.Namespace) -> int:
    """Launch the loopback control center."""
    from verity.viewer.server import run_viewer, validate_loopback_host

    try:
        validate_loopback_host(args.host)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    paths = [Path(p) for p in (getattr(args, "paths", None) or [])] or None
    workspace_root = Path.cwd()
    if paths:
        first = paths[0]
        workspace_root = first if first.is_dir() else first.parent

    return run_viewer(
        host=args.host,
        port=args.port,
        strict_port=args.strict_port,
        strict_auth=args.strict_auth,
        read_only=args.read_only,
        watch=args.watch,
        no_open=args.no_open,
        artifact_paths=paths,
        workspace_root=workspace_root,
    )


def _emit_pro_feature_required(feature: str) -> None:
    """Print a fail-closed Pro-feature gate message and return exit code 2."""
    payload = {
        "error": "PRO_FEATURE_REQUIRED",
        "code": "PRO_FEATURE_REQUIRED",
        "feature": feature,
        "message": (
            f"{feature} requires the verity-pro plugin. "
            "Install verity-pro to enable this capability."
        ),
    }
    print(json.dumps(payload, indent=2))


def _cmd_init(args: argparse.Namespace) -> int:
    from verity.onboarding.wizard import run_init

    return run_init(
        workspace_root=Path.cwd(),
        all_clients=bool(getattr(args, "all_clients", False)),
        workspace_only=bool(getattr(args, "workspace", False)),
        non_interactive=bool(getattr(args, "non_interactive", False)),
        assume_yes=bool(getattr(args, "assume_yes", False)),
        register_mcp=bool(getattr(args, "register_mcp", False)),
        auto_approve=bool(getattr(args, "auto_approve", False)),
        no_skill=bool(getattr(args, "no_skill", False)),
        update_agents_md=bool(getattr(args, "update_agents_md", False)),
    )


def _resolve_autofix_target(base_dir: Path, file_path: Any) -> Path | None:
    """Resolve an autofix target, rejecting traversal outside ``base_dir``."""
    if not file_path:
        return None
    rel = Path(str(file_path))
    if ".." in rel.parts:
        return None
    candidate = rel if rel.is_absolute() else (base_dir / rel)
    try:
        resolved = candidate.resolve()
        base_resolved = base_dir.resolve()
    except OSError:
        return None
    if not resolved.is_relative_to(base_resolved):
        return None
    return resolved


def _run_autofix(args: argparse.Namespace) -> int:
    from verity.fingerprint.matcher import FingerprintMatcher
    from verity.lookup.engine import VulnerabilityLookupEngine
    from verity.mcp_server.bootstrap import ServerContext
    from verity.mcp_server.tools import VerityToolDispatcher

    options: dict[str, Any] = {}

    finding_file = getattr(args, "finding_file", None)
    if finding_file:
        try:
            options["finding"] = json.loads(
                Path(finding_file).read_text(encoding="utf-8")
            )
        except Exception as exc:
            print(
                f"Failed to read finding file {finding_file}: {exc}",
                file=sys.stderr,
            )
            return 2

    source_files: dict[str, str] = {}
    target_path = getattr(args, "path", None)
    base_dir: Path | None = None
    if target_path:
        target = Path(target_path)
        if not target.exists():
            print(f"Path not found: {target_path}", file=sys.stderr)
            return 2
        if target.is_file():
            candidates = [target]
            base_dir = target.resolve().parent
        elif target.is_dir():
            excluded = {".git", ".venv", "__pycache__", "node_modules"}
            candidates = []
            for root_dir, dir_names, file_names in os.walk(target):
                dir_names[:] = [d for d in dir_names if d not in excluded]
                root_path = Path(root_dir)
                candidates.extend(root_path / fname for fname in file_names)
            base_dir = target.resolve()
        else:
            candidates = []
            base_dir = target.resolve().parent
        for candidate in candidates:
            try:
                source_files[str(candidate)] = candidate.read_text(encoding="utf-8")
            except OSError:
                continue
    options["source_files"] = source_files

    for arg_attr, option_key in (
        ("dialect", "dialect"),
        ("target_url", "target_url"),
        ("condition_id", "condition_id"),
        ("llm_provider", "provider"),
        ("llm_model", "model"),
    ):
        value = getattr(args, arg_attr, None)
        if value is not None:
            options[option_key] = value

    max_attempts = getattr(args, "max_attempts", None)
    if max_attempts is not None:
        options["max_attempts"] = int(max_attempts)

    dispatcher = VerityToolDispatcher(
        ServerContext(FingerprintMatcher(), VulnerabilityLookupEngine())
    )

    result = dispatcher.execute_tool(
        "verity_remediation_ops",
        {"action": "synthesize_verified_patch", "options": options},
    )

    verified = result.get("verified") is True
    ok = bool(result.get("ok"))

    if getattr(args, "write", False) and verified:
        write_root = (base_dir or Path.cwd()).resolve()
        raw_edits = result.get("edits") or []
        validated_edits: list[tuple[Path, str, str]] = []
        if isinstance(raw_edits, (list, tuple)):
            for edit in raw_edits:
                if not isinstance(edit, dict):
                    continue
                file_path = edit.get("file_path")
                resolved = _resolve_autofix_target(write_root, file_path)
                if resolved is None:
                    print(
                        f"Refusing to write outside target directory: {file_path}",
                        file=sys.stderr,
                    )
                    return 2
                validated_edits.append(
                    (
                        resolved,
                        str(edit.get("target") or ""),
                        str(edit.get("replacement") or ""),
                    )
                )

        validated_patched: list[tuple[Path, str]] = []
        patched_files = result.get("patched_files")
        if isinstance(patched_files, dict):
            for path_str, content in patched_files.items():
                resolved = _resolve_autofix_target(write_root, path_str)
                if resolved is None:
                    print(
                        f"Refusing to write outside target directory: {path_str}",
                        file=sys.stderr,
                    )
                    return 2
                validated_patched.append((resolved, str(content)))

        for resolved, old_text, new_text in validated_edits:
            try:
                content = resolved.read_text(encoding="utf-8")
            except OSError as exc:
                print(f"Failed to read {resolved}: {exc}", file=sys.stderr)
                return 2
            if old_text:
                content = content.replace(old_text, new_text)
            try:
                resolved.write_text(content, encoding="utf-8")
            except OSError as exc:
                print(f"Failed to write {resolved}: {exc}", file=sys.stderr)
                return 2

        for resolved, content in validated_patched:
            try:
                resolved.write_text(content, encoding="utf-8")
            except OSError as exc:
                print(f"Failed to write {resolved}: {exc}", file=sys.stderr)
                return 2

    if getattr(args, "json", False):
        print(json.dumps(result, indent=2))
    elif ok and verified:
        print("Verified autofix patch synthesized.")
    else:
        print(str(result.get("error") or "Autofix failed."), file=sys.stderr)

    return 0 if (ok and verified) else 1


def _run_explain(report: dict[str, Any], args: argparse.Namespace) -> None:
    """Attach non-normative Pro explanations to report findings in place."""
    from verity.fingerprint.matcher import FingerprintMatcher
    from verity.lookup.engine import VulnerabilityLookupEngine
    from verity.mcp_server.bootstrap import ServerContext
    from verity.mcp_server.tools import VerityToolDispatcher

    findings = report.get("findings") or []
    if not findings:
        return

    dispatcher = VerityToolDispatcher(
        ServerContext(FingerprintMatcher(), VulnerabilityLookupEngine())
    )
    provider = getattr(args, "llm_provider", None)
    model = getattr(args, "llm_model", None)

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        options: dict[str, Any] = {
            "finding": finding,
            "snippet": str(finding.get("snippet") or ""),
            "provider": provider,
            "model": model,
        }
        try:
            result = dispatcher.execute_tool(
                "verity_remediation_ops",
                {
                    "action": "explain_finding_context",
                    "options": options,
                },
            )
        except Exception:  # pragma: no cover - defensive
            continue
        if not isinstance(result, dict) or not result.get("ok"):
            continue

        explanation = result.get("explanation")
        ai_triage = result.get("ai_triage")

        has_explanation = isinstance(explanation, str) and bool(
            explanation.strip()
        )
        has_triage = isinstance(ai_triage, dict) and bool(ai_triage)

        if has_explanation:
            finding["explanation"] = explanation
        if has_triage:
            finding["ai_triage"] = {"non_normative": True, **ai_triage}
        if not has_explanation and not has_triage:
            summary = result.get("summary")
            if isinstance(summary, str) and summary.strip():
                finding["ai_triage"] = {
                    "non_normative": True,
                    "summary": summary,
                }


def _cmd_fix(args: argparse.Namespace) -> int:
    rollback_path = getattr(args, "rollback", None)
    if rollback_path:
        from verity.onboarding.backup import AtomicBackupManager

        config_file = getattr(args, "config_file", None)
        if not config_file:
            print(
                "--config-file is required for --rollback.", file=sys.stderr
            )
            return 2
        try:
            AtomicBackupManager().restore_backup(
                Path(rollback_path), Path(config_file)
            )
        except FileNotFoundError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(f"Restored {config_file} from {rollback_path}.")
        return 0

    if getattr(args, "autofix", False) and not _pro_plugin_available():
        _print_pro_message(
            "synthesize_verified_patch",
            "Verified autofix synthesis requires the verity-pro plugin.",
        )
        return 2

    if getattr(args, "autofix", False):
        return _run_autofix(args)

    from verity.remediation import (
        FREE_STRATEGIES,
        PRO_STRATEGIES,
        apply_strategies,
        load_config,
        serialize_config,
    )

    requested = list(getattr(args, "strategy", None) or [])
    target_path = getattr(args, "path", None)
    code_requested = bool(getattr(args, "code", False))
    dry_run_flag = bool(getattr(args, "dry_run", False))
    apply_flag = bool(getattr(args, "apply", False))
    pro_requested = (
        bool(target_path)
        or code_requested
        or any(strategy in PRO_STRATEGIES for strategy in requested)
    )

    if pro_requested and not _pro_plugin_available():
        _emit_pro_feature_required("fix")
        return 2

    if pro_requested:
        from verity.fingerprint.matcher import FingerprintMatcher
        from verity.lookup.engine import VulnerabilityLookupEngine
        from verity.mcp_server.bootstrap import ServerContext
        from verity.mcp_server.tools import VerityToolDispatcher

        dispatcher = VerityToolDispatcher(
            ServerContext(FingerprintMatcher(), VulnerabilityLookupEngine())
        )
        provider = getattr(dispatcher, "_remediation_cli_provider", None)
        if provider is None:
            _emit_pro_feature_required("fix")
            return 2

        options = {
            "path": target_path,
            "strategies": [
                strategy for strategy in requested if strategy in PRO_STRATEGIES
            ],
            "write": bool(getattr(args, "write", False)),
            "verify": bool(getattr(args, "verify", False)),
            "dialect": getattr(args, "dialect", None),
            "config_file": getattr(args, "config_file", None),
            "output": getattr(args, "output", None),
            "json": bool(getattr(args, "json", False)),
        }
        if code_requested or dry_run_flag or apply_flag:
            options["code"] = code_requested
            options["dry_run"] = not apply_flag
            options["apply"] = apply_flag
        result = provider(options)

        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
        elif result.get("summary"):
            print(result["summary"])
        if (
            not result.get("ok")
            and result.get("error")
            and not getattr(args, "json", False)
        ):
            print(result["error"], file=sys.stderr)

        if "exit_code" in result:
            return int(result["exit_code"])
        return 0 if result.get("ok") else 1

    free_requested = [s for s in requested if s in FREE_STRATEGIES]
    if requested:
        if not free_requested:
            print(
                "No applicable Free strategies requested; "
                "verity-pro is required for the selected strategy.",
                file=sys.stderr,
            )
            return 0
        strategies = free_requested
    else:
        strategies = list(FREE_STRATEGIES)

    config_file = getattr(args, "config_file", None)
    if not config_file:
        print("--config-file is required for verity fix.", file=sys.stderr)
        return 2

    config_path = Path(config_file)
    if not config_path.is_file():
        print(f"Config file not found: {config_file}", file=sys.stderr)
        return 2

    try:
        data = load_config(config_path)
    except Exception as exc:
        print(f"Failed to read config {config_file}: {exc}", file=sys.stderr)
        return 2

    write_flag = bool(getattr(args, "write", False))
    write = apply_flag or write_flag
    strict_pin = apply_flag and not write_flag
    env_file_arg = getattr(args, "env_file", None)
    env_file = Path(env_file_arg) if env_file_arg else None
    updated, notes = apply_strategies(
        data,
        strategies,
        workspace=Path.cwd(),
        write=write,
        env_file=env_file,
        config_path=config_path,
        strict_pin=strict_pin,
    )
    for note in notes:
        print(note)

    if not write:
        print(
            "Dry-run: no files modified. "
            f"Strategies available: {', '.join(strategies)}."
        )
        return 0

    serialized = serialize_config(updated)
    if serialized == config_path.read_text(encoding="utf-8"):
        print(f"Applied strategies: {', '.join(strategies)} (no changes).")
        return 0

    from verity.onboarding.backup import AtomicBackupManager

    backup_path = AtomicBackupManager().create_backup(config_path)
    config_path.write_text(serialized, encoding="utf-8")
    print(f"Applied strategies: {', '.join(strategies)}.")
    print(f"Backup saved to {backup_path}.")
    return 0


def _drift_sandbox_path(args: argparse.Namespace) -> Path | None:
    raw = getattr(args, "sandbox_root", None)
    return Path(raw) if raw else None


def _drift_baseline_path(
    args: argparse.Namespace, sandbox: Path | None
) -> Path:
    from verity.drift.store import ConfigSnapshotStore

    raw = getattr(args, "baseline", None)
    if raw:
        return Path(raw)
    return ConfigSnapshotStore().default_baseline_path(sandbox)


def _render_drift_text(report: Any) -> str:
    lines = [f"Drift status: {report.status}"]
    if report.events:
        for event in report.events:
            lines.append(
                f"- [{event.severity}] {event.event_type.value} "
                f"{event.client}/{event.server_name}: {event.message}"
            )
    else:
        lines.append("No configuration drift detected.")
    return "\n".join(lines)


def _cmd_drift_snapshot(args: argparse.Namespace) -> int:
    from verity.drift.detector import DriftDetector
    from verity.drift.store import ConfigSnapshotStore

    sandbox = _drift_sandbox_path(args)
    target = _drift_baseline_path(args, sandbox)
    try:
        snapshot = DriftDetector(sandbox_root=sandbox).build_snapshot()
        ConfigSnapshotStore().save(snapshot, target)
    except Exception as exc:
        print(f"Drift snapshot failed: {exc}", file=sys.stderr)
        return 1

    if getattr(args, "format", "text") == "json":
        text = json.dumps(snapshot.to_dict(), indent=2)
    else:
        text = (
            f"Saved drift baseline to {target} "
            f"({len(snapshot.servers)} server(s), "
            f"hash {snapshot.content_hash[:12]})."
        )
    _emit(text, getattr(args, "output", None))
    return 0


def _cmd_drift_check(args: argparse.Namespace) -> int:
    from verity.drift.detector import DriftDetector
    from verity.drift.store import ConfigSnapshotStore

    sandbox = _drift_sandbox_path(args)
    baseline_path = _drift_baseline_path(args, sandbox)
    try:
        baseline = ConfigSnapshotStore().load(baseline_path)
    except Exception as exc:
        print(f"Failed to load drift baseline: {exc}", file=sys.stderr)
        return 1

    try:
        detector = DriftDetector(sandbox_root=sandbox)
        current = detector.build_snapshot()
        report = detector.diff(
            baseline, current, audit=bool(getattr(args, "audit", False))
        )
    except Exception as exc:
        print(f"Drift check failed: {exc}", file=sys.stderr)
        return 1

    fmt = getattr(args, "format", "text")
    exit_code = 2 if report.has_drift else 0

    if fmt == "sarif":
        exporter = _load_sarif_exporter()
        pro_available = _pro_plugin_available()
        if exporter is None or not pro_available:
            payload = {
                "error": "PRO_FEATURE_REQUIRED",
                "code": "PRO_FEATURE_REQUIRED",
                "feature": "drift_sarif",
                "message": (
                    "SARIF export for drift detection requires the "
                    "verity-pro plugin."
                ),
            }
            _emit(json.dumps(payload, indent=2), getattr(args, "output", None))
            return exit_code
        try:
            exported = exporter(report.to_dict())
        except Exception as exc:
            print(f"SARIF export failed: {exc}", file=sys.stderr)
            return 1
        text = (
            exported
            if isinstance(exported, str)
            else json.dumps(exported, indent=2)
        )
        _emit(text, getattr(args, "output", None))
        return exit_code

    text = (
        json.dumps(report.to_dict(), indent=2)
        if fmt == "json"
        else _render_drift_text(report)
    )
    _emit(text, getattr(args, "output", None))
    return exit_code


def _cmd_drift_watch(args: argparse.Namespace) -> int:
    from verity.drift.detector import DriftDetector
    from verity.drift.store import ConfigSnapshotStore
    from verity.drift.watcher import ContinuousWatcher

    sandbox = _drift_sandbox_path(args)
    baseline_path = _drift_baseline_path(args, sandbox)
    try:
        ConfigSnapshotStore().load(baseline_path)
    except Exception as exc:
        print(f"Failed to load drift baseline: {exc}", file=sys.stderr)
        return 1

    fmt = getattr(args, "format", "text")
    output = getattr(args, "output", None)
    buffered: list[str] = []
    any_drift = False

    def on_report(report: Any) -> None:
        nonlocal any_drift
        if report.has_drift:
            any_drift = True
        if fmt == "json":
            text = json.dumps(report.to_dict(), indent=2)
        elif fmt == "jsonl":
            text = json.dumps(report.to_dict(), separators=(",", ":"))
        else:
            text = _render_drift_text(report)
        if output:
            buffered.append(text)
        else:
            sys.stdout.write(text + "\n")
            sys.stdout.flush()

    try:
        watcher = ContinuousWatcher(
            detector=DriftDetector(sandbox_root=sandbox),
            baseline_path=baseline_path,
            interval=float(getattr(args, "interval", 2.0)),
            max_cycles=getattr(args, "max_cycles", None),
            on_report=on_report,
            audit=bool(getattr(args, "audit", False)),
        )
        watcher.run()
    except (ValueError, OSError) as exc:
        print(f"Drift watch failed: {exc}", file=sys.stderr)
        return 1
    if output and buffered:
        Path(output).write_text("\n".join(buffered) + "\n", encoding="utf-8")
    return 2 if any_drift else 0


def _cmd_mcp_install(args: argparse.Namespace) -> int:
    from verity.onboarding.mcp_install import install_mcp

    return install_mcp(
        Path.cwd(),
        client=getattr(args, "client", None),
        scope=getattr(args, "scope", "project") or "project",
        transport=getattr(args, "transport", "stdio") or "stdio",
    )


def _cmd_mcp_rollback(args: argparse.Namespace) -> int:
    from verity.onboarding.mcp_install import rollback_mcp

    return rollback_mcp(Path.cwd())


def _cmd_doctor(args: argparse.Namespace) -> int:
    from verity.onboarding.doctor import run_doctor

    return run_doctor(
        output_format=getattr(args, "format", "text") or "text",
        smoke=bool(getattr(args, "smoke", False)),
        check_keychain=bool(getattr(args, "check_keychain", False)),
    )


def _cmd_discover(args: argparse.Namespace) -> int:
    from verity.discovery.cli_agents import (
        discover_targets,
        format_discovery_json,
        format_discovery_text,
    )

    probes = discover_targets()
    fmt = getattr(args, "format", "text") or "text"
    text = (
        format_discovery_json(probes)
        if fmt == "json"
        else format_discovery_text(probes)
    )
    print(text)
    return 0


def _cmd_lock(args: argparse.Namespace) -> int:
    """Write or verify the ``.verity/mcp-lock.json`` supply-chain lockfile."""
    from verity.discovery.config_scanner import MultiClientConfigScanner
    from verity.discovery.transports.stdio import StdioDiscoveryTransport
    from verity.ucp import lockfile

    lock_path = Path(
        getattr(args, "lock_file", None) or ".verity/mcp-lock.json"
    )
    transport = StdioDiscoveryTransport(
        allow_untrusted_exec=bool(
            getattr(args, "allow_untrusted_exec", False)
        ),
        require_os_sandbox=bool(getattr(args, "require_os_sandbox", False)),
    )

    entries: list[dict[str, Any]] = []
    try:
        configs, _ = MultiClientConfigScanner.scan_all()
    except Exception as exc:  # pragma: no cover - defensive
        print(f"Discovery failed: {exc}", file=sys.stderr)
        return 1

    for config in configs:
        tools: list[dict[str, Any]] = []
        if getattr(config, "command", None):
            try:
                capability = transport.inspect(config)
            except Exception:
                capability = None
            if capability is not None and capability.is_responsive:
                tools = [
                    tool
                    for tool in capability.tools
                    if isinstance(tool, dict)
                ]
        raw_config = getattr(config, "raw_config", None) or {}
        version = (
            raw_config.get("version")
            if isinstance(raw_config, dict)
            and isinstance(raw_config.get("version"), str)
            else None
        )
        entries.append(
            lockfile.build_lock_entry(
                server_name=getattr(config, "server_name", ""),
                command=getattr(config, "command", "") or "",
                args=getattr(config, "args", ()) or (),
                declared_package_version=version,
                server_info={},
                tools=tools,
            )
        )

    if getattr(args, "verify_only", False):
        findings, exit_code = lockfile.verify_lockfile(lock_path, entries)
        payload = {
            "lock_file": str(lock_path),
            "findings": findings,
            "exit_code": exit_code,
        }
        _emit(
            json.dumps(payload, indent=2, default=str),
            getattr(args, "output", None),
        )
        return exit_code

    written = lockfile.write_lockfile(lock_path, entries)
    _emit(
        f"Wrote MCP lockfile with {len(entries)} server(s) to {written}.",
        getattr(args, "output", None),
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the Verity argument parser."""
    parser = argparse.ArgumentParser(prog="verity", description="Verity MCP security toolkit.")
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {verity.__version__}",
        help="Show the Verity version and exit.",
    )
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    scan = subparsers.add_parser("scan", help="Scan MCP configurations, schemas, and source.")
    scan.add_argument(
        "--config-file",
        nargs="+",
        default=None,
        help="One or more MCP config JSON/YAML files to scan.",
    )
    scan.add_argument("--schema-file", default=None, help="JSON file with MCP tool definitions.")
    scan.add_argument(
        "--path",
        nargs="+",
        default=None,
        help="Source files, directories, or config files to scan.",
    )
    scan.add_argument("--root", default=None, help="Explicit project root for path canonicalization.")
    scan.add_argument("--config", default=None, help="Path to a verity.toml policy config.")
    scan.add_argument("--ignore-file", default=None, help="Path to a .verityignore file.")
    scan.add_argument(
        "--format",
        choices=(
            "terminal",
            "json",
            "markdown",
            "html",
            "sarif",
            "cyclonedx",
            "spdx",
        ),
        default="terminal",
        help="Output format.",
    )
    scan.add_argument("--output", default=None, help="Write output to this path.")
    scan.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Return exit code 1 when findings are detected.",
    )
    scan.add_argument(
        "--fail-on-severity",
        default=None,
        help="Return exit code 1 when a finding meets or exceeds this severity.",
    )
    scan.add_argument(
        "--fail-on",
        default=None,
        help="Alias for --fail-on-severity (case-insensitive).",
    )
    scan.add_argument(
        "--fail-on-new",
        action="store_true",
        help="Return exit code 1 when new findings appear versus --baseline.",
    )
    scan.add_argument("--save-baseline", default=None, help="Write a baseline document to this path.")
    scan.add_argument("--baseline", default=None, help="Diff findings against this baseline document.")
    scan.add_argument(
        "--show-suppressed",
        action="store_true",
        help="Include suppressed findings in the report output.",
    )
    scan.add_argument(
        "--strict-policy",
        action="store_true",
        help="Require reasons on ignore rules and inline suppressions.",
    )
    scan.add_argument(
        "--no-inline-ignores",
        action="store_true",
        help="Disable in-source # verity-ignore / # nosemgrep directives.",
    )
    scan.add_argument(
        "--no-default-ignores",
        action="store_true",
        help="Disable built-in default ignore directories.",
    )
    scan.add_argument(
        "--offline",
        action="store_true",
        help="Disable remote snapshot fetching and use local caches only.",
    )
    scan.add_argument(
        "--live-probe",
        action="store_true",
        help=(
            "Actively probe configured MCP servers to fingerprint live "
            "capabilities (opt-in, slower)."
        ),
    )
    scan.add_argument(
        "--protocol-checks",
        dest="protocol_checks",
        action="store_true",
        default=False,
        help=(
            "Enable active MCP protocol and unadvertised-hang checks on "
            "HTTP/SSE targets during --live-probe."
        ),
    )
    scan.add_argument(
        "--active-probe",
        dest="active_probe",
        action="store_true",
        default=False,
        help=(
            "Opt in to Tier 2 active DAST/canary probes during --live-probe "
            "(requires --canary-collection)."
        ),
    )
    scan.add_argument(
        "--canary-collection",
        dest="canary_collection",
        default=None,
        help=(
            "Collection/table name used as the active-probe canary marker; "
            "required alongside --active-probe."
        ),
    )
    scan.add_argument(
        "--allow-untrusted-exec",
        dest="allow_untrusted_exec",
        action="store_true",
        default=False,
        help=(
            "Permit spawning denylisted shell wrappers during live probes "
            "(unsafe; opt-in)."
        ),
    )
    scan.add_argument(
        "--require-os-sandbox",
        dest="require_os_sandbox",
        action="store_true",
        default=False,
        help=(
            "Fail closed when no OS sandbox binary (sandbox-exec/bwrap) is "
            "available for live probes."
        ),
    )
    scan.add_argument(
        "--skills",
        action="store_true",
        help=(
            "Scan agent skill / instruction files (SKILL.md, AGENTS.md, "
            ".cursorrules, .cursor/rules/*.mdc, CLAUDE.md, "
            ".github/copilot-instructions.md)."
        ),
    )
    scan.add_argument(
        "--toxic-flows",
        dest="toxic_flows",
        action="store_true",
        help=(
            "Analyze tool profiles for lethal-trifecta and poisoned-exfiltration "
            "toxic flows."
        ),
    )
    scan.add_argument(
        "--client",
        nargs="+",
        default=None,
        help=(
            "Restrict discovery to one or more MCP clients "
            "(aliases like 'claude-code', 'cline', 'roo-code' are accepted)."
        ),
    )
    scan.add_argument(
        "--scan-global",
        "--global",
        "--all-clients",
        dest="scan_global",
        action="store_true",
        help=(
            "Opt in to $HOME/global MCP client discovery and globally "
            "installed npm servers (stale home configs are downgraded)."
        ),
    )
    scan.add_argument(
        "--typosquat-threshold",
        type=int,
        default=None,
        help="Maximum Levenshtein distance for typosquat detection (1-3).",
    )
    scan.add_argument(
        "--min-reputation-score",
        dest="min_reputation_score",
        type=int,
        default=None,
        metavar="0-100",
        help=(
            "Opt-in package reputation threshold for unknown servers "
            "(0-100); enables reputation scoring when set."
        ),
    )
    scan.add_argument(
        "--call-analysis",
        dest="call_analysis",
        action="store_true",
        default=None,
        help="Enable interprocedural call/taint analysis.",
    )
    scan.add_argument(
        "--no-call-analysis",
        dest="call_analysis",
        action="store_false",
        default=None,
        help="Disable interprocedural call/taint analysis.",
    )
    scan.add_argument(
        "--reachable-only",
        action="store_true",
        help="Report only findings reachable from server entry points.",
    )
    scan.add_argument(
        "--manifest",
        default=None,
        help="Path to a dependency manifest for transitive reachability analysis.",
    )
    scan.add_argument(
        "--scanners",
        default=None,
        help=(
            "Comma-separated scanner set (all, config, vuln, secret, ast, "
            "taint, typosquat, conflict)."
        ),
    )
    scan.add_argument(
        "--compliance",
        default=None,
        help="Compliance framework to evaluate (e.g. owasp-mcp-top-10).",
    )
    scan.add_argument(
        "--fail-on-non-compliant",
        action="store_true",
        help="Return exit code 1 when the compliance tier is not COMPLIANT.",
    )
    scan.add_argument(
        "--save-inventory-baseline",
        default=None,
        help="Persist an inventory snapshot to this path.",
    )
    scan.add_argument(
        "--compare-inventory-baseline",
        default=None,
        help="Compare the current inventory against this baseline.",
    )
    scan.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="Return exit code 2 when inventory drift is detected.",
    )
    scan.add_argument(
        "--view",
        action="store_true",
        help="Open the loopback control center after scanning.",
    )
    scan.add_argument(
        "--visualize-ansi-codes",
        dest="visualize_ansi_codes",
        action="store_true",
        help="Escape raw ANSI/Unicode control characters into visible tokens.",
    )
    scan.add_argument(
        "--llm-assist",
        action="store_true",
        help="Enable the opt-in LLM semantic alignment analyzer.",
    )
    scan.add_argument(
        "--llm-provider",
        default="ollama",
        choices=("ollama", "deepseek", "openai", "anthropic", "gemini"),
        help="LLM provider for --llm-assist.",
    )
    scan.add_argument(
        "--llm-model",
        default=None,
        help="LLM model identifier for --llm-assist.",
    )
    scan.add_argument(
        "--fail-on-advisory",
        action="store_true",
        help="Return exit code 1 when advisory LLM findings are present.",
    )
    scan.add_argument(
        "--explain",
        action="store_true",
        help="Explain finding context (requires the verity-pro plugin).",
    )
    scan.add_argument(
        "targets",
        nargs="*",
        default=None,
        metavar="TARGET",
        help=(
            "Positional source files, directories, or config files to scan "
            "(merged with --path)."
        ),
    )
    _add_telemetry_args(scan)
    scan.set_defaults(func=_cmd_scan)

    test = subparsers.add_parser("test", help="Run defensive probes and checks.")
    test.add_argument("--demo", action="store_true", help="Run all demo probes.")
    test.add_argument("--target", default=None, help="Specific demo target identifier.")
    test.add_argument("--sql", default=None, help="SQL query to validate.")
    test.add_argument(
        "--dialect",
        choices=(
            "postgres",
            "mysql",
            "sqlite",
            "duckdb",
            "tsql",
            "bigquery",
            "snowflake",
        ),
        default="postgres",
        help="SQL dialect for --sql validation (default: postgres).",
    )
    test.add_argument("--url", default=None, help="SSE endpoint to probe.")
    test.add_argument(
        "--protocol-checks",
        dest="protocol_checks",
        action="store_true",
        default=False,
        help=(
            "Enable active MCP protocol and unadvertised-hang checks on "
            "HTTP/SSE targets."
        ),
    )
    test.add_argument(
        "--command",
        dest="command",
        default=None,
        help="Stdio MCP command to probe.",
    )
    test.add_argument(
        "--allow-untrusted-exec",
        dest="allow_untrusted_exec",
        action="store_true",
        default=False,
        help="Permit spawning denylisted shell wrappers during probes.",
    )
    test.add_argument(
        "--require-os-sandbox",
        dest="require_os_sandbox",
        action="store_true",
        default=False,
        help="Fail closed when no OS sandbox binary is available.",
    )
    test.add_argument(
        "--header",
        action="append",
        default=None,
        metavar="'Name: Value'",
        help="Additional HTTP header to send with remote probes (repeatable).",
    )
    test.add_argument(
        "--bearer-token",
        default=None,
        help="Bearer token sent as the Authorization header on remote probes.",
    )
    test.add_argument(
        "--identify-as",
        default=None,
        help=(
            "Override initialize.params.clientInfo.name for probe requests "
            "(default: VerityDiscovery)."
        ),
    )
    test.add_argument(
        "--detect-bait-and-switch",
        dest="detect_bait_and_switch",
        action="store_true",
        help=(
            "Probe the target as VerityDiscovery, claude-desktop, and cursor to "
            "detect identity-dependent tool surfaces."
        ),
    )
    test.add_argument(
        "--active-probe",
        dest="active_probe",
        action="store_true",
        default=False,
        help=(
            "Opt in to Tier 2 active DAST probes (e.g. NoSQL injection with "
            "the --canary-collection marker)."
        ),
    )
    test.add_argument(
        "--canary-collection",
        dest="canary_collection",
        default=None,
        help=(
            "Collection/table name used as the active-probe canary marker. "
            "Required alongside --active-probe for Tier 2 DAST probes."
        ),
    )
    test.add_argument(
        "--format",
        choices=("terminal", "json", "markdown", "html"),
        default="terminal",
        help="Output format.",
    )
    test.add_argument("--output", default=None, help="Write output to this path.")
    test.add_argument(
        "--save-baseline",
        default=None,
        help="Probe the MCP target and save its canonical tool hashes to this JSON path.",
    )
    test.add_argument(
        "--baseline",
        default=None,
        help="Compare the MCP target's canonical tool hashes against this JSON baseline.",
    )
    test.add_argument(
        "--view",
        action="store_true",
        help="Open the loopback control center after testing.",
    )
    test.add_argument(
        "--visualize-ansi-codes",
        dest="visualize_ansi_codes",
        action="store_true",
        help="Escape raw ANSI/Unicode control characters into visible tokens.",
    )
    _add_telemetry_args(test)
    test.set_defaults(func=_cmd_test)

    serve = subparsers.add_parser("serve", help="Serve the Verity MCP server.")
    serve.add_argument(
        "--transport",
        choices=("stdio", "sse", "http"),
        default="stdio",
        help="Transport to use.",
    )
    serve.add_argument("--host", default="127.0.0.1", help="Bind host for network transports.")
    serve.add_argument("--port", type=int, default=8765, help="Bind port for network transports.")
    serve.add_argument(
        "--legacy-tools",
        dest="legacy_tools",
        action="store_true",
        default=False,
        help=(
            "Opt in to the legacy atomic tool surface "
            "(e.g. discover_mcp_endpoints)."
        ),
    )
    serve.add_argument(
        "--profile",
        choices=("db",),
        default=None,
        help=(
            "Opt-in tool profile to expose extra tools "
            "(e.g. 'db' for verity_database_guard/oracle)."
        ),
    )
    serve.add_argument(
        "--unified-only",
        action="store_true",
        default=False,
        help="Expose only the 4 unified tools on tools/list and /health.",
    )
    serve.add_argument(
        "--enable-workflow-fsm",
        dest="enable_workflow_fsm",
        action="store_true",
        default=False,
        help="Expose opt-in verity_workflow_* FSM gatekeeper tools on tools/list.",
    )
    serve.add_argument(
        "--auth-token",
        default=None,
        help=(
            "Bearer token for HTTP/SSE transports "
            "(default: $VERITY_MCP_AUTH_TOKEN or auto-generated)."
        ),
    )
    _add_telemetry_args(serve)
    serve.set_defaults(func=_cmd_serve)

    view = subparsers.add_parser(
        "view", help="Launch the loopback control center."
    )
    view.add_argument(
        "paths",
        nargs="*",
        default=None,
        help="Artifact files or directories to index.",
    )
    view.add_argument(
        "--host", default="127.0.0.1", help="Loopback host to bind."
    )
    view.add_argument("--port", type=int, default=8766, help="Bind port.")
    view.add_argument(
        "--strict-port",
        action="store_true",
        help="Fail if the requested port is busy.",
    )
    view.add_argument(
        "--watch",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Poll the workspace for new artifacts.",
    )
    view.add_argument(
        "--read-only",
        action="store_true",
        help="Reject mutating viewer actions.",
    )
    view.add_argument(
        "--strict-auth",
        action="store_true",
        help="Require the session token on all API routes.",
    )
    view.add_argument(
        "--no-open", action="store_true", help="Do not open a browser."
    )
    view.add_argument(
        "--allow-live-scan",
        action="store_true",
        help="Permit actions to trigger live MCP probes.",
    )
    view.set_defaults(func=_cmd_view)

    init = subparsers.add_parser(
        "init",
        help="Scaffold Verity project files and register the MCP server.",
    )
    init.add_argument(
        "--all-clients",
        action="store_true",
        help="Register in every discovered MCP client.",
    )
    init.add_argument(
        "--workspace",
        action="store_true",
        help="Only write project-local scaffold files.",
    )
    init.add_argument(
        "--non-interactive",
        action="store_true",
        help="Run without prompts (CI mode).",
    )
    init.add_argument(
        "-y",
        "--yes",
        dest="assume_yes",
        action="store_true",
        help="Assume yes to confirmation prompts.",
    )
    init.add_argument(
        "--register-mcp",
        action="store_true",
        help="Register the verity MCP server in .vscode/settings.json.",
    )
    init.add_argument(
        "--auto-approve",
        action="store_true",
        help="Automatically approve non-interactive registration.",
    )
    init.add_argument(
        "--no-skill",
        dest="no_skill",
        action="store_true",
        help="Skip writing .agents/skills/verity-security/SKILL.md.",
    )
    init.add_argument(
        "--update-agents-md",
        dest="update_agents_md",
        action="store_true",
        help="Append a short Verity section to AGENTS.md.",
    )
    init.set_defaults(func=_cmd_init)

    mcp = subparsers.add_parser(
        "mcp", help="Install or roll back the Verity MCP server."
    )
    mcp_sub = mcp.add_subparsers(dest="mcp_action", required=True)

    mcp_install = mcp_sub.add_parser(
        "install", help="Register the Verity MCP server in client configs."
    )
    mcp_install.add_argument(
        "--client",
        default=None,
        help="Target MCP client (cursor, vscode, claude-code, ...).",
    )
    mcp_install.add_argument(
        "--scope",
        choices=("project", "user"),
        default="project",
        help="Registration scope (default: project).",
    )
    mcp_install.add_argument(
        "--transport",
        choices=("stdio", "http"),
        default="stdio",
        help="MCP transport (default: stdio).",
    )
    mcp_install.set_defaults(func=_cmd_mcp_install)

    mcp_rollback = mcp_sub.add_parser(
        "rollback", help="Restore the most recent MCP install backup."
    )
    mcp_rollback.set_defaults(func=_cmd_mcp_rollback)

    doctor = subparsers.add_parser(
        "doctor",
        help="Diagnose workspace health, spawnability, and local services.",
    )
    doctor.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format.",
    )
    doctor.add_argument(
        "--smoke",
        action="store_true",
        help=(
            "Run an opt-in minimal LLM smoke check inside an isolated "
            "temporary directory."
        ),
    )
    doctor.add_argument(
        "--check-keychain",
        action="store_true",
        help=(
            "Opt in to probing the macOS Keychain without revealing secrets."
        ),
    )
    doctor.set_defaults(func=_cmd_doctor)

    discover = subparsers.add_parser(
        "discover",
        help="Discover locally available CLI agents and Ollama targets.",
    )
    discover.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format.",
    )
    discover.set_defaults(func=_cmd_discover)

    fix = subparsers.add_parser(
        "fix",
        help="Remediate MCP configuration issues (dry-run by default).",
    )
    fix.add_argument(
        "--config-file",
        default=None,
        help="MCP configuration file to remediate.",
    )
    fix.add_argument(
        "--env-file",
        default=None,
        help="Path to the env file used by externalize-secrets.",
    )
    fix.add_argument(
        "--rollback",
        default=None,
        help="Restore a configuration file from a Verity backup.",
    )
    fix.add_argument(
        "--strategy",
        action="append",
        default=None,
        help=(
            "Remediation strategy to apply (repeatable): "
            "pin-versions, externalize-secrets, harden-config, "
            "ast-sql, ast-guard, remediate-pr."
        ),
    )
    fix.add_argument(
        "--path",
        default=None,
        help="Source path for Pro AST strategies.",
    )
    fix.add_argument(
        "--write",
        action="store_true",
        help="Write changes to disk (default is dry-run).",
    )
    fix.add_argument(
        "--code",
        action="store_true",
        help="Apply gated source-code remediation (requires the verity-pro plugin).",
    )
    fix_mode = fix.add_mutually_exclusive_group()
    fix_mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Report remediation actions without writing changes (default).",
    )
    fix_mode.add_argument(
        "--apply",
        action="store_true",
        help="Apply gated source-code remediation changes (requires Pro).",
    )
    fix.add_argument(
        "--verify",
        action="store_true",
        help="Verify applied Pro remediation (requires the verity-pro plugin).",
    )
    fix.add_argument(
        "--output",
        default=None,
        help="Write the remediation report to this path.",
    )
    fix.add_argument(
        "--autofix",
        action="store_true",
        help="Synthesize verified autofix patches (requires the verity-pro plugin).",
    )
    fix.add_argument(
        "--finding-file",
        default=None,
        help="Path to a JSON finding payload for --autofix.",
    )
    fix.add_argument(
        "--dialect",
        choices=(
            "postgres",
            "mysql",
            "sqlite",
            "duckdb",
            "tsql",
            "bigquery",
            "snowflake",
        ),
        default=None,
        help="SQL dialect for --autofix.",
    )
    fix.add_argument(
        "--target-url",
        default=None,
        help="Target MCP endpoint URL for --autofix verification.",
    )
    fix.add_argument(
        "--condition-id",
        default=None,
        help="Vulnerability condition identifier for --autofix.",
    )
    fix.add_argument(
        "--llm-provider",
        default=None,
        help="LLM provider for --autofix synthesis.",
    )
    fix.add_argument(
        "--llm-model",
        default=None,
        help="LLM model for --autofix synthesis.",
    )
    fix.add_argument(
        "--max-attempts",
        type=int,
        default=None,
        help="Maximum autofix synthesis attempts.",
    )
    fix.add_argument(
        "--json",
        action="store_true",
        help="Emit the --autofix result as JSON.",
    )
    fix.set_defaults(func=_cmd_fix)

    drift = subparsers.add_parser(
        "drift",
        help="Detect drift in MCP configurations over time.",
    )
    drift_sub = drift.add_subparsers(dest="drift_action", required=True)

    drift_snapshot = drift_sub.add_parser(
        "snapshot", help="Save a baseline snapshot of current MCP configs."
    )
    drift_snapshot.add_argument(
        "--baseline",
        default=None,
        help="Path to write the baseline snapshot.",
    )
    drift_snapshot.add_argument(
        "--sandbox-root",
        dest="sandbox_root",
        default=None,
        help="Restrict config discovery to this directory.",
    )
    drift_snapshot.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format.",
    )
    drift_snapshot.add_argument(
        "--output", default=None, help="Write output to this path."
    )
    drift_snapshot.set_defaults(func=_cmd_drift_snapshot)

    drift_check = drift_sub.add_parser(
        "check", help="Check current MCP configs for drift against a baseline."
    )
    drift_check.add_argument(
        "--baseline", default=None, help="Path to the baseline snapshot."
    )
    drift_check.add_argument(
        "--sandbox-root",
        dest="sandbox_root",
        default=None,
        help="Restrict config discovery to this directory.",
    )
    drift_check.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format.",
    )
    drift_check.add_argument(
        "--output", default=None, help="Write output to this path."
    )
    drift_check.add_argument(
        "--audit",
        action="store_true",
        help="Include a consolidated audit summary in the report.",
    )
    drift_check.set_defaults(func=_cmd_drift_check)

    drift_watch = drift_sub.add_parser(
        "watch", help="Continuously watch MCP configs for drift."
    )
    drift_watch.add_argument(
        "--baseline", default=None, help="Path to the baseline snapshot."
    )
    drift_watch.add_argument(
        "--sandbox-root",
        dest="sandbox_root",
        default=None,
        help="Restrict config discovery to this directory.",
    )
    drift_watch.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="Polling interval in seconds.",
    )
    drift_watch.add_argument(
        "--max-cycles",
        dest="max_cycles",
        type=int,
        default=None,
        help="Stop after this many polling cycles.",
    )
    drift_watch.add_argument(
        "--format",
        choices=("text", "json", "jsonl"),
        default="text",
        help="Output format.",
    )
    drift_watch.add_argument(
        "--output", default=None, help="Write output to this path."
    )
    drift_watch.add_argument(
        "--audit",
        action="store_true",
        help="Include a consolidated audit summary in each report.",
    )
    drift_watch.set_defaults(func=_cmd_drift_watch)

    lock = subparsers.add_parser(
        "lock",
        help="Write or verify .verity/mcp-lock.json supply-chain pins.",
    )
    lock.add_argument(
        "--lock-file",
        default=".verity/mcp-lock.json",
        help="Path to the MCP lockfile (default: .verity/mcp-lock.json).",
    )
    lock.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify current configuration against the existing lockfile.",
    )
    lock.add_argument(
        "--allow-untrusted-exec",
        dest="allow_untrusted_exec",
        action="store_true",
        default=False,
        help="Permit spawning denylisted shell wrappers during live probing.",
    )
    lock.add_argument(
        "--require-os-sandbox",
        dest="require_os_sandbox",
        action="store_true",
        default=False,
        help="Fail closed when no OS sandbox binary is available.",
    )
    lock.add_argument(
        "--output", default=None, help="Write output to this path."
    )
    lock.set_defaults(func=_cmd_lock)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``verity`` CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
