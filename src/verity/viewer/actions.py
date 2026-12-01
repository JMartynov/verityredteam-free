"""In-process action handlers for the M47 control center."""

from __future__ import annotations

import contextlib
import json
import os
import shlex
import tempfile
import time
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from verity.mcp_library.sql_guard import SqlSecurityError, SqlSecurityGuard
from verity.viewer.indexer import ArtifactIndex

__all__ = [
    "BASELINE_SCHEMA_VERSION",
    "ProFeatureRequiredError",
    "export_run_artifact",
    "get_mcp_status",
    "run_baseline_action",
    "run_guard_sql_action",
    "run_lookup_action",
    "run_scan_action",
    "run_test_action",
]

BASELINE_SCHEMA_VERSION = "1.0"


class ProFeatureRequiredError(Exception):
    """Raised when a viewer action depends on the verity-pro plugin."""

    def __init__(self, action: str, message: str) -> None:
        super().__init__(message)
        self.action = action
        self.message = message


# --------------------------------------------------------------------------- scan


def run_scan_action(
    payload: dict[str, Any],
    workspace_root: Path,
    index: ArtifactIndex,
    activity: Any,
    emit_sse: Callable[[str, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    from verity import cli as _cli

    workspace_root = Path(workspace_root)

    def _emit(progress: int, message: str = "") -> None:
        if emit_sse is not None:
            with contextlib.suppress(Exception):
                emit_sse("scan_progress", {"progress": progress, "message": message})

    preset = payload.get("preset")
    paths = payload.get("paths")
    if not paths:
        single = payload.get("path")
        if single:
            paths = [single]
    if not paths:
        paths = [str(workspace_root)]

    config_file = payload.get("config_file")
    schema_file = payload.get("schema_file")
    clients = payload.get("clients")
    scan_global = bool(payload.get("scan_global", False))
    scanners = payload.get("scanners")
    typosquat_threshold = payload.get("typosquat_threshold")
    call_analysis = payload.get("call_analysis")
    reachable_only = bool(payload.get("reachable_only", False))
    live_probe = bool(payload.get("live_probe", False))
    offline = bool(payload.get("offline", False))
    compliance = payload.get("compliance") or "owasp-mcp-top-10"
    show_suppressed = bool(payload.get("show_suppressed", False))

    if preset == "workstation":
        paths = []
        config_file = None
        schema_file = None
    elif preset == "offline":
        offline = True
    elif preset == "owasp_sbom":
        compliance = "owasp-mcp-top-10"

    _emit(0, "starting")

    args = SimpleNamespace(
        path=list(paths) if paths else None,
        config_file=config_file,
        schema_file=schema_file,
        offline=offline,
        live_probe=live_probe,
        scan_global=scan_global,
        client=clients,
        _resolved_clients=None,
        scanners=scanners,
        typosquat_threshold=typosquat_threshold,
        call_analysis=call_analysis,
        reachable_only=reachable_only,
    )
    if clients:
        try:
            from verity.discovery.models import ClientType

            args._resolved_clients = [
                ClientType.from_str(c) for c in (clients or [])
            ]
        except Exception:
            args._resolved_clients = None

    _emit(35, "collecting")
    t0 = time.monotonic()
    findings, scanned_files, _duration, discovered = _cli._collect_scan_data(
        args, project_root=workspace_root, ignore_matcher=None
    )

    _cli.assign_fingerprints(
        findings,
        project_root=workspace_root,
        home_dir=Path.home(),
        update_file_path=True,
    )
    source_by_file, source_lines_cache = _cli._load_sources(findings, workspace_root)
    try:
        policy = _cli.load_policy_config(workspace_root, None, strict_policy=False)
    except Exception:
        policy = SimpleNamespace(scan={}, expired_warnings=[])
    _cli.apply_policy_suppressions(
        findings, policy, source_lines_cache=source_lines_cache
    )
    with contextlib.suppress(Exception):
        _cli.apply_inline_suppressions(
            findings,
            source_by_file,
            respect_inline_ignores=True,
            strict_policy=False,
        )
    findings = [_cli._scrub_secrets(f) for f in findings]

    suppressed = [f for f in findings if "suppression" in f]
    active = [f for f in findings if "suppression" not in f]

    baseline_path = workspace_root / ".verity-baseline.json"
    if baseline_path.is_file():
        with contextlib.suppress(Exception):
            baseline_data = _cli.load_baseline(baseline_path)
            diff = _cli.diff_baseline(list(active), baseline_data)
            active = diff.new_findings
            suppressed.extend(diff.baseline_findings)

    from verity.reporting.sbom import (
        build_audit_records,
        build_compliance_scorecard,
        enrich_findings_with_owasp,
        render_scan_cyclonedx,
    )

    active = enrich_findings_with_owasp(active)
    scorecard = build_compliance_scorecard(active, standard=compliance)

    duration_ms = (time.monotonic() - t0) * 1000
    _emit(80, "writing")

    target_label = " ".join(str(p) for p in paths) if paths else None
    report = _cli._build_report(active, scanned_files, duration_ms, target_path=target_label)
    report["summary"]["suppressed_counts"] = _cli._suppressed_counts(suppressed)
    report["compliance"] = scorecard
    if show_suppressed:
        report["suppressed_findings"] = suppressed

    audit_records = build_audit_records(discovered)
    report["components"] = (
        render_scan_cyclonedx(audit_records, active, include_vulns=False).get(
            "components"
        )
        or []
    )

    artifacts_dir = workspace_root / "artifacts"
    if not artifacts_dir.is_dir():
        artifacts_dir = workspace_root / ".verity" / "reports"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out_path: Path | None = artifacts_dir / f"verity_scan_{ts}.json"
    try:
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    except OSError:
        out_path = None

    run_id = index.add_run(
        "verity.scan.v1",
        report,
        path=str(out_path) if out_path else None,
        title=out_path.name if out_path else "Scan report",
        summary=dict(report.get("summary") or {}),
        audit_records=audit_records,
    )

    total_ms = (time.monotonic() - t0) * 1000
    activity.record(
        "SCAN",
        str(target_label or "workstation"),
        f"{len(active)} finding(s)",
        duration_ms=total_ms,
        run_id=run_id,
    )
    _emit(100, "complete")

    return {
        "ok": True,
        "run_id": run_id,
        "summary": report["summary"],
        "findings": active,
        "compliance": scorecard,
        "components": report["components"],
    }


# --------------------------------------------------------------------------- test


def run_test_action(
    payload: dict[str, Any],
    workspace_root: Path,
    index: ArtifactIndex,
    activity: Any,
    emit_sse: Callable[[str, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    workspace_root = Path(workspace_root)
    mode = str(payload.get("mode") or "demo").lower()
    t0 = time.monotonic()
    results: list[dict[str, Any]] = []

    def _emit(stage: str) -> None:
        if emit_sse is not None:
            with contextlib.suppress(Exception):
                emit_sse("test_progress", {"mode": mode, "stage": stage})

    _emit("start")
    try:
        if mode == "demo":
            from verity.targets import SYNTHETIC_TARGETS, get_synthetic_target

            target = payload.get("target")
            if target and target != "all":
                targets_to_run = [get_synthetic_target(str(target))]
            else:
                targets_to_run = list(SYNTHETIC_TARGETS.values())
            demo_results: list[dict[str, Any]] = []
            for registered in targets_to_run:
                instance = type(registered)()
                try:
                    probe = instance.run_demo_probe()
                finally:
                    close = getattr(instance, "close", None)
                    if callable(close):
                        with contextlib.suppress(Exception):
                            close()
                demo_results.append(probe)
            if isinstance(demo_results, list):
                for item in demo_results:
                    if not isinstance(item, dict):
                        continue
                    if "status" in item:
                        results.append(item)
                        continue
                    norm = dict(item)
                    norm["name"] = item.get("name") or item.get(
                        "target_id", "demo"
                    )
                    norm["status"] = (
                        "PASS"
                        if (
                            item.get("vulnerable_breached")
                            and item.get("secure_defended")
                        )
                        else "FAIL"
                    )
                    norm.setdefault(
                        "message",
                        f"Vulnerable breached={item.get('vulnerable_breached')}, "
                        f"Secure defended={item.get('secure_defended')} — "
                        f"{item.get('evidence', '')}",
                    )
                    results.append(norm)
        elif mode == "probe_url":
            from verity.cli import _probe_config
            from verity.discovery.models import (
                ClientType,
                DiscoveredServerConfig,
                TransportType,
            )
            from verity.discovery.transports.sse import HttpSseDiscoveryTransport

            cfg = DiscoveredServerConfig(
                client_type=ClientType.CUSTOM,
                server_name="remote_sse",
                transport_type=TransportType.SSE,
                url=str(payload.get("url") or ""),
            )
            results.append(
                _probe_config(cfg, HttpSseDiscoveryTransport(), "sse_transport_probe")
            )
        elif mode == "probe_command":
            from verity.cli import _probe_config
            from verity.discovery.models import (
                ClientType,
                DiscoveredServerConfig,
                TransportType,
            )
            from verity.discovery.transports.stdio import StdioDiscoveryTransport

            parts = shlex.split(str(payload.get("command") or ""))
            cfg = DiscoveredServerConfig(
                client_type=ClientType.CUSTOM,
                server_name="stdio_cmd",
                transport_type=TransportType.STDIO,
                command=parts[0] if parts else "",
                args=tuple(parts[1:]) if len(parts) > 1 else (),
            )
            results.append(
                _probe_config(cfg, StdioDiscoveryTransport(), "stdio_transport_probe")
            )
        elif mode == "ucp_diff":
            from verity.ucp.engine import UnknownCapabilityProfiler

            tools = [
                t for t in (payload.get("tools") or []) if isinstance(t, dict)
            ]
            baseline_hashes = payload.get("baseline") or {}
            drift = [
                r
                for r in UnknownCapabilityProfiler.detect_rug_pull(
                    authorized_hashes=baseline_hashes, current_tools=tools
                )
                if r.is_rug_pull
            ]
            if drift:
                affected = ", ".join(sorted({r.tool_name for r in drift}))
                results.append(
                    {
                        "name": "ucp_diff",
                        "status": "FAIL",
                        "message": f"RUG_PULL_DETECTED: {affected}",
                    }
                )
            else:
                results.append(
                    {
                        "name": "ucp_diff",
                        "status": "PASS",
                        "message": "No drift detected.",
                    }
                )
        else:
            return {"ok": False, "error": f"unknown test mode: {mode}"}
    except Exception as exc:
        results.append(
            {"name": mode, "status": "FAIL", "message": f"Action failed: {exc}"}
        )

    report = {"results": results}
    artifacts_dir = workspace_root / "artifacts"
    if not artifacts_dir.is_dir():
        artifacts_dir = workspace_root / ".verity" / "reports"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out_path: Path | None = artifacts_dir / f"verity_test_{ts}.json"
    try:
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    except OSError:
        out_path = None

    run_id = index.add_run(
        "verity.test.v1",
        report,
        path=str(out_path) if out_path else None,
        title=out_path.name if out_path else "Test results",
        summary={"total_results": len(results)},
    )
    _emit("complete")
    duration_ms = (time.monotonic() - t0) * 1000
    activity.record(
        "DEMO" if mode == "demo" else "TEST",
        mode,
        f"{len(results)} result(s)",
        duration_ms=duration_ms,
        run_id=run_id,
    )
    return {"ok": True, "run_id": run_id, "results": results}


# --------------------------------------------------------------------------- guard-sql


def run_guard_sql_action(payload: dict[str, Any], activity: Any) -> dict[str, Any]:
    sql = payload.get("sql") or payload.get("query") or ""
    dialect = payload.get("dialect") or "postgres"
    params = payload.get("params")
    timeout_ms = payload.get("timeout_ms")
    projection = payload.get("projection")
    like_pattern = payload.get("like_pattern")

    target = str(sql)[:60]
    t0 = time.monotonic()

    try:
        SqlSecurityGuard.validate_single_select_statement(str(sql), dialect=dialect)
        SqlSecurityGuard.validate_parameterized_query(
            str(sql), params=params, dialect=dialect
        )
    except SqlSecurityError as exc:
        duration_ms = (time.monotonic() - t0) * 1000
        activity.record(
            "SQL-GUARD",
            target,
            f"BLOCKED: {exc}",
            status="blocked",
            duration_ms=duration_ms,
        )
        return {
            "ok": True,
            "allowed": False,
            "verdict": "BLOCKED",
            "rule_id": exc.rule_id or "SQL_SECURITY_VIOLATION",
            "error": str(exc),
        }

    response: dict[str, Any] = {"ok": True, "allowed": True, "verdict": "ALLOWED"}
    if timeout_ms is not None:
        try:
            response["timeout_ms"] = SqlSecurityGuard.validate_statement_timeout(
                timeout_ms
            )
        except SqlSecurityError as exc:
            response["timeout_error"] = str(exc)
    if isinstance(projection, dict):
        response["projected_row"] = SqlSecurityGuard.apply_projection(
            projection.get("row"), projection.get("allowlist") or []
        )
    if like_pattern is not None:
        response["sanitized_like"] = SqlSecurityGuard.sanitize_like_pattern(
            str(like_pattern)
        )

    duration_ms = (time.monotonic() - t0) * 1000
    activity.record("SQL-GUARD", target, "allowed", duration_ms=duration_ms)
    return response


# --------------------------------------------------------------------------- lookup


def run_lookup_action(payload: dict[str, Any], activity: Any) -> dict[str, Any]:
    mode = str(payload.get("mode") or "vuln").lower()
    t0 = time.monotonic()

    try:
        if mode == "vuln":
            from verity.lookup.engine import VulnerabilityLookupEngine

            engine = VulnerabilityLookupEngine.from_auto()
            identifier = payload.get("identifier") or payload.get("package")
            results: list[Any] = []
            if identifier:
                raw = engine.query(str(identifier), version=payload.get("version"))
                if hasattr(raw, "to_dict"):
                    raw = raw.to_dict()
                if raw is not None:
                    results = raw if isinstance(raw, list) else [raw]
            else:
                raw = engine.search(
                    str(payload.get("query") or ""),
                    by_tool=payload.get("by_tool"),
                    by_cwe=payload.get("by_cwe"),
                    limit=int(payload.get("limit") or 50),
                )
                results = list(raw or [])
            duration_ms = (time.monotonic() - t0) * 1000
            activity.record(
                "LOOKUP",
                f"vuln:{identifier or payload.get('query') or '-'}",
                f"{len(results)} result(s)",
                duration_ms=duration_ms,
            )
            return {"ok": True, "mode": "vuln", "results": results}

        if mode == "fingerprint":
            from verity.fingerprint.matcher import FingerprintMatcher

            matcher = FingerprintMatcher()
            matcher.load_auto()
            match = matcher.match(
                tools=list(payload.get("tools") or []),
                prompts=list(payload.get("prompts") or []),
                resources=list(payload.get("resources") or []),
                server_name_hint=payload.get("server_name_hint"),
            )
            match_dict: dict[str, Any] | None
            if match is None:
                match_dict = None
            elif hasattr(match, "to_dict"):
                match_dict = dict(match.to_dict())
            elif isinstance(match, dict):
                match_dict = dict(match)
            elif hasattr(match, "__dict__"):
                match_dict = dict(vars(match))
            else:
                match_dict = {"raw": str(match)}
            duration_ms = (time.monotonic() - t0) * 1000
            activity.record(
                "LOOKUP",
                f"fingerprint:{payload.get('server_name_hint') or '-'}",
                "matched" if match_dict else "no match",
                duration_ms=duration_ms,
            )
            return {
                "ok": True,
                "mode": "fingerprint",
                "match": match_dict,
                "results": [match_dict] if match_dict else [],
            }
    except Exception as exc:
        duration_ms = (time.monotonic() - t0) * 1000
        activity.record(
            "LOOKUP",
            mode,
            f"error: {exc}",
            status="error",
            duration_ms=duration_ms,
        )
        return {"ok": False, "mode": mode, "error": str(exc), "results": []}

    return {"ok": False, "mode": mode, "error": "unknown mode"}


# --------------------------------------------------------------------------- baseline


def run_baseline_action(
    payload: dict[str, Any],
    workspace_root: Path,
    index: ArtifactIndex,
    activity: Any,
) -> dict[str, Any]:
    workspace_root = Path(workspace_root)
    baseline_path = workspace_root / ".verity-baseline.json"
    action = str(payload.get("action") or "").lower()
    t0 = time.monotonic()

    def _load() -> dict[str, Any]:
        if not baseline_path.is_file():
            return {"schema_version": BASELINE_SCHEMA_VERSION, "entries": {}}
        try:
            data = json.loads(baseline_path.read_text(encoding="utf-8"))
        except Exception:
            return {"schema_version": BASELINE_SCHEMA_VERSION, "entries": {}}
        if not isinstance(data, dict):
            return {"schema_version": BASELINE_SCHEMA_VERSION, "entries": {}}
        data.setdefault("schema_version", BASELINE_SCHEMA_VERSION)
        entries = data.get("entries")
        if not isinstance(entries, dict):
            data["entries"] = {}
        return data

    def _save(data: dict[str, Any]) -> None:
        data.setdefault("schema_version", BASELINE_SCHEMA_VERSION)
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=".verity-baseline-", suffix=".json", dir=str(baseline_path.parent)
        )
        os.close(fd)
        try:
            Path(tmp_name).write_text(
                json.dumps(data, indent=2, sort_keys=True), encoding="utf-8"
            )
            os.replace(tmp_name, baseline_path)
        except Exception:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise

    if action == "suppress":
        fingerprint = str(payload.get("fingerprint") or "")
        if not fingerprint:
            return {"ok": False, "error": "fingerprint_required"}
        data = _load()
        entries = data.setdefault("entries", {})
        entries[fingerprint] = {
            "fingerprint": fingerprint,
            "reason": str(payload.get("reason") or "Accepted risk"),
        }
        _save(data)
        index.apply_baseline_to_runs(workspace_root)
        duration_ms = (time.monotonic() - t0) * 1000
        activity.record(
            "BASELINE", fingerprint, "suppress", duration_ms=duration_ms
        )
        return {"ok": True, "action": "suppress", "fingerprint": fingerprint}

    if action == "unsuppress":
        fingerprint = str(payload.get("fingerprint") or "")
        data = _load()
        entries = data.get("entries")
        if isinstance(entries, dict):
            entries.pop(fingerprint, None)
        _save(data)
        index.apply_baseline_to_runs(workspace_root)
        duration_ms = (time.monotonic() - t0) * 1000
        activity.record(
            "BASELINE", fingerprint, "unsuppress", duration_ms=duration_ms
        )
        return {"ok": True, "action": "unsuppress", "fingerprint": fingerprint}

    if action == "status":
        data = _load()
        ignore_path = workspace_root / ".verityignore"
        return {
            "ok": True,
            "action": "status",
            "path": str(baseline_path),
            "entries": data.get("entries") or {},
            "has_ignore_file": ignore_path.is_file(),
        }

    if action == "save_inventory":
        try:
            from verity.reporting.sbom import (
                build_audit_records,
                build_inventory_snapshot,
                save_inventory_baseline,
            )

            records = build_audit_records(payload.get("configs") or [])
            snapshot = build_inventory_snapshot(records)
            target = payload.get("path") or str(
                workspace_root / ".verity-inventory.json"
            )
            save_inventory_baseline(str(target), snapshot)
            return {"ok": True, "action": "save_inventory", "path": str(target)}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    if action == "diff_inventory":
        try:
            from verity.reporting.sbom import (
                build_audit_records,
                build_inventory_snapshot,
                compare_inventory_snapshots,
                load_inventory_baseline,
            )

            records = build_audit_records(payload.get("configs") or [])
            after = build_inventory_snapshot(records)
            before = load_inventory_baseline(
                payload.get("path")
                or str(workspace_root / ".verity-inventory.json")
            )
            return {
                "ok": True,
                "action": "diff_inventory",
                "drift": compare_inventory_snapshots(before, after),
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    return {"ok": False, "error": f"unknown action: {action}"}


# --------------------------------------------------------------------------- misc


def get_mcp_status(port: int = 8765) -> dict[str, Any]:
    url = f"http://127.0.0.1:{port}/health"
    running = False
    health: Any = None
    try:
        with urllib.request.urlopen(url, timeout=0.25) as response:
            running = 200 <= response.status < 300
            body = response.read()
            try:
                health = json.loads(body)
            except Exception:
                health = body.decode("utf-8", errors="replace")
    except Exception:
        running = False

    return {
        "ok": True,
        "running": running,
        "url": url,
        "health": health,
        "client_snippets": {
            "stdio": "verity serve --transport stdio",
            "http": f"verity serve --transport http --port {port}",
        },
    }


def export_run_artifact(
    run_record: dict[str, Any], fmt: str
) -> tuple[str, str, bytes]:
    from verity import cli as _cli

    normalized = (fmt or "json").lower()
    if normalized == "md":
        normalized = "markdown"

    run_id = str(run_record.get("id") or "run")
    kind = str(run_record.get("kind") or "")
    payload = run_record.get("payload") or run_record
    audit_records = list(run_record.get("audit_records") or [])

    if normalized == "sarif":
        if not _cli._pro_plugin_available():
            raise ProFeatureRequiredError(
                "sarif_export", _cli.SARIF_MISSING_MESSAGE
            )
        exporter = _cli._load_sarif_exporter()
        raw = exporter(payload) if callable(exporter) else payload
        body = raw if isinstance(raw, str) else json.dumps(raw, indent=2)
        return ("application/sarif+json", f"{run_id}.sarif.json", body.encode("utf-8"))

    if normalized == "json":
        return (
            "application/json",
            f"{run_id}.json",
            json.dumps(payload, indent=2).encode("utf-8"),
        )

    if normalized == "markdown":
        from verity.reporting import render_scan_markdown, render_test_markdown

        if kind == "verity.test.v1":
            text = render_test_markdown(list(payload.get("results") or []))
        else:
            text = render_scan_markdown(payload)
        return ("text/markdown", f"{run_id}.md", text.encode("utf-8"))

    if normalized == "html":
        from verity.reporting import render_scan_html, render_test_html

        if kind == "verity.test.v1":
            text = render_test_html(list(payload.get("results") or []))
        else:
            text = render_scan_html(payload)
        return ("text/html", f"{run_id}.html", text.encode("utf-8"))

    if normalized in ("cyclonedx", "spdx"):
        from verity.reporting.sbom import render_scan_cyclonedx, render_scan_spdx

        if normalized == "cyclonedx":
            obj = render_scan_cyclonedx(
                audit_records, list(payload.get("findings") or [])
            )
        else:
            obj = render_scan_spdx(audit_records)
        return (
            "application/json",
            f"{run_id}.{normalized}.json",
            json.dumps(obj, indent=2).encode("utf-8"),
        )

    return (
        "application/json",
        f"{run_id}.json",
        json.dumps(payload, indent=2).encode("utf-8"),
    )
