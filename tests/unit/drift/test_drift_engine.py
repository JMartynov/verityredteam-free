"""ATDD unit tests for EPIC-2 continuous MCP config drift detection."""

from __future__ import annotations

import json
import stat
import threading
import time
from enum import StrEnum
from pathlib import Path
from typing import Any

from verity.drift.detector import DriftDetector
from verity.drift.models import DriftEventType, DriftReport
from verity.drift.store import ConfigSnapshotStore
from verity.drift.watcher import ContinuousWatcher

_OPENAI_VALUE = "sk-abcdefghijklmnopqrstuvwxyz1234567890"
_GITHUB_VALUE = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"
_AWS_VALUE = "AKIAIOSFODNN7EXAMPLE"


def _write_mcp_config(root: Path, payload: dict[str, Any]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    path = root / ".mcp.json"
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _event_type_value(event: Any) -> str:
    event_type = getattr(event, "event_type", event)
    return str(getattr(event_type, "value", event_type))


def _report_event_types(report: DriftReport) -> set[str]:
    return {_event_type_value(event) for event in report.events}


def test_drift_event_type_values() -> None:
    assert issubclass(DriftEventType, StrEnum)
    expected = {
        "SERVER_ADDED",
        "SERVER_REMOVED",
        "ARG_MUTATED",
        "ENV_SECRET_EXPOSED",
        "PERMISSION_EXPANDED",
    }
    assert {member.name for member in DriftEventType} == expected
    assert {member.value for member in DriftEventType} == expected


def test_default_baseline_path_with_and_without_sandbox_root(
    tmp_path: Path,
) -> None:
    store = ConfigSnapshotStore()
    default_home = store.default_baseline_path(None)
    assert default_home == Path.home() / ".verity" / "drift" / "baseline.json"

    sandboxed = store.default_baseline_path(tmp_path)
    assert sandboxed == tmp_path / ".verity" / "drift" / "baseline.json"


def test_snapshot_save_atomic_0600_and_secret_redaction(
    tmp_path: Path,
) -> None:
    _write_mcp_config(
        tmp_path,
        {
            "mcpServers": {
                "leaky": {
                    "command": "npx",
                    "args": ["-y", "some-server"],
                    "env": {
                        "OPENAI_API_KEY": _OPENAI_VALUE,
                        "GITHUB_TOKEN": _GITHUB_VALUE,
                        "AWS_ACCESS_KEY_ID": _AWS_VALUE,
                    },
                }
            }
        },
    )
    detector = DriftDetector(sandbox_root=tmp_path)
    snapshot = detector.build_snapshot()

    baseline_path = tmp_path / "baseline.json"
    written = ConfigSnapshotStore().save(snapshot, baseline_path)
    assert written == baseline_path
    assert baseline_path.is_file()
    assert stat.S_IMODE(baseline_path.stat().st_mode) == 0o600

    reloaded = ConfigSnapshotStore().load(baseline_path)
    assert reloaded.content_hash == snapshot.content_hash

    serialized = baseline_path.read_text(encoding="utf-8")
    for secret in (_OPENAI_VALUE, _GITHUB_VALUE, _AWS_VALUE):
        assert secret not in serialized


def test_snapshot_canonical_determinism(tmp_path: Path) -> None:
    config_path = tmp_path / ".mcp.json"
    config_path.write_text(
        json.dumps(
            {"mcpServers": {"alpha": {"command": "npx", "args": ["-y", "pkg"]}}}
        ),
        encoding="utf-8",
    )
    first = DriftDetector(sandbox_root=tmp_path).build_snapshot()

    config_path.write_text(
        json.dumps(
            {"mcpServers": {"alpha": {"args": ["-y", "pkg"], "command": "npx"}}}
        ),
        encoding="utf-8",
    )
    second = DriftDetector(sandbox_root=tmp_path).build_snapshot()

    assert first.content_hash == second.content_hash


def test_detector_no_drift(tmp_path: Path) -> None:
    _write_mcp_config(
        tmp_path,
        {"mcpServers": {"alpha": {"command": "npx", "args": ["-y", "pkg"]}}},
    )
    detector = DriftDetector(sandbox_root=tmp_path)
    baseline = detector.build_snapshot()
    current = detector.build_snapshot()

    report = detector.diff(baseline, current)
    assert report.status == "NO_DRIFT"
    assert report.has_drift is False
    assert len(report.events) == 0


def test_detector_server_added(tmp_path: Path) -> None:
    _write_mcp_config(
        tmp_path,
        {"mcpServers": {"alpha": {"command": "npx", "args": ["a"]}}},
    )
    detector = DriftDetector(sandbox_root=tmp_path)
    baseline = detector.build_snapshot()

    _write_mcp_config(
        tmp_path,
        {
            "mcpServers": {
                "alpha": {"command": "npx", "args": ["a"]},
                "beta": {"command": "npx", "args": ["b"]},
            }
        },
    )
    report = detector.diff(baseline, detector.build_snapshot())

    assert report.has_drift is True
    assert report.status == "DRIFT_DETECTED"
    assert "SERVER_ADDED" in _report_event_types(report)


def test_detector_server_removed(tmp_path: Path) -> None:
    _write_mcp_config(
        tmp_path,
        {
            "mcpServers": {
                "alpha": {"command": "npx", "args": ["a"]},
                "beta": {"command": "npx", "args": ["b"]},
            }
        },
    )
    detector = DriftDetector(sandbox_root=tmp_path)
    baseline = detector.build_snapshot()

    _write_mcp_config(
        tmp_path,
        {"mcpServers": {"alpha": {"command": "npx", "args": ["a"]}}},
    )
    report = detector.diff(baseline, detector.build_snapshot())

    assert "SERVER_REMOVED" in _report_event_types(report)


def test_detector_arg_mutated(tmp_path: Path) -> None:
    _write_mcp_config(
        tmp_path,
        {"mcpServers": {"alpha": {"command": "npx", "args": ["a"]}}},
    )
    detector = DriftDetector(sandbox_root=tmp_path)
    baseline = detector.build_snapshot()

    _write_mcp_config(
        tmp_path,
        {
            "mcpServers": {
                "alpha": {"command": "npx", "args": ["a", "--extra"]}
            }
        },
    )
    report = detector.diff(baseline, detector.build_snapshot())

    assert "ARG_MUTATED" in _report_event_types(report)


def test_detector_env_secret_exposed(tmp_path: Path) -> None:
    config: dict[str, Any] = {
        "mcpServers": {
            "alpha": {
                "command": "npx",
                "args": ["a"],
                "env": {
                    "OPENAI_API_KEY": "${OPENAI_API_KEY}",
                    "PLACEHOLDER_KEY": "YOUR_API_KEY",
                },
            }
        }
    }
    _write_mcp_config(tmp_path, config)
    detector = DriftDetector(sandbox_root=tmp_path)
    baseline = detector.build_snapshot()

    clean_report = detector.diff(baseline, detector.build_snapshot())
    assert "ENV_SECRET_EXPOSED" not in _report_event_types(clean_report)

    config["mcpServers"]["alpha"]["env"]["OPENAI_API_KEY"] = _OPENAI_VALUE
    _write_mcp_config(tmp_path, config)
    report = detector.diff(baseline, detector.build_snapshot())

    assert "ENV_SECRET_EXPOSED" in _report_event_types(report)


def test_detector_permission_expanded(tmp_path: Path) -> None:
    _write_mcp_config(
        tmp_path,
        {
            "mcpServers": {
                "alpha": {
                    "command": "npx",
                    "args": ["--root", "/workspace"],
                }
            }
        },
    )
    detector = DriftDetector(sandbox_root=tmp_path)
    baseline = detector.build_snapshot()

    _write_mcp_config(
        tmp_path,
        {
            "mcpServers": {
                "alpha": {
                    "command": "npx",
                    "args": ["--root", "/", "--allow-all"],
                }
            }
        },
    )
    report = detector.diff(baseline, detector.build_snapshot())

    assert "PERMISSION_EXPANDED" in _report_event_types(report)


def test_watcher_polls_detects_live_mutation_and_respects_max_cycles(
    tmp_path: Path,
) -> None:
    _write_mcp_config(
        tmp_path,
        {"mcpServers": {"alpha": {"command": "npx", "args": ["a"]}}},
    )
    detector = DriftDetector(sandbox_root=tmp_path)
    baseline_path = tmp_path / "drift-baseline.json"
    ConfigSnapshotStore().save(detector.build_snapshot(), baseline_path)

    reports: list[DriftReport] = []
    stop_event = threading.Event()

    def mutate() -> None:
        time.sleep(0.1)
        _write_mcp_config(
            tmp_path,
            {
                "mcpServers": {
                    "alpha": {"command": "npx", "args": ["a"]},
                    "beta": {"command": "npx", "args": ["b"]},
                }
            },
        )

    mutator = threading.Thread(target=mutate, daemon=True)
    mutator.start()

    watcher = ContinuousWatcher(
        detector=detector,
        baseline_path=baseline_path,
        interval=0.05,
        max_cycles=25,
        stop_event=stop_event,
        on_report=reports.append,
    )
    watcher.run()
    mutator.join(timeout=2)
    stop_event.set()

    assert reports
    assert any(report.has_drift for report in reports)
    detected_types = {
        _event_type_value(event)
        for report in reports
        for event in report.events
    }
    assert "SERVER_ADDED" in detected_types


def test_watcher_stops_cleanly_on_stop_event(tmp_path: Path) -> None:
    _write_mcp_config(
        tmp_path,
        {"mcpServers": {"alpha": {"command": "npx", "args": ["a"]}}},
    )
    detector = DriftDetector(sandbox_root=tmp_path)
    baseline_path = tmp_path / "drift-baseline.json"
    ConfigSnapshotStore().save(detector.build_snapshot(), baseline_path)

    stop_event = threading.Event()

    def stopper() -> None:
        time.sleep(0.15)
        stop_event.set()

    threading.Thread(target=stopper, daemon=True).start()

    watcher = ContinuousWatcher(
        detector=detector,
        baseline_path=baseline_path,
        interval=0.05,
        max_cycles=None,
        stop_event=stop_event,
    )

    start = time.monotonic()
    watcher.run()
    elapsed = time.monotonic() - start

    assert stop_event.is_set()
    assert elapsed < 5.0
