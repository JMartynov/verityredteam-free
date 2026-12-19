"""Zero-dependency polling watcher for continuous configuration drift detection."""

from __future__ import annotations

import threading
from collections.abc import Callable
from pathlib import Path

from verity.drift.detector import DriftDetector
from verity.drift.models import DriftReport
from verity.drift.store import ConfigSnapshotStore


class ContinuousWatcher:
    """Polls the detector on an interval and invokes a callback per cycle."""

    def __init__(
        self,
        detector: DriftDetector,
        baseline_path: Path,
        interval: float = 2.0,
        max_cycles: int | None = None,
        stop_event: threading.Event | None = None,
        on_report: Callable[[DriftReport], None] | None = None,
        audit: bool = False,
    ) -> None:
        if interval <= 0:
            raise ValueError("interval must be greater than 0")
        if max_cycles is not None and max_cycles <= 0:
            raise ValueError("max_cycles must be >= 1 when provided")
        self.detector = detector
        self.baseline_path = Path(baseline_path)
        self.interval = interval
        self.max_cycles = max_cycles
        self.stop_event = stop_event or threading.Event()
        self.on_report = on_report
        self.audit = audit

    def run(self) -> list[DriftReport]:
        """Run polling cycles until stopped, max cycles hit, or interrupted."""
        baseline = ConfigSnapshotStore().load(self.baseline_path)
        reports: list[DriftReport] = []
        cycles = 0
        try:
            while True:
                if self.stop_event.is_set():
                    break
                current = self.detector.build_snapshot()
                report = self.detector.diff(
                    baseline, current, audit=self.audit
                )
                reports.append(report)
                if self.on_report is not None:
                    self.on_report(report)
                cycles += 1
                if self.max_cycles is not None and cycles >= self.max_cycles:
                    break
                if self.stop_event.is_set():
                    break
                if self.stop_event.wait(self.interval):
                    break
        except KeyboardInterrupt:
            pass
        return reports
