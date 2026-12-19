"""Persistence for drift snapshot baselines."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from pathlib import Path

from verity.drift.models import DriftSnapshot


def _fsync_directory(directory: Path) -> None:
    """Best-effort fsync of *directory* so a rename is durable."""
    try:
        fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.fsync(fd)
    finally:
        os.close(fd)


class ConfigSnapshotStore:
    """Atomic loader/saver for drift baseline snapshots."""

    @staticmethod
    def default_baseline_path(sandbox_root: Path | None = None) -> Path:
        """Return the default baseline path for a sandbox (or the user home)."""
        if sandbox_root is None:
            return Path.home() / ".verity" / "drift" / "baseline.json"
        return Path(sandbox_root) / ".verity" / "drift" / "baseline.json"

    def save(self, snapshot: DriftSnapshot, path: Path | None = None) -> Path:
        """Atomically persist a redacted snapshot with restrictive permissions."""
        if path is not None:
            target = Path(path)
        else:
            sandbox = (
                Path(snapshot.sandbox_root) if snapshot.sandbox_root else None
            )
            target = self.default_baseline_path(sandbox)

        target.parent.mkdir(parents=True, exist_ok=True)

        payload = snapshot.to_dict()
        servers = payload.get("servers") or {}
        if isinstance(servers, dict):
            for entry in servers.values():
                if not isinstance(entry, dict):
                    continue
                env = entry.get("env")
                if isinstance(env, dict):
                    for key in entry.get("env_secret_keys", []) or []:
                        if key in env:
                            env[key] = "[REDACTED]"
                headers = entry.get("headers")
                if isinstance(headers, dict):
                    for key in entry.get("header_secret_keys", []) or []:
                        if key in headers:
                            headers[key] = "[REDACTED]"

        serialized = json.dumps(payload, sort_keys=True, indent=2) + "\n"

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(target.parent),
            prefix=".drift-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
            if hasattr(os, "fchmod"):
                with contextlib.suppress(OSError):
                    os.fchmod(handle.fileno(), 0o600)
            temp_name = handle.name
        try:
            os.chmod(temp_name, 0o600)
            os.replace(temp_name, target)
            os.chmod(target, 0o600)
            _fsync_directory(target.parent)
        except Exception:
            with contextlib.suppress(OSError):
                os.unlink(temp_name)
            raise
        return target

    def load(self, path: Path | None = None) -> DriftSnapshot:
        """Load and validate a drift baseline snapshot."""
        target = Path(path) if path is not None else self.default_baseline_path()
        if not target.is_file():
            raise FileNotFoundError(f"Drift baseline not found: {target}")
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Unable to read drift baseline: {exc}") from exc
        return DriftSnapshot.from_dict(data)
