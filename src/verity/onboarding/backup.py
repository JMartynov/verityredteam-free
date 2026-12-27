"""Atomic backup manager for in-place MCP config edits.

The manager writes a sibling backup file (which the preflight handshake can
observe), applies the patched config, then runs a ``StdioDiscoveryTransport``
preflight. If the handshake fails, both the config and its backup are restored/
removed so the directory returns to its exact original state.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from verity.discovery.models import (
    DiscoveredServerConfig,
    LiveServerCapability,
)

__all__ = ["AtomicBackupManager"]


class AtomicBackupManager:
    """Apply a config patch with a preflight handshake and byte-for-byte rollback."""

    def create_backup(self, config_path: Path | str) -> Path:
        """Create a persistent sibling backup of ``config_path``."""
        path = Path(config_path)
        original_bytes = path.read_bytes()
        timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        backup_path = path.with_name(f"{path.name}.verity.bak.{timestamp}")
        counter = 1
        while backup_path.exists():
            backup_path = path.with_name(
                f"{path.name}.verity.bak.{timestamp}.{counter}"
            )
            counter += 1
        backup_path.write_bytes(original_bytes)
        return backup_path

    def restore_backup(
        self, backup_path: Path | str, target_path: Path | str
    ) -> None:
        """Restore ``target_path`` byte-for-byte from ``backup_path``."""
        backup = Path(backup_path)
        target = Path(target_path)
        if not backup.is_file():
            raise FileNotFoundError(f"Backup file not found: {backup}")
        _atomic_write_bytes(target, backup.read_bytes())

    def apply_with_preflight(
        self,
        config_path: Path | str,
        patched_content: str,
        *,
        server_config: DiscoveredServerConfig,
    ) -> LiveServerCapability:
        path = Path(config_path)
        original_bytes = path.read_bytes()
        backup_path = path.with_name(path.name + ".verity.bak")
        backup_path.write_bytes(original_bytes)

        try:
            _atomic_write_bytes(path, patched_content.encode("utf-8"))
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(backup_path)
            raise

        try:
            capability = _run_preflight(server_config)
        except BaseException:
            _atomic_write_bytes(path, original_bytes)
            with contextlib.suppress(OSError):
                os.unlink(backup_path)
            raise

        if getattr(capability, "is_responsive", False):
            with contextlib.suppress(OSError):
                os.unlink(backup_path)
            return capability

        _atomic_write_bytes(path, original_bytes)
        with contextlib.suppress(OSError):
            os.unlink(backup_path)
        return capability

    def create_manifest_backup(
        self,
        workspace_root: Path | str,
        backups: Sequence[tuple[Path, bool, bytes | None]],
    ) -> Path:
        """Back up targets under ``.verity/backups/<ts>/`` with a manifest."""
        root = Path(workspace_root)
        backups_root = root / ".verity" / "backups"
        backups_root.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        backup_dir = backups_root / timestamp
        counter = 1
        while backup_dir.exists():
            backup_dir = backups_root / f"{timestamp}.{counter}"
            counter += 1
        backup_dir.mkdir(parents=True)
        files: list[dict[str, Any]] = []
        for idx, (target, existed, original_bytes) in enumerate(backups):
            entry: dict[str, Any] = {
                "path": str(Path(target)),
                "existed": bool(existed),
            }
            if existed and original_bytes is not None:
                digest = hashlib.sha256(original_bytes).hexdigest()
                backup_name = f"file_{idx}.bak"
                _atomic_write_bytes(backup_dir / backup_name, original_bytes)
                entry["backup"] = backup_name
                entry["sha256"] = digest
            files.append(entry)
        manifest = {
            "version": 1,
            "created_at": datetime.now(UTC).isoformat(),
            "files": files,
        }
        _atomic_write_bytes(
            backup_dir / "manifest.json",
            json.dumps(manifest, indent=2).encode("utf-8"),
        )
        return backup_dir

    def rollback_latest(self, workspace_root: Path | str) -> int:
        """Restore files from the most recent manifest backup."""
        root = Path(workspace_root)
        backups_root = root / ".verity" / "backups"
        if not backups_root.is_dir():
            raise FileNotFoundError(
                f"No backups directory found: {backups_root}"
            )
        candidates = sorted(
            path
            for path in backups_root.iterdir()
            if path.is_dir() and (path / "manifest.json").is_file()
        )
        if not candidates:
            raise FileNotFoundError("No backup manifests found to roll back.")
        backup_dir = candidates[-1]
        manifest = json.loads(
            (backup_dir / "manifest.json").read_text(encoding="utf-8")
        )
        restored = 0
        for entry in manifest.get("files", []):
            target = Path(entry["path"])
            if entry.get("existed"):
                backup_name = entry.get("backup")
                if not backup_name:
                    continue
                backup_file = (backup_dir / backup_name).resolve()
                if not backup_file.is_relative_to(backup_dir.resolve()):
                    raise ValueError(
                        f"Invalid backup path in manifest: {backup_name!r}"
                    )
                data = backup_file.read_bytes()
                expected = entry.get("sha256")
                if expected and hashlib.sha256(data).hexdigest() != expected:
                    raise ValueError(f"Backup digest mismatch for {target}")
                _atomic_write_bytes(target, data)
            elif target.exists():
                target.unlink()
            restored += 1
        return restored


def _run_preflight(server_config: DiscoveredServerConfig) -> LiveServerCapability:
    from verity.discovery.transports.stdio import StdioDiscoveryTransport

    transport = StdioDiscoveryTransport()
    try:
        return transport.inspect(server_config)
    except Exception as exc:
        return LiveServerCapability(
            server_name=getattr(server_config, "server_name", "verity"),
            is_responsive=False,
            error_message=str(exc),
        )


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    tmp_path = path.with_name(path.name + ".verity.tmp")
    with open(tmp_path, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    with contextlib.suppress(OSError):
        mode = path.stat().st_mode & 0o7777
        os.chmod(tmp_path, mode)
    os.replace(tmp_path, path)
