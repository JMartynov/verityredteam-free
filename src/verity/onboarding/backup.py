"""Atomic backup manager for in-place MCP config edits.

The manager writes a sibling backup file (which the preflight handshake can
observe), applies the patched config, then runs a ``StdioDiscoveryTransport``
preflight. If the handshake fails, both the config and its backup are restored/
removed so the directory returns to its exact original state.
"""

from __future__ import annotations

import contextlib
import os
from datetime import UTC, datetime
from pathlib import Path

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
