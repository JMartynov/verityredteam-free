"""Standalone ``verity-mcp`` entrypoint used by the PyApp binary distribution."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

import verity.cli
from verity import __version__

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000

START_COMMAND_NAME = "Start-Verity-HTTP.command"
STOP_COMMAND_NAME = "Stop-Verity-HTTP.command"
START_BATCH_NAME = "Start-Verity-HTTP.bat"
STOP_BATCH_NAME = "Stop-Verity-HTTP.bat"


def _start_command_script(host: str, port: int) -> str:
    """Return the POSIX launcher that starts the HTTP server."""
    return (
        "#!/bin/sh\n"
        "# Start the Verity MCP HTTP server.\n"
        f"exec verity-mcp http --host {host} --port {port}\n"
    )


def _stop_command_script() -> str:
    """Return the POSIX launcher that stops the HTTP server."""
    return (
        "#!/bin/sh\n"
        "# Stop the Verity MCP HTTP server.\n"
        'pkill -f "verity-mcp http" 2>/dev/null || true\n'
    )


def _start_batch_script(host: str, port: int) -> str:
    """Return the Windows launcher that starts the HTTP server."""
    return (
        "@echo off\n"
        "REM Start the Verity MCP HTTP server.\n"
        f"verity-mcp http --host {host} --port {port}\n"
    )


def _stop_batch_script() -> str:
    """Return the Windows launcher that stops the HTTP server."""
    return (
        "@echo off\n"
        "REM Stop the Verity MCP HTTP server.\n"
        "taskkill /F /IM verity-mcp.exe >nul 2>&1 || exit /b 0\n"
    )


def generate_desktop_scripts(
    target_dir: Path,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
) -> list[Path]:
    """Create Start/Stop launcher scripts for the HTTP server.

    Args:
        target_dir: Directory that receives the launcher scripts.
        host: Host the HTTP server binds to.
        port: Port the HTTP server listens on.

    Returns:
        The created script paths, in creation order.
    """
    target_dir.mkdir(parents=True, exist_ok=True)

    start_command = target_dir / START_COMMAND_NAME
    start_command.write_text(_start_command_script(host, port), encoding="utf-8")
    start_command.chmod(0o755)

    stop_command = target_dir / STOP_COMMAND_NAME
    stop_command.write_text(_stop_command_script(), encoding="utf-8")
    stop_command.chmod(0o755)

    start_batch = target_dir / START_BATCH_NAME
    start_batch.write_text(_start_batch_script(host, port), encoding="utf-8")

    stop_batch = target_dir / STOP_BATCH_NAME
    stop_batch.write_text(_stop_batch_script(), encoding="utf-8")

    return [start_command, stop_command, start_batch, stop_batch]


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level ``verity-mcp`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="verity-mcp",
        description="Verity MCP Security Scanner standalone launcher.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the Verity version and exit.",
    )
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser(
        "stdio",
        help="Run the MCP server over stdio (default).",
    )

    http_parser = subparsers.add_parser("http", help="Run the MCP HTTP server.")
    http_parser.add_argument("--host", default=DEFAULT_HOST)
    http_parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    http_parser.add_argument("--unified-only", action="store_true")

    setup_parser = subparsers.add_parser(
        "setup",
        help="Initialise Verity and create Desktop launchers.",
    )
    setup_parser.add_argument("--host", default=DEFAULT_HOST)
    setup_parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    setup_parser.add_argument("--desktop-dir", type=Path, default=None)
    setup_parser.add_argument("--skip-desktop-scripts", action="store_true")
    setup_parser.add_argument("--all-clients", action="store_true")
    setup_parser.add_argument("--workspace", default=None)
    setup_parser.add_argument("--non-interactive", action="store_true")
    setup_parser.add_argument("-y", "--yes", action="store_true")
    setup_parser.add_argument("--register-mcp", action="store_true")
    setup_parser.add_argument("--auto-approve", action="store_true")

    return parser


def _default_desktop_dir() -> Path | None:
    """Return the user's Desktop directory when it exists."""
    desktop = Path.home() / "Desktop"
    return desktop if desktop.is_dir() else None


def _run_http(args: argparse.Namespace, extra: list[str]) -> int:
    """Dispatch the ``http`` subcommand to ``verity serve --transport http``."""
    serve_args = [
        "serve",
        "--transport",
        "http",
        "--host",
        args.host,
        "--port",
        str(args.port),
    ]
    if args.unified_only:
        serve_args.append("--unified-only")
    return verity.cli.main([*serve_args, *extra])


def _run_setup(args: argparse.Namespace, extra: list[str]) -> int:
    """Dispatch the ``setup`` subcommand to ``verity init`` and create launchers."""
    init_args = ["init"]
    if args.all_clients:
        init_args.append("--all-clients")
    if args.workspace:
        init_args.extend(["--workspace", args.workspace])
    if args.non_interactive:
        init_args.append("--non-interactive")
    if args.yes:
        init_args.append("--yes")
    if args.register_mcp:
        init_args.append("--register-mcp")
    if args.auto_approve:
        init_args.append("--auto-approve")
    init_args.extend(extra)

    rc = verity.cli.main(init_args)
    if rc != 0 or args.skip_desktop_scripts:
        return rc

    target_dir = args.desktop_dir
    if target_dir is None:
        target_dir = _default_desktop_dir()
    if target_dir is not None:
        generate_desktop_scripts(target_dir, host=args.host, port=args.port)
    return rc


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for the ``verity-mcp`` console script and PyApp binary."""
    parser = build_parser()
    args, extra = parser.parse_known_args(argv)
    command = args.command

    if command is None or command == "stdio":
        os.environ["PYTHONUNBUFFERED"] = "1"
        return verity.cli.main(["serve", "--transport", "stdio", *extra])

    if command == "http":
        return _run_http(args, extra)

    return _run_setup(args, extra)


if __name__ == "__main__":
    raise SystemExit(main())
