#!/usr/bin/env python3
"""Wait for GitHub Actions CI to finish and for a package to appear on PyPI."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable

PYPI_JSON_URL = "https://pypi.org/pypi/{package}/json"
DEFAULT_TIMEOUT = 1200
DEFAULT_POLL_INTERVAL = 15.0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="wait_ci.py",
        description="Block until a GitHub Actions run finishes and/or PyPI serves a release.",
    )
    parser.add_argument(
        "--pypi",
        nargs=2,
        metavar=("PKG", "VERSION"),
        default=None,
        help="poll PyPI until PKG VERSION has published artifacts",
    )
    parser.add_argument("--run-id", type=int, default=None, help="GitHub Actions run ID to watch")
    parser.add_argument(
        "--branch", default=None, help="branch filter when resolving the latest run"
    )
    parser.add_argument("--sha", default=None, help="commit SHA (defaults to HEAD)")
    parser.add_argument("--pypi-only", action="store_true", help="skip gh run watch")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="overall timeout")
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=DEFAULT_POLL_INTERVAL,
        dest="poll_interval",
        help="seconds between polls",
    )
    return parser.parse_args(argv)


def resolve_commit_sha() -> str:
    """Return the current ``HEAD`` commit SHA."""
    completed = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()


def resolve_latest_run_id(
    sha: str,
    *,
    branch: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> int | None:
    """Poll ``gh run list`` until a run exists for ``sha`` or the timeout expires."""
    now = clock or time.monotonic
    pause = sleep or time.sleep
    deadline = now() + timeout
    while True:
        command = ["gh", "run", "list", "--commit", sha, "--limit", "1"]
        if branch:
            command.extend(["--branch", branch])
        command.extend(["--json", "databaseId"])
        run_id: int | None = None
        try:
            completed = subprocess.run(command, capture_output=True, text=True, check=True)
            payload = json.loads(completed.stdout or "[]")
        except (subprocess.CalledProcessError, OSError, ValueError):
            payload = []
        if payload:
            candidate = payload[0].get("databaseId")
            if candidate:
                run_id = int(candidate)
        if run_id is not None:
            return run_id
        remaining = deadline - now()
        if remaining <= 0:
            return None
        pause(min(poll_interval, remaining))


def watch_github_run(run_id: int, *, timeout: float = DEFAULT_TIMEOUT) -> int:
    """Watch ``run_id`` and translate the result into ``0``, ``1``, or ``2``."""
    try:
        completed = subprocess.run(
            ["gh", "run", "watch", str(run_id), "--exit-status"],
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return 2
    except OSError:
        return 1
    return 0 if completed.returncode == 0 else 1


def wait_for_pypi(
    package: str,
    version: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> int:
    """Poll the PyPI JSON API until ``version`` publishes artifacts."""
    now = clock or time.monotonic
    pause = sleep or time.sleep
    deadline = now() + timeout
    url = PYPI_JSON_URL.format(package=package)
    while True:
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                payload = json.loads(response.read().decode("utf-8"))
            files = payload.get("releases", {}).get(version) or []
            if files:
                return 0
        except (urllib.error.URLError, TimeoutError, ValueError):
            pass
        remaining = deadline - now()
        if remaining <= 0:
            return 2
        pause(min(poll_interval, remaining))


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning ``0`` (ok), ``1`` (failure), or ``2`` (timeout)."""
    args = parse_args(argv)
    if args.pypi_only and not args.pypi:
        print("error: --pypi-only requires --pypi PKG VERSION", file=sys.stderr)
        return 2

    deadline = time.monotonic() + args.timeout

    if not args.pypi_only:
        run_id = args.run_id
        if run_id is None:
            try:
                sha = args.sha or resolve_commit_sha()
            except (subprocess.CalledProcessError, OSError) as exc:
                print(f"error: failed to resolve commit SHA: {exc}", file=sys.stderr)
                return 1
            remaining = max(0.0, deadline - time.monotonic())
            run_id = resolve_latest_run_id(
                sha,
                branch=args.branch,
                timeout=remaining,
                poll_interval=args.poll_interval,
            )
            if run_id is None:
                print("error: timed out resolving a GitHub Actions run", file=sys.stderr)
                return 2
        remaining = max(0.0, deadline - time.monotonic())
        status = watch_github_run(run_id, timeout=remaining)
        if status != 0:
            message = "timed out watching" if status == 2 else "failed"
            print(f"error: GitHub Actions run {message}", file=sys.stderr)
            return status

    if args.pypi:
        package, version = args.pypi
        remaining = max(0.0, deadline - time.monotonic())
        status = wait_for_pypi(
            package,
            version,
            timeout=remaining,
            poll_interval=args.poll_interval,
        )
        if status != 0:
            print(f"error: timed out waiting for {package} {version} on PyPI", file=sys.stderr)
            return status

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
