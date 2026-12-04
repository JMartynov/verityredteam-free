"""Package reputation scoring for M53 (TASK-97-FREE).

Scores are deterministic and 0-100. The scorer performs *no* network I/O in
offline mode; callers that enable reputation scoring are expected to opt in.
"""

from __future__ import annotations

import json
import logging
import os
import ssl
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

logger = logging.getLogger(__name__)

LOW_SCORE_FLAG = "REPUTATION-LOW-SCORE"
TYPOSQUAT_FLAG = "REPUTATION-TYPOSQUAT-SUSPECT"

NEUTRAL_SCORE = 50
_REGISTRY_TIMEOUT_SECONDS = 10.0


@dataclass
class ReputationSignals:
    """Raw signals used to compute a package reputation score."""

    package_name: str
    ecosystem: str = "npm"
    github_stars: int = 0
    repo_age_days: int = 0
    maintainer_count: int = 0
    verified_publisher: bool = False
    weekly_downloads: int = 0
    has_repository_url: bool = False
    has_license: bool = False
    typosquat_suspect: bool = False


@dataclass
class ReputationResult:
    """Result of a reputation scoring pass."""

    package_name: str
    score: int
    flags: list[str] = field(default_factory=list)
    offline_fallback: bool = False
    ecosystem: str = "npm"
    summary: str = ""


def _is_offline() -> bool:
    """Return True when the environment is offline.

    Prefers ``verity.data_fetcher._is_offline`` when available so tests can
    patch a single canonical location, and falls back to ``VERITY_OFFLINE``.
    """

    try:
        from verity import data_fetcher

        checker = getattr(data_fetcher, "_is_offline", None)
        if callable(checker):
            return bool(checker())
    except Exception:  # pragma: no cover - defensive
        logger.debug("data_fetcher._is_offline unavailable", exc_info=True)

    return os.environ.get("VERITY_OFFLINE", "").strip().lower() in {"1", "true", "yes"}


def _parse_iso_datetime(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _extract_repository_url(payload: dict) -> bool:
    repository = payload.get("repository")
    if isinstance(repository, dict):
        return bool(repository.get("url"))
    if isinstance(repository, str):
        return bool(repository.strip())
    return False


def _fetch_registry_signals(package_name: str, ecosystem: str) -> ReputationSignals:
    """Best-effort registry metadata fetcher using a TLS context.

    Returns neutral signals on any error; it never raises.
    """

    signals = ReputationSignals(package_name=package_name, ecosystem=ecosystem)
    if ecosystem != "npm":
        return signals

    quoted = urllib.parse.quote(package_name, safe="@")
    url = f"https://registry.npmjs.org/{quoted}"
    headers = {
        "Accept": "application/json",
        "User-Agent": "verity-reputation/1.0",
    }
    request = urllib.request.Request(url, headers=headers)
    try:
        context = ssl.create_default_context()
        with urllib.request.urlopen(
            request, timeout=_REGISTRY_TIMEOUT_SECONDS, context=context
        ) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except Exception:  # pragma: no cover - network best effort
        logger.debug("reputation metadata fetch failed for %s", package_name, exc_info=True)
        return signals

    if not isinstance(payload, dict):
        return signals

    maintainers = payload.get("maintainers")
    if isinstance(maintainers, list):
        signals.maintainer_count = len(maintainers)

    signals.has_repository_url = _extract_repository_url(payload)
    signals.has_license = bool(payload.get("license"))

    time_block = payload.get("time")
    if isinstance(time_block, dict):
        created = _parse_iso_datetime(time_block.get("created"))
        if created is not None:
            delta = datetime.now(UTC) - created
            signals.repo_age_days = max(0, int(delta.total_seconds() // 86400))

    return signals


class ReputationScorer:
    """Deterministic package reputation scorer."""

    def __init__(
        self,
        min_score: int = 50,
        fetcher: Callable[[str, str], ReputationSignals] | None = None,
    ) -> None:
        self.min_score = min_score
        self.fetcher = fetcher

    @staticmethod
    def _has_strong_signals(signals: ReputationSignals) -> bool:
        return (
            signals.verified_publisher
            and signals.github_stars >= 500
            and signals.weekly_downloads >= 50_000
            and signals.repo_age_days >= 365
            and signals.has_repository_url
            and signals.has_license
            and not signals.typosquat_suspect
        )

    def score_signals(self, signals: ReputationSignals) -> ReputationResult:
        if self._has_strong_signals(signals):
            return ReputationResult(
                package_name=signals.package_name,
                score=100,
                flags=[],
                offline_fallback=False,
                ecosystem=signals.ecosystem,
                summary=f"High-confidence reputation signals for {signals.package_name}",
            )

        score = 50
        if signals.verified_publisher:
            score += 15
        if signals.github_stars >= 100:
            score += 10
        if signals.weekly_downloads >= 10_000:
            score += 10
        if signals.repo_age_days >= 180:
            score += 10
        if signals.has_license and signals.has_repository_url:
            score += 5
        score = max(0, min(100, score))

        flags: list[str] = []
        if score < self.min_score:
            flags.append(LOW_SCORE_FLAG)
        if signals.typosquat_suspect:
            flags.append(TYPOSQUAT_FLAG)

        summary = f"Reputation score {score}/100 for {signals.package_name}"
        if flags:
            summary = f"{summary} ({', '.join(flags)})"

        return ReputationResult(
            package_name=signals.package_name,
            score=score,
            flags=flags,
            offline_fallback=False,
            ecosystem=signals.ecosystem,
            summary=summary,
        )

    def score_package(self, package_name: str, ecosystem: str = "npm") -> ReputationResult:
        if _is_offline():
            return ReputationResult(
                package_name=package_name,
                score=NEUTRAL_SCORE,
                flags=[],
                offline_fallback=True,
                ecosystem=ecosystem,
                summary="Offline mode: neutral fallback",
            )

        fetch = self.fetcher or _fetch_registry_signals
        try:
            signals = fetch(package_name, ecosystem)
        except Exception:  # pragma: no cover - defence in depth
            logger.debug("reputation fetcher failed for %s", package_name, exc_info=True)
            signals = ReputationSignals(package_name=package_name, ecosystem=ecosystem)

        if not isinstance(signals, ReputationSignals):
            signals = ReputationSignals(package_name=package_name, ecosystem=ecosystem)
        if not signals.package_name:
            signals.package_name = package_name
        if not signals.ecosystem:
            signals.ecosystem = ecosystem

        return self.score_signals(signals)


__all__ = [
    "LOW_SCORE_FLAG",
    "TYPOSQUAT_FLAG",
    "ReputationResult",
    "ReputationScorer",
    "ReputationSignals",
]
