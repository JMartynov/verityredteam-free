"""Locked ATDD unit tests for M53 (TASK-97-FREE): Pre-Boot Reputation Scoring."""

from __future__ import annotations

import socket
import urllib.request

import pytest
from verity.scanner.reputation import (
    ReputationResult,
    ReputationScorer,
    ReputationSignals,
)


def test_reputation_scoring(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify deterministic 0-100 scoring, verified control, flags, and offline fallback."""
    scorer = ReputationScorer(min_score=50)

    # 1. Paired control: established verified publisher scores 100/100 with zero warnings.
    trusted_signals = ReputationSignals(
        package_name="@modelcontextprotocol/server-postgres",
        ecosystem="npm",
        github_stars=12500,
        repo_age_days=450,
        maintainer_count=6,
        verified_publisher=True,
        weekly_downloads=85000,
        has_repository_url=True,
        has_license=True,
        typosquat_suspect=False,
    )
    trusted_result = scorer.score_signals(trusted_signals)
    trusted_result_repeat = scorer.score_signals(trusted_signals)

    assert isinstance(trusted_result, ReputationResult)
    assert trusted_result.package_name == "@modelcontextprotocol/server-postgres"
    assert trusted_result.score == 100
    assert trusted_result.flags == []
    assert trusted_result == trusted_result_repeat

    # 2. Suspicious low-reputation typosquatting package scores below threshold and flags warnings.
    suspicious_signals = ReputationSignals(
        package_name="mcp-postgress-server",
        ecosystem="npm",
        github_stars=1,
        repo_age_days=2,
        maintainer_count=1,
        verified_publisher=False,
        weekly_downloads=8,
        has_repository_url=False,
        has_license=False,
        typosquat_suspect=True,
    )
    suspicious_result = scorer.score_signals(suspicious_signals)

    assert 0 <= suspicious_result.score < 50
    assert "REPUTATION-LOW-SCORE" in suspicious_result.flags
    assert "REPUTATION-TYPOSQUAT-SUSPECT" in suspicious_result.flags

    # 3. Online mode with mocked registry fetcher computes deterministic score & flags.
    monkeypatch.delenv("VERITY_OFFLINE", raising=False)
    fetched_calls: list[tuple[str, str]] = []

    def _mock_fetcher(pkg: str, ecosystem: str) -> ReputationSignals:
        fetched_calls.append((pkg, ecosystem))
        return ReputationSignals(
            package_name=pkg,
            ecosystem=ecosystem,
            github_stars=0,
            repo_age_days=5,
            maintainer_count=1,
            verified_publisher=False,
            weekly_downloads=15,
            has_repository_url=False,
            has_license=False,
            typosquat_suspect=False,
        )

    online_scorer = ReputationScorer(min_score=50, fetcher=_mock_fetcher)
    online_result = online_scorer.score_package("sketchy-mcp-helper", ecosystem="pypi")

    assert fetched_calls == [("sketchy-mcp-helper", "pypi")]
    assert 0 <= online_result.score < 50
    assert "REPUTATION-LOW-SCORE" in online_result.flags
    assert online_result.offline_fallback is False

    # 4. Offline mode (VERITY_OFFLINE=1): zero network calls and neutral fallback score.
    def _forbid_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("Network call forbidden in offline mode")

    monkeypatch.setenv("VERITY_OFFLINE", "1")
    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    offline_scorer = ReputationScorer(min_score=50)
    offline_result = offline_scorer.score_package(
        "unverified-custom-mcp", ecosystem="npm"
    )

    assert offline_result.package_name == "unverified-custom-mcp"
    assert offline_result.score == 50
    assert offline_result.offline_fallback is True
    assert "REPUTATION-LOW-SCORE" not in offline_result.flags
