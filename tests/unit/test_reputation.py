from verity.scanner.reputation import ReputationSignals, ReputationScorer, ReputationResult
import os

def test_reputation_offline_fallback(monkeypatch):
    monkeypatch.setenv("VERITY_OFFLINE", "1")
    scorer = ReputationScorer(min_score=50)
    res = scorer.score_package("test-pkg", ecosystem="npm")
    assert res.offline_fallback is True
    assert res.score == 50

def test_reputation_scoring_strong():
    signals = ReputationSignals(
        package_name="good-pkg",
        verified_publisher=True,
        github_stars=500,
        weekly_downloads=50000,
        repo_age_days=365,
        has_repository_url=True,
        has_license=True,
    )
    scorer = ReputationScorer(min_score=50)
    res = scorer.score_signals(signals)
    assert res.score == 100
    assert res.flags == []

def test_reputation_scoring_low_and_typosquat():
    signals = ReputationSignals(
        package_name="bad-pkg",
        verified_publisher=False,
        github_stars=0,
        weekly_downloads=10,
        repo_age_days=5,
        typosquat_suspect=True,
    )
    scorer = ReputationScorer(min_score=50)
    res = scorer.score_signals(signals)
    assert res.score <= 50
    assert "REPUTATION-TYPOSQUAT-SUSPECT" in res.flags
