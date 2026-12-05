---
task_id: M69
alias: TASK-126-FREE
title: "Cross-Repo Thread Linking PR Template & CI Guardrail (check-cross-refs.yml)"
status: Done
priority: Low (P2)
size: S
estimate_days: 2
board:
  project_number: 5
  item_id: PVTI_lAHOD-xmQM4Br351zhOlHGo
target_repos: [verityredteam-free, mcp-fingerprints, mcp-vulnerabilities]
free_pro_boundary: "Free: PR cross-reference template, per-PR link cap, cross-repo closing-keyword ban, and offline-testable `check_cross_refs.py` API guardrail. Pro: organization-wide link analytics, cross-repo coordination dashboards, and automated disclosure routing."
source_research:
  - docs/reports/native_upstream_attribution_report.md
acceptance_tiers: [unit, ruff]
---

# M69 (`TASK-126-FREE`): Cross-Repo Thread Linking PR Template & CI Guardrail (`check-cross-refs.yml`)

## Status Note (`Done`, `v0.2.16`)

- Shipped in `v0.2.16` (`verity-redteam-core==0.2.16`).
- Added `## Upstream Thread Cross-References (Optional)` to `.github/PULL_REQUEST_TEMPLATE.md` enforcing neutral `owner/repo#123` phrasing and prohibiting cross-repo closing keywords or bulk linking.
- Added stdlib `scripts/check_cross_refs.py` (`extract_cross_repo_links`, `validate_pr_body`, `check_github_thread`) enforcing the max-2 link cap, closing-keyword ban, `@username` hygiene, and mockable GitHub API existence/lock checks.
- Added `.github/workflows/check-cross-refs.yml` (`actions/checkout@v5`, `astral-sh/setup-uv@v6`, env-passed `PR_BODY`), covered by `tests/unit/test_cross_repo_thread_linking.py`.

## 1. Purpose & Architectural Decisions

- **Problem**: drive-by and bulk `owner/repo#123` links and cross-repo closing keywords create timeline cross-reference events on upstream threads, notifying their subscribers and producing mention-spam backlash.
- **Decision (Section 2 of `native_upstream_attribution_report.md`)**: allow cross-repo thread linking **only when 1-to-1 relevant** to an existing upstream issue/PR thread, using neutral phrasing (`Upstream reference: owner/repo#123`), capped per PR, and never with closing keywords.
- **Neutral phrasing only**: `Fixes`/`Closes`/`Resolves <owner>/<repo>#<num>` are banned across repos because they can close or claim upstream work; raw Markdown/JSON files in commits do not create timeline events and stay out of scope.
- **Deterministic truth invariant**: the same PR body yields the same verdict regardless of platform, with the GitHub REST existence/lock check mockable and offline-testable so CI and unit tests agree.
- **Zero-noise contract**: unquoted `@username` mentions are rejected; backticked handles and emails pass.
- **Free/Pro boundary**: Free owns the PR template, link cap, closing-keyword ban, and API guardrail. Pro owns organization-wide link analytics, cross-repo coordination dashboards, and automated disclosure routing.

## 2. Target Files

| File | Deliverable |
| :--- | :--- |
| `.github/PULL_REQUEST_TEMPLATE.md` | Adds `## Upstream Thread Cross-References (Optional)` instructing contributors to include `owner/repo#number` ONLY when 1-to-1 relevant, using neutral phrasing and never closing keywords or bulk links on routine catalog updates. |
| `scripts/check_cross_refs.py` | Pure-stdlib validator parsing PR bodies: enforces the per-PR cross-repo link cap (max `2` by default), fails on cross-repo closing keywords, rejects unquoted `@username` mentions, and verifies via the GitHub REST API (mockable/offline-testable) that referenced threads exist and are not locked/spam. |
| `.github/workflows/check-cross-refs.yml` | CI using `actions/checkout@v5` and `astral-sh/setup-uv@v6`, running safely on `pull_request_target`/`pull_request` without raw shell interpolation of PR bodies and invoking `scripts/check_cross_refs.py`. |
| `tests/unit/test_cross_repo_thread_linking.py` | New ATDD suite (below). |

## 3. ATDD Traceability Matrix

| AC ID | Acceptance Criterion | Paired Benign / Negative Control | Verification Tier | Test Target |
| :--- | :--- | :--- | :--- | :--- |
| `AC-69.1` | `.github/PULL_REQUEST_TEMPLATE.md` contains the `## Upstream Thread Cross-References (Optional)` section with neutral example phrasing and explicit prohibition on closing keywords and bulk linking. | Benign control: the template's own example text contains no closing keywords and no unquoted `@username` mentions. | `unit` | `tests/unit/test_cross_repo_thread_linking.py::test_pr_template_upstream_cross_ref_section` |
| `AC-69.2` | `scripts/check_cross_refs.py` allows 1–2 neutral `owner/repo#123` references when the mocked/API target issue/PR exists and is unlocked. | Negative controls: >2 cross-repo links, cross-repo closing keywords (`Fixes owner/repo#123`), locked targets, and 404 targets are rejected. | `unit` | `tests/unit/test_cross_repo_thread_linking.py::test_check_cross_refs_cap_closing_keywords_and_api_check` |
| `AC-69.3` | `.github/workflows/check-cross-refs.yml` uses `actions/checkout@v5` and `astral-sh/setup-uv@v6`, runs on `pull_request_target`/`pull_request` safely without raw shell interpolation of PR bodies, and invokes `scripts/check_cross_refs.py`. | Benign control: a PR body supplied only via environment variables or file input is processed without shell injection or interpolation. | `unit` | `tests/unit/test_cross_repo_thread_linking.py::test_check_cross_refs_workflow_hygiene` |
| `AC-69.4` | Lint and the full unit suite pass. | Clean workspace yields zero lint errors. | `ruff` | `uv run ruff check src tests scripts && uv run pytest tests/` |

## 4. Verification Commands

```bash
uv run pytest tests/unit/test_cross_repo_thread_linking.py
uv run pytest tests/
uv run ruff check src tests scripts
```

## 5. Execution Checklist

- [x] `AC-69.1` verified green (PR template cross-reference section)
- [x] `AC-69.2` verified green (link cap, closing-keyword ban, API existence/lock check)
- [x] `AC-69.3` verified green (workflow hygiene, no raw PR-body interpolation)
- [x] `AC-69.4` verified green (`ruff` + full `pytest`)
- [x] Board #5 item `PVTI_lAHOD-xmQM4Br351zhOlHGo` synced & status updated
