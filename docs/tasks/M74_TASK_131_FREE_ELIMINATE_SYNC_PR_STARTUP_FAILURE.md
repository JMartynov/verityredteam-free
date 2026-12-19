---
task_id: M74
alias: TASK-131-FREE
title: "Eliminate 0-Job startup_failure Checks on Automated Sync PRs"
status: Done
priority: Medium (P1)
size: S
estimate_days: 1
board:
  project_number: 5
  item_id: PVTI_lAHOD-xmQM4Br351zhPiH1s
target_repos: [verityredteam-free, verityredteam]
free_pro_boundary: "Free: fix `check-cross-refs.yml` (`pull_request` trigger + `concurrency:`) and `upstream-sync.yml` (eliminate 4s merge-before-check-starts race) plus unit contract tests. Pro: mirror fix across `verityredteam` (`TASK-125-PRO`)."
acceptance_tiers: [unit, ruff]
---

# M74 (`TASK-131-FREE`): Eliminate 0-Job `startup_failure` Checks on Automated Sync PRs

## 1. Purpose & Architectural Decisions

- **Problem**: Automated sync PRs created by `.github/workflows/upstream-sync.yml` (`gh pr create` followed immediately by `gh pr checks ... || true` and `gh pr merge --auto --squash`) suffer from two related GitHub Actions race/trigger issues:
  1. `.github/workflows/check-cross-refs.yml` uses `pull_request_target`, which can produce 0-job `startup_failure` check runs or unexpected permission/head-ref evaluation on bot/sync PRs without a `concurrency:` group.
  2. `upstream-sync.yml` issues `gh pr merge --auto --squash` / `gh pr merge --squash` within ~4 seconds of `gh pr create` before required PR check suites have registered, causing `gh pr checks` (`|| true`) to return immediately and leaving 0-job `startup_failure` or cancelled checks.
- **Workflow Fixes**:
  - Switch `.github/workflows/check-cross-refs.yml` from `pull_request_target` to `pull_request` with a deterministic `concurrency:` group (`cancel-in-progress: true` scoped to `github.workflow` + `github.ref`), while keeping `workflow_dispatch` and safe `env: PR_BODY` handling.
  - Harden `.github/workflows/upstream-sync.yml` to wait for PR check suites to initialize (bounded poll before `gh pr checks --watch` and avoiding premature fallback `gh pr merge --squash` before checks register).
- **Cross-Repo Alignment**: Coordinate with `verityredteam` `TASK-125-PRO` for Pro repository workflow parity.
- **Free/Pro Boundary**: Free owns `.github/workflows/check-cross-refs.yml`, `.github/workflows/upstream-sync.yml`, and `tests/unit/test_cross_repo_thread_linking.py`; Pro owns the corresponding workflow fix in `verityredteam` (`TASK-125-PRO`).

## 2. Target Files

| File | Change |
| :--- | :--- |
| `.github/workflows/check-cross-refs.yml` | Replace `pull_request_target` with `pull_request` and add `concurrency:` group |
| `.github/workflows/upstream-sync.yml` | Eliminate 4s merge-before-check-starts race by waiting for check registration before watching/merging |
| `tests/unit/test_cross_repo_thread_linking.py` | Update workflow contract tests to assert `pull_request` (not `pull_request_target`), `concurrency:`, and sync PR check-wait ordering |

## 3. ATDD Traceability Matrix

| AC ID | Acceptance Criterion | Paired Benign / Negative Control | Verification Tier | Test Target |
| :--- | :--- | :--- | :--- | :--- |
| `AC-74.1` | `.github/workflows/check-cross-refs.yml` triggers on `pull_request` (not `pull_request_target`) and defines a `concurrency:` group scoped per PR/ref. | Negative control: `pull_request_target` is absent from `check-cross-refs.yml`. | `unit` | `tests/unit/test_cross_repo_thread_linking.py::test_check_cross_refs_workflow_uses_pull_request_and_concurrency` |
| `AC-74.2` | `.github/workflows/upstream-sync.yml` waits for PR checks to register before watching/auto-merging, preventing the 4s merge-before-check-starts race. | Negative control: immediate unguarded `gh pr merge --squash` fallback does not bypass waiting for checks. | `unit` | `tests/unit/test_cross_repo_thread_linking.py::test_upstream_sync_waits_for_pr_checks_before_merge` |
| `AC-74.3` | Workflow hygiene (`test_workflow_hygiene.py`) and existing cross-ref unit tests remain 100% green. | Benign control: `workflow_dispatch` manual run with empty `PR_BODY` still succeeds. | `unit` | `tests/unit/test_cross_repo_thread_linking.py`, `tests/unit/test_workflow_hygiene.py` |
| `AC-74.4` | Ruff linter and full unit test suite pass cleanly. | Clean workspace yields zero lint errors. | `ruff` | `uv run ruff check src tests scripts && uv run pytest tests/` |

## 4. Verification Commands

```bash
uv run pytest tests/unit/test_cross_repo_thread_linking.py tests/unit/test_workflow_hygiene.py
uv run pytest tests/
uv run ruff check src tests scripts
```

## 5. Execution Checklist

- [x] `AC-74.1` implemented (`.github/workflows/check-cross-refs.yml` uses `pull_request` + `concurrency:`)
- [x] `AC-74.2` implemented (`.github/workflows/upstream-sync.yml` fixes 4s merge-before-check-starts race)
- [x] `AC-74.3` verified (`tests/unit/test_cross_repo_thread_linking.py` & `test_workflow_hygiene.py` green; coordinated with `verityredteam` `TASK-125-PRO`)
- [x] `AC-74.4` verified green (`ruff` + full `pytest`)
- [x] Board #5 item `PVTI_lAHOD-xmQM4Br351zhPiH1s` synced & status updated

## 6. Completion Commits

- `a52d53a` — `chore(aider): apply task ci-fix-free changes`
- `1ba3688` — `test(ci): add locked ATDD tests for Free M74 sync PR race`
- `c0f2a60` — `chore(aider): apply task m74-free-fix changes`
- `6f362a3` — `chore(aider): apply task m74-free-fix changes`
