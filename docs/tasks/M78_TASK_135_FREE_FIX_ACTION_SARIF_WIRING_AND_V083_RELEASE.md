---
task_id: M78
alias: TASK-135-FREE
title: "Fix verity-scan-action SARIF Output Wiring Assertion & v0.8.3 Release"
status: Done
priority: High (P0)
size: S
estimate_days: 1
board:
  project_number: 5
  item_id: PVTI_lAHOD-xmQM4Br351zhVkt3Q
target_repos: [verityredteam-free, verity-scan-action]
free_pro_boundary: "Free: single-repo OASIS SARIF v2.1.0 export is now emitted in Free without verity-pro (`action.yml` `upload-sarif: 'true'` yields `sarif-generated=true`). Fix the stale E2E assertion in `verity-scan-action/.github/workflows/test_action.yml` and bump `github/codeql-action/upload-sarif@v3` -> `@v4` in `verityredteam-free/action.yml` (auto-synced to `verity-scan-action`)."
acceptance_tiers: [unit, ruff]
---

# M78 (`TASK-135-FREE`): Fix `verity-scan-action` SARIF Output Wiring Assertion & `v0.8.3` Release

## 1. Purpose & Root Cause Analysis

- **Failing Workflow**: `JMartynov/verity-scan-action` — `Sync Action & Update Release` run [`52125895192`](https://github.com/JMartynov/verity-scan-action/actions/runs/52125895192) (triggered via `repository_dispatch`, `headSha`: `94faa1898a19b4d98fc7f16a1ff72c7bc1987c01`; upstream `verityredteam-free` commit `feb6391`).
  - `Sync action.yml & docs from verityredteam-free` — **passed** (`9s`)
  - `Verify E2E Action Workflows / diff-pr-scan`, `offline-scan`, `vulnerable-scan`, `clean-scan` — **passed**
  - `Verify E2E Action Workflows / sarif-validation` (job `161181327494`) — **failed** at step `Check sarif output wiring` (`exit code 1`)
  - `Tag & Publish GitHub Release` (`v0.8.3`) — **skipped** due to the failed E2E gate
- **Exact Failure Output Excerpt** (`job 161181327494`):
  ```text
  2026-12-27T14:54:00.8820781Z Validating /home/runner/work/_temp/verity/verity-results.sarif
  2026-12-27T14:54:01.2850737Z Successfully uploaded results
  2026-12-27T14:54:06.5133559Z Analysis upload status is complete.
  2026-12-27T14:54:06.6986371Z ##[end-action id=verity.__github_codeql-action;outcome=success;conclusion=success;duration_ms=6813]
  2026-12-27T14:54:06.7060341Z ##[group]Run set -euo pipefail
  2026-12-27T14:54:06.7061139Z set -euo pipefail
  2026-12-27T14:54:06.7061520Z test "true" = "false"
  2026-12-27T14:54:06.7062019Z test -s "/home/runner/work/_temp/verity/verity-results.json"
  2026-12-27T14:54:06.7062497Z echo "sarif-generated=true"
  2026-12-27T14:54:06.7146152Z ##[error]Process completed with exit code 1.
  ```
- **Root Cause**:
  1. `verity-scan-action/.github/workflows/test_action.yml:120` still asserts the legacy Pro-only behavior (`test "${{ steps.verity.outputs.sarif-generated }}" = "false"`).
  2. Free `verityredteam-free/action.yml` (`upload-sarif: 'true'`, lines 38–39 & 304–350) now emits single-repo OASIS SARIF v2.1.0 without `verity-pro`, so `steps.verity.outputs.sarif-generated` is `"true"` and `github/codeql-action/upload-sarif` validates and uploads `/home/runner/work/_temp/verity/verity-results.sarif` cleanly.
  3. **Follow-up Deprecation Warning in `verityredteam-free/action.yml:425`**: The job logs also warn that `github/codeql-action/upload-sarif@v3` targets Node.js 20 and will be deprecated in December 2026; bump to `@v4` in `verityredteam-free/action.yml` (source of truth auto-synced to `verity-scan-action`).
- **GitHub Project #5 Item**: `PVTI_lAHOD-xmQM4Br351zhVkt3Q`
- **Release Scope Clarification (`v0.8.3` vs `v0.8.4`)**:
  - `verityredteam-free` **`v0.8.3`** (`5daf9a5`, tag `9921bae`) is **already tagged and published on PyPI**.
  - This task (`M78`) unblocks the `verity-scan-action` sync release and ships `verityredteam-free` **`v0.8.4`** containing:
    - `github/codeql-action/upload-sarif@v3` -> `@v4` in `action.yml`
    - Full docs/action parity sweep
    - The 2 commits already on `main` ahead of `v0.8.3`:
      - `903544e` — `fix(review): selector-bounded stdio reader, grounding dedup, embargo trigger`
      - `0b1a2ac` — `test(e2e): pass --global / --config-file for M61 project-scoped scan default`

## 2. Target Files

| File | Repo | Change |
| :--- | :--- | :--- |
| `.github/workflows/test_action.yml` | `verity-scan-action` | Update `Check sarif output wiring` (line 120) to assert `sarif-generated` is `"true"` and verify `sarif-file` is non-empty (`test -s`). |
| `action.yml` | `verityredteam-free` | Bump `github/codeql-action/upload-sarif@v3` -> `@v4` (line 425) to resolve Node.js 20 / CodeQL Action v3 deprecation warning (auto-synced to `verity-scan-action`). |
| `tests/unit/test_documentation_parity.py` (or action contract test) | `verityredteam-free` | Ensure action wiring and docs parity checks remain green. |

## 3. ATDD Traceability Matrix

| AC ID | Acceptance Criterion | Paired Benign / Negative Control | Verification Tier | Test Target |
| :--- | :--- | :--- | :--- | :--- |
| `AC-78.1` | `verity-scan-action/.github/workflows/test_action.yml` `sarif-validation` asserts `steps.verity.outputs.sarif-generated == "true"` and `test -s "${{ steps.verity.outputs.sarif-file }}"` alongside `json-file`. | Negative control: stale assertion `= "false"` is removed; missing or empty `sarif-file` fails the check. | `e2e` | `verity-scan-action/.github/workflows/test_action.yml` (`sarif-validation`) |
| `AC-78.2` | `verityredteam-free/action.yml` remains the single source of truth for `upload-sarif` (Free single-repo SARIF export enabled) and upgrades `github/codeql-action/upload-sarif@v3` to `@v4` without changing other outputs. | Benign control: `upload-sarif: 'false'` continues to skip SARIF generation and upload (`sarif-generated=false`). | `unit` | `verityredteam-free/action.yml`, `tests/unit/test_documentation_parity.py` |
| `AC-78.3` | Re-running `Sync Action & Update Release` on `JMartynov/verity-scan-action` passes all 5 E2E jobs (`diff-pr-scan`, `offline-scan`, `vulnerable-scan`, `clean-scan`, `sarif-validation`) and publishes the synced GitHub Release cleanly alongside `verityredteam-free` `v0.8.4` (`v0.8.3` is already tagged and on PyPI). | Negative control: `Tag & Publish GitHub Release` remains gated on all E2E jobs passing. | `e2e` | `JMartynov/verity-scan-action` `Sync Action & Update Release` |

## 4. Verification Commands

```bash
# In verityredteam-free
uv run pytest tests/unit/test_documentation_parity.py
uv run ruff check src tests

# In verity-scan-action (CI)
GH_TOKEN="$(gh auth token --user JMartynov)" gh workflow run sync_and_release.yml --repo JMartynov/verity-scan-action
```

## 5. Execution Checklist

- [x] `AC-78.1` update `verity-scan-action/.github/workflows/test_action.yml` (`sarif-generated == "true"` + non-empty `sarif-file`) — fixed on `verity-scan-action` `0c37951` (CI run `52144227491` passed)
- [x] `AC-78.2` bump `github/codeql-action/upload-sarif@v3` -> `@v4` in `verityredteam-free/action.yml` (`action.yml:425`) and verify parity tests pass
- [x] `AC-78.3` ship `verityredteam-free` `v0.8.4` (`upload-sarif@v4` + full parity sweep + `903544e`, `0b1a2ac`), and confirm `Sync Action & Update Release` passes all 5 E2E jobs and publishes the `verity-scan-action` sync release (`verityredteam-free` `v0.8.3` is already tagged and on PyPI)
  - `Publish to PyPI`: run `52145659424` (`verity-redteam-core==0.8.4` live)
  - GitHub Release: `v0.8.4` (8 assets incl. wheel, sdist, `SHA256SUMS*`, 4 PyApp binaries)
  - Container & docs pipelines: Docker `52144695139`, e2e-containers `52144695122`, Pages `52144690801` / `52144748786`, CI `52145656700`, `Test Verity Action` `52145656625`
  - Homebrew Tap: `52148378009` (PR #23 merged)
  - `verity-scan-action`: `52144739105` (7/7 E2E green, `v1.0.37` released at `a7d113d`, floating `v1` at `56f107ea`, `rev: v0.8.4`)
