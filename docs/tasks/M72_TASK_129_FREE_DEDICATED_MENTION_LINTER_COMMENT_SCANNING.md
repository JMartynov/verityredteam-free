---
task_id: M72
alias: TASK-129-FREE
title: "Dedicated Mention Linter, Comment Scanning & Maintainer Bypass"
status: Not Done
priority: Medium (P1)
size: S
estimate_days: 2
board:
  project_number: 5
  item_id: PVTI_lAHOD-xmQM4Br351zhPiHqs
target_repos: [verityredteam-free, mcp-fingerprints, mcp-vulnerabilities]
free_pro_boundary: "Free: dedicated mention linter (`scripts/lint_mentions.py` / `scripts/check_git_trailers.py`), `.github/workflows/lint-mentions.yml` covering `issue_comment`, `pull_request_review_comment`, `pull_request`, and JSON metadata paths with `approved-upstream-ping` label bypass. Pro: org-wide notification governance and audit-log SIEM export."
acceptance_tiers: [unit, ruff]
---

# M72 (`TASK-129-FREE`): Dedicated Mention Linter, Comment Scanning & Maintainer Bypass

## 1. Purpose & Architectural Decisions

- **Problem**: Mention hygiene is currently checked only inside `check_git_trailers.py` / `check_cross_refs.py` for PR bodies and commit messages, leaving `issue_comment`, `pull_request_review_comment`, and `fingerprints/**/*.json` / `vulnerabilities/**/*.json` payloads unscanned, and offering no controlled bypass when a maintainer explicitly authorizes an upstream ping.
- **Dedicated Linter (`scripts/lint_mentions.py` or `scripts/check_git_trailers.py` extension)**: Scan PR bodies, issue/review comments, and changed `fingerprints/**/*.json` & `vulnerabilities/**/*.json` files for unquoted `@username` mentions while allowing backticked handles (`` `@handle` ``), email addresses, and npm scoped packages (`@scope/pkg`).
- **CI Workflow (`.github/workflows/lint-mentions.yml`)**: Trigger on `pull_request`, `issue_comment`, and `pull_request_review_comment`; read text via `env:` variables (never inline `${{ ... }}` shell interpolation); honor the maintainer-applied `approved-upstream-ping` PR label to bypass the mention block when justified.
- **Free/Pro Boundary**: Free owns open-source repo mention linting and workflow enforcement; Pro owns org-wide notification governance.

## 2. Target Files

| File | Change |
| :--- | :--- |
| `.github/workflows/lint-mentions.yml` | Workflow covering `pull_request`, `issue_comment`, `pull_request_review_comment`, `fingerprints/**/*.json` & `vulnerabilities/**/*.json`, with `approved-upstream-ping` label bypass |
| `scripts/lint_mentions.py` | Pure-stdlib mention linter (or shared helper extending `scripts/check_git_trailers.py`) supporting text, comments, and JSON files |
| `tests/unit/test_mention_linter.py` | Unit tests covering raw `@user` rejection, backticked/email/npm-scope allowlist, JSON scanning, and `approved-upstream-ping` bypass |

## 3. ATDD Traceability Matrix

| AC ID | Acceptance Criterion | Paired Benign / Negative Control | Verification Tier | Test Target |
| :--- | :--- | :--- | :--- | :--- |
| `AC-72.1` | Linter flags raw `@username` mentions in PR bodies, issue comments, review comments, and `fingerprints/**/*.json` / `vulnerabilities/**/*.json` files. | Benign control: backticked `` `@alice` ``, `sec@example.com`, and `@modelcontextprotocol/sdk` pass cleanly; negative control: raw `@alice` fails. | `unit` | `tests/unit/test_mention_linter.py::test_mention_linter_scans_comments_and_json` |
| `AC-72.2` | Applying the `approved-upstream-ping` maintainer label bypasses the mention block cleanly with an explicit audit message. | Paired control: without label, raw mention fails exit non-zero; with `approved-upstream-ping`, check exits `0`. | `unit` | `tests/unit/test_mention_linter.py::test_approved_upstream_ping_label_bypass` |
| `AC-72.3` | `.github/workflows/lint-mentions.yml` follows workflow hygiene (`actions/checkout@v5`, `astral-sh/setup-uv@v6`, env-passed untrusted payloads, no `${{ github.event.*.body }}` in `run:`). | Workflow hygiene check passes with zero inline expression injection. | `unit` | `tests/unit/test_mention_linter.py::test_lint_mentions_workflow_hygiene` |
| `AC-72.4` | Ruff linter and full unit test suite pass cleanly. | Clean workspace yields zero lint errors. | `ruff` | `uv run ruff check src tests scripts && uv run pytest tests/` |

## 4. Verification Commands

```bash
uv run pytest tests/unit/test_mention_linter.py tests/unit/test_workflow_hygiene.py
uv run pytest tests/
uv run ruff check src tests scripts
```

## 5. Execution Checklist

- [ ] `AC-72.1` implemented (dedicated mention linter for comments + JSON metadata)
- [ ] `AC-72.2` implemented (`approved-upstream-ping` maintainer label bypass)
- [ ] `AC-72.3` implemented (`.github/workflows/lint-mentions.yml` with safe `env:` handling)
- [ ] `AC-72.4` verified green (`ruff` + full `pytest`)
- [ ] Board #5 item `PVTI_lAHOD-xmQM4Br351zhPiHqs` synced & status updated
