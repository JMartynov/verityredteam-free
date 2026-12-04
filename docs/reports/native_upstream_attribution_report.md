# Native Upstream Attribution & Notification Report (`mcp-vulnerabilities` & `mcp-fingerprints`)

> **Source**: 5-turn deep-dive research conducted in Google Gemini (`https://gemini.google.com/app/fd0b49cd436a47fb`), 10-second pause between turns.

---

## Executive Summary & Comparison Matrix

The core architectural principle for `mcp-vulnerabilities` and `mcp-fingerprints` is **separating machine-readable provenance from human-interrupting notifications**:
- **95%+ of updates (routine fingerprints & public advisory ingests):** Use passive, structured attribution with zero inbox pings.
- **<5% of updates (actionable findings, disputed ranges, unpatched flaws):** Use targeted native GitHub signals.

| Mechanism | Developer Acceptability | Notification / Discovery Effectiveness | Spam / Annoyance Risk | When to Use |
| :--- | :--- | :--- | :--- | :--- |
| **1. Structured Provenance Metadata** | **Best-in-class** (standard OSS hygiene) | **Zero push**; **High pull** (GitHub Search, PURL/OSV join, Rekor) | **Virtually zero** (if accurate) | **Default** for every fingerprint, version bump, and advisory ingest |
| **2. Cross-Repo Thread Linking (`owner/repo#123`)** | **High** (when 1-to-1 relevant) | **Targeted** (notifies thread subscribers only, not all repo watchers) | **Low–Medium** (annoying if drive-by/bulk) | Linking a PR/issue to an **existing** upstream issue/PR thread |
| **3. Curated Ecosystem Lists & Public OSV Feeds** | **High** (with restraint & accurate `aliases`) | **Zero push**; **High long-term** organic & programmatic discovery | **Low** (if infrequent, factual submissions) | Publishing OSV v1.6.0 feeds, release bundles, and `awesome-*` entries |
| **4. Targeted Upstream Issue / Private Security Report** | **High** if human-vetted; **Rejected** if bot-generated | **Highest direct signal** (admins/watchers/PVR) | **High if automated**; **Zero if manually vetted** | Unpatched flaws (PVR/`SECURITY.md`) or wrong CVE/GHSA ranges |
| **5. Direct `@username` in PR/Issue Comments** | **Only** in 1-on-1 active collaboration | **Guaranteed inbox/email ping** (unless muted/blocked) | **Highest** (#1 cause of mention-spam backlash) | Disputed advisory verification or coordinated disclosure credit |

---

## 1. Structured Provenance Metadata (Default for 95%+ of Updates)

### Technical Implementation
Split metadata into two layers:
1. **Canonical Data Records** (JSON/YAML in-repo + OSV-compatible exports).
2. **Release Notes & Commit Trailers** (human-readable summaries + CI-validated trailers).

#### A. `mcp-fingerprints` Schema (`MCPFingerprintRecord`)
- **PURL normalization**: Normalize ecosystem names/casings (e.g., `pkg:pypi/mcp-server-git@0.6.2`, `pkg:npm/%40modelcontextprotocol/server-filesystem@1.0.2`, `pkg:github/modelcontextprotocol/servers@<40-char-sha>`).
- **Sigstore Rekor fields**: Capture `rekor_log_index`, `rekor_log_id`, `integrated_time`, `certificate_san`, `certificate_issuer`, and `bundle_sha256` from `verificationMaterial.tlogEntries[]` for offline/cached verification.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "MCPFingerprintRecord",
  "type": "object",
  "required": ["id", "name", "upstream", "provenance"],
  "properties": {
    "id": { "type": "string", "pattern": "^mcpfp-[a-z0-9-]+$" },
    "name": { "type": "string" },
    "upstream": {
      "type": "object",
      "required": ["repo_url"],
      "properties": {
        "repo_url": { "type": "string", "format": "uri", "pattern": "^https://github\\.com/[^/]+/[^/]+/?$" },
        "purl": { "type": "string", "pattern": "^pkg:[a-z0-9+.-]+/.+" },
        "commit_sha": { "type": "string", "pattern": "^[0-9a-f]{40}$" },
        "tag": { "type": "string" },
        "registry_refs": {
          "type": "array",
          "items": {
            "type": "object",
            "required": ["registry", "url"],
            "properties": {
              "registry": { "type": "string", "enum": ["mcp-registry", "glama", "smithery", "mcp-so", "pypi", "npm"] },
              "identifier": { "type": "string" },
              "url": { "type": "string", "format": "uri" }
            }
          }
        }
      }
    },
    "provenance": {
      "type": "object",
      "required": ["observed_at", "method"],
      "properties": {
        "observed_at": { "type": "string", "format": "date-time" },
        "method": { "type": "string", "enum": ["static-manifest", "runtime-probe", "registry-ingest", "advisory-ingest"] },
        "sigstore": {
          "type": "object",
          "properties": {
            "rekor_log_index": { "type": "string", "pattern": "^[0-9]+$" },
            "rekor_log_id": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
            "integrated_time": { "type": "integer" },
            "certificate_san": { "type": "string" },
            "certificate_issuer": { "type": "string" },
            "bundle_sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" }
          }
        }
      }
    }
  }
}
```

#### B. Commit Trailers & CI Validation
Use clean commit subjects with machine-checkable Git trailers (never `@username`):
```plaintext
feat(fingerprints): add pkg:pypi/mcp-server-git@0.6.2

Upstream-Repo: https://github.com/modelcontextprotocol/servers
Upstream-Commit: 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b
Package-PURL: pkg:pypi/mcp-server-git@0.6.2
Rekor-Log-Index: 192837465
```
- Validate JSON schemas, PURL syntax, and 40-char SHAs in `.github/workflows/validate-provenance.yml`.
- Lint commit messages/PR bodies to reject accidental `@` mentions.

### Assessment
- **Acceptable by developers?** Yes—best-in-class OSS hygiene. Keep `aliases` strictly for identical vulnerabilities and `related` for adjacent ones.
- **Effective?** Zero push notifications; highly effective for GitHub Code Search, PURL/OSV joins, and cryptographic auditability.
- **Annoying?** Virtually never, unless claims are inaccurate or paired with noisy outreach.
- **Real-world examples:** `OSV.dev` / `osv-scanner`, `github/advisory-database`, Ubuntu Security Notices OSV exports, SLSA Provenance / Sigstore Rekor, CycloneDX / SPDX / Syft / Grype.

---

## 2. Cross-Repo Thread Linking (`owner/repo#123` in PR/Issue Bodies)

### Technical Implementation
- Writing `owner/repo#123` or `https://github.com/owner/repo/issues/123` in a PR/issue body or comment creates a **timeline cross-reference event** on the target thread (provided you have read access).
- **Avoid closing keywords** (`Fixes owner/repo#123`, `Closes ...`); use neutral phrasing (`Upstream reference: owner/repo#123`).
- Raw Markdown/JSON files in commits do **not** create timeline cross-references.

#### PR Template & CI Guardrail
```markdown
## Upstream Thread Cross-References (Optional)
Include `owner/repo#number` ONLY when this change directly corresponds to an existing
upstream issue or PR thread where participants care about follow-up context.
Do NOT link unrelated threads or routine catalog/fingerprint updates.

- Upstream thread: <!-- e.g., example-org/example-mcp-server#123 -->
```
In `.github/workflows/check-cross-refs.yml`, cap cross-repo links per PR (e.g., max 1–2) and verify via GitHub API that the target issue/PR exists and is not locked/spam.

### Assessment
- **Acceptable by developers?** Yes, when 1-to-1 relevant (e.g., linking an upstream fix PR to an advisory).
- **Effective?** Moderately effective and strictly targeted: notifies **only** users subscribed to that specific issue/PR thread, not all repo watchers.
- **Annoying?** Becomes noise if used for drive-by visibility linking or bulk bot runs.
- **Real-world examples:** Security/advisory trackers linking upstream fix PRs; SDK/linter compatibility PRs referencing upstream bug threads; multi-repo OSS release coordination.

---

## 3. Curated Ecosystem Lists & Public OSV Feeds

### Technical Implementation
- **OSV v1.6.0 Feed:** Publish one JSON file per `MCPVULN-YYYY-NNNN` ID with `schema_version: "1.6.0"`, `aliases`, `related`, `affected[].package.purl`, `ranges[]` (`ECOSYSTEM` + `GIT`), `database_specific`, and typed `references[]` (`ADVISORY`, `FIX`, `PACKAGE`).
- **Release Packaging:** Publish `mcp-vulnerabilities-osv.zip` + `SHA256SUMS` (optionally signed with Sigstore `cosign` / GitHub OIDC) on GitHub Releases.
- **Curated Lists:** Submit a single, factual, style-compliant entry to `awesome-mcp-servers` and MCP directories—never submit repetitive PRs for minor updates.

### Assessment
- **Acceptable by developers?** Yes, when accurate and restrained.
- **Effective?** Zero push; high long-term pull discovery by builders, security teams, and automated scanners.
- **Annoying?** Low risk if infrequent; spammy if submitting repetitive PRs to `awesome-*` lists.
- **Real-world examples:** Go Vulnerability Database, `RustSec`, `awesome-go` / `awesome-python` / `awesome-mcp-servers`, static/release JSON security feeds.

---

## 4. Targeted Upstream Issue / Private Security Report

### Technical Implementation
Enforce a strict `disclosure` state machine (`not-applicable` → `pending-triage` → `embargoed` → `disclosed` / `metadata-issue-opened`) with `human_reviewed_by` required before any outbound report:
- **Preflight discovery:** Check `GET /repos/{owner}/{repo}` for GitHub Private Vulnerability Reporting (PVR) and fetch `SECURITY.md` before contacting upstream.
- **CI Embargo Guard (`.github/workflows/embargo-guard.yml`):** Fail PRs if `disclosure.status == "embargoed"` or `human_reviewed_by` is empty.
- **Two distinct templates:**
  1. *Private Security Report (PVR / `SECURITY.md`)* for unpatched flaws (with minimal repro, affected PURL/SHA, suggested fix, and 45–90 day coordinated disclosure window).
  2. *Public Upstream Issue* **only** for non-exploit metadata/spec corrections (e.g., wrong CVE/GHSA version range causing false positives).

### Assessment
- **Acceptable by developers?** Strongly welcomed when human-verified and routed privately for unpatched flaws; hated when automated bots dump raw scanner output.
- **Effective?** Highest-signal direct notification on GitHub (notifies admins/security managers/watchers; enables native `security_advisory_credit`).
- **Annoying?** High spam risk if automated; zero spam risk if manually vetted with a working reproducer.
- **Real-world examples:** GitHub Security Lab, OpenSSF disclosures, `rustsec/advisory-db`, `pypa/advisory-database`, Homebrew/Nixpkgs/Debian security maintainers.

---

## 5. Direct `@username` in PR/Issue Comments

### Technical Implementation
- **Where it triggers:** PR/issue bodies and comments (if the user has read access).
- **Where it does NOT trigger:** Commit messages (deprecated by GitHub in Dec 2025), backticked handles (`` `@username` ``), and committed data files.
- **CI Mention Linter (`.github/workflows/lint-mentions.yml`):**
  - Hard-fail on any `@username` in commit messages or `fingerprints/**/*.json` / `vulnerabilities/**/*.json`.
  - Require an `approved-upstream-ping` maintainer label if a PR body contains an unquoted external `@username`.
- **Etiquette:** Open PRs silently, let CI pass first, and post at most one concise comment if upstream verification is genuinely needed.

### Assessment
- **Acceptable by developers?** Only in active 1-on-1 collaboration or coordinated disclosure credit; rejected for cold pings.
- **Effective?** Guaranteed inbox/email notification—until abused (maintainers will mute/block).
- **Annoying?** **#1 source of mention-spam backlash** and potential GitHub anti-abuse rate limits.
- **Real-world examples:** `RustSec/advisory-db` and `pypa/advisory-database` (silent PRs by default; `@mention` only for disputed ranges/backports); `Homebrew/homebrew-core` and `NixOS/nixpkgs` (bots strip/backtick handles).
