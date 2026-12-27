# Verity Local Web Control Center (Web IDE)

The **Verity Local Web Control Center** (`verity view`) is a zero-signup, fully local web console bundled directly inside `verity-redteam-core`. It serves a zero-build single-page application over loopback (`127.0.0.1`, `::1`, or `localhost`) with no external CDN, no cloud uploads, no telemetry, and 100% deterministic verdicts (0% LLM).

For complete CLI flags, security architecture, and REST/SSE API documentation, see the [Local Web Control Center CLI & API Reference](../cli/web-viewer.md).

---

## Launching the Control Center

Start the console standalone, or launch it directly from a scan or demo lab run:

```bash
# 1. Launch the Control Center for the current workspace (opens your browser)
verity view

# 2. Index specific report directories or artifact files (.json, .sarif, .jsonl)
verity view ./artifacts ~/.verity/reports

# 3. Run a project scan and open the results immediately in the Web UI
verity scan --path . --view

# 4. Run the four deterministic demo targets and inspect them in the Web UI
verity test --demo --view

# 5. Zero-install launch with uvx
uvx --from verity-redteam-core verity view
```

### Session authentication (`#token=`)

At startup, Verity generates a per-launch 256-bit session token (`secrets.token_urlsafe(32)`) and prints a URL with a fragment token:

```text
Verity viewer running at http://127.0.0.1:8766/#token=<256-bit-session-token>
```

- Because the token sits in the URL **fragment** (`#token=...`), browsers never send it over HTTP requests or in `Referer` headers.
- On load, the app moves the token into `sessionStorage`, strips `#token=...` from the browser address bar, and attaches it as `X-Verity-View-Token` on mutating `POST` requests (or on every `/api/v1/*` request when `--strict-auth` is enabled).
- To open a second authenticated tab, click **Copy Session URL** in the top-right header (or run **Copy Session URL** from the `⌘K` command palette).

### Read-only mode (`--read-only`)

When sharing your screen, running a demo, or reviewing exported artifacts without allowing changes to baselines or running scans:

```bash
verity view ./artifacts --read-only
```

In `--read-only` mode, the header badge updates to **Read-Only Mode**, mutating controls are disabled in the UI, and the server rejects any executing/mutating endpoint with `403 READ_ONLY_MODE`. Browsing runs, filtering findings, inspecting JSON, and viewing SBOM/OWASP scorecards continue to work normally.

---

## Interface Tour & Views

The Control Center stays consistent across all six views:

- **Top Header** — Shows the active workspace root, server status (`Loopback · Watch ON` or `Read-Only Mode`), an optional `Pro` badge when `verity-pro` is installed, **`⌘K Actions`**, **`Activity`** drawer toggle, **System / Dark / Light** theme switcher, and **Copy Session URL**.
- **Hero Quick-Launch Strip** — Always accessible at the top: **Audit Workstation** (scans all 17 supported MCP client config locations), a quick **Scan Path + Preset** bar (*Full*, *CI Gate ≥HIGH*, *Offline*, *OWASP + SBOM*) with **Run Scan**, **Run Demo Lab**, a **SQL query or CVE/pkg…** input wired to **Check SQL** and **Lookup CVE**, and a live SSE progress bar.
- **Posture Ribbon** — Run selector dropdown, **Refresh**, **Open File** and drag-and-drop zone (`Drop .json / .sarif / .jsonl` — parsed client-side in your browser with no upload), **CI Gate** pill (`GATE: PASS` / `GATE: FAIL (≥HIGH)`), severity filter pills (`ALL`, `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `SUPPRESSED`), and KPI counters (**Findings**, **Files**, **OWASP**, **Suppressed**).

---

### 1. Overview & Scan Studio

![Verity Control Center Overview and Scan Studio](../assets/web-ui/overview-scan-studio.png)

Use **Scan Studio** to visually compose any `verity scan` invocation, run it in-process, or export the exact CLI command and GitHub Actions workflow.

**Step-by-step:**

1. **Set the target** — Under **Target**, enter the workspace **Path** (defaults to `.`), optional **Config file** and **Schema file** paths, and check **Scan global config directories** (`--scan-global`) if you want to include machine-wide MCP client configs.
2. **Choose MCP clients** — Under **Clients**, toggle any of the 17 supported clients (`claude_desktop`, `claude_code`, `cursor`, `vscode`, `windsurf`, `zed`, `goose`, `junie`, `antigravity`, `openhands`, `trae`, `lmstudio`, `librechat`, `cline`, `roo_code`, `continue`, `codex`), or use **Select All** / **Clear**.
3. **Select scanners** — Under **Scanners**, pick any combination of `config`, `vuln`, `secret`, `ast`, `taint`, `typosquat`, and `conflict`.
4. **Configure options** — Under **Options**, adjust **Typosquat threshold** (`1`–`3`), enable **Call analysis**, **Reachable only**, **Live probe**, **Offline**, or **Show suppressed**, set **Compliance standard** (defaults to `owasp-mcp-top-10`), and choose a **Fail-on severity** threshold (`none`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
5. **Copy or run** — Copy the live **CLI command** (**Copy CLI**) or **GitHub Action** workflow (**Copy GitHub Action YAML**), or click **Launch Scan Now** to execute the scan and switch directly to **Findings & Reports**.

---

### 2. Findings & Reports Explorer

![Findings and Reports Explorer with inspector and baseline controls](../assets/web-ui/findings-explorer.png)

**Findings & Reports** lets you triage scan findings, inspect `verity test` results, manage baseline suppressions, and export reports.

**Step-by-step:**

1. **Pick a run or drop a file** — Select any indexed run from the Posture Ribbon dropdown, or drag and drop a `.json` or `.sarif` report onto **Drop .json / .sarif / .jsonl** (or click **Open File**).
2. **Filter and sort** — Use the **Search findings…** box (press `/` anywhere outside an input to jump to it), filter by **All scanners** or **All CWEs**, toggle severity pills in the Posture Ribbon, and click any column header (**Severity**, **Rule ID**, **Location**, **Scanner**, **CWE**, **Status**) to sort ascending or descending.
3. **Inspect evidence** — Click any finding row (or press `Enter` / `Space` while focused on a row) to open it in the right-hand inspector and switch between **Evidence**, **Remediation**, and **Raw JSON**.
4. **Suppress or ignore** — Click **Suppress in Baseline** (or **Unsuppress** on suppressed rows) to update your local baseline store, or click **Copy `# verity-ignore`** to copy `# verity-ignore: <RULE_ID>` for inline source suppression.
5. **Export reports** — Click **Export ▾** and choose **JSON**, **Markdown**, **HTML**, **CycloneDX 1.6**, **SPDX 2.3**, or **SARIF v2.1.0** (single-repo SARIF export works in Free via stdlib fallback; **Explain Finding [Pro]** requires Verity Pro, and opening existing `.sarif` files works offline in Free.)

---

### 3. SQL & Runtime Guards

![SQL Guard Workbench and Synthetic Traps Prober](../assets/web-ui/sql-runtime-guards.png)

**SQL & Runtime Guards** exposes the deterministic 7-dialect `SqlSecurityGuard` workbench alongside synthetic demo traps, live transport probers, and UCP rug-pull drift checks.

**Step-by-step:**

1. **Test SQL queries in the SQL Guard Workbench**:
   - Choose a **Dialect**: `postgres`, `mysql`, `sqlite`, `duckdb`, `tsql`, `bigquery`, or `snowflake`.
   - Enter a SQL statement or click one of the built-in presets (**PostgreSQL Safe Parameterized SELECT**, **Stacked DROP Injection**, **UNION Credential Leak**, **Comment Tautology**).
   - Optionally provide **Params** (JSON array, e.g. `[42]`), **Timeout (ms)**, **Projection row** (JSON object) + **Allowlist** (comma-separated columns such as `id, email`), and a **LIKE pattern** to sanitize.
   - Click **Run Guard** (or press `Enter` / `Cmd+Enter` inside the SQL box) to see the deterministic `ALLOWED` / `BLOCKED` badge, rule ID (`SQL_SECURITY_VIOLATION`), projected row, or sanitized `LIKE` pattern.
2. **Run Synthetic Traps & Prober**:
   - Pick a target (`all`, `sqlite-basic`, `postgres-sqli`, `mongo-nosql`, `code-exec`) and click **Run Demo Traps** to verify vulnerable vs. defended behaviors.
   - Enter an SSE endpoint (e.g., `127.0.0.1:8080/sse`) and click **Probe URL**, or enter a stdio command and click **Probe Command** to inspect live MCP servers.
   - Paste a tools JSON array and a baseline hashes JSON object, click **Save Baseline Hashes** to persist the baseline in browser `localStorage`, and click **UCP Diff** to detect rug-pull tool definition drift.
3. **Preview Pro Guards** — Below the prober, the **Pro Capabilities** section summarizes `SnowflakeSecurityGuard`, `FilterSecurityGuard`, and `VolumePolicyGuard` available in Verity Pro.

---

### 4. Passports & CVEs Intel Lookup

![OSV Advisory Lookup and MCP Server Passport matching](../assets/web-ui/intel-lookup-cve.png)

**Passports & CVEs** provides offline vulnerability advisory search against the bundled OSV v1.6.0 dataset and structural MCP server fingerprinting against bundled passports.

**Step-by-step:**

1. **Look up OSV advisories**:
   - Switch between **By identifier** (enter an **Identifier** such as a package name, `CVE-*`, or `GHSA-*` and an optional **Version**) and **Search index** (filter by free-text **Query**, **By tool**, **By CWE**, and **Limit**).
   - Or click one of the quick-fill chips (`mcp-remote`, `CVE-2025-49596`, `CWE-78`).
   - Click **Lookup** to review severity badges, CVSS scores, upgrade advice, affected/fixed version ranges, CWEs, vulnerable tools, and reference links.
2. **Match an MCP Server Passport**:
   - Under **MCP Server Passport**, optionally enter a **Server name** hint.
   - Paste a **Tools JSON array** (or click **Load Sample Filesystem Tools** to test right away), and optionally include **Prompts JSON array** and **Resources JSON array**.
   - Click **Match Passport** to see the matched package name, PURL, confidence score, and any unmatched tools.

---

### 5. SBOM, Drift & OWASP Compliance

![OWASP MCP Top 10 Scorecard, SBOM explorer, and baseline drift](../assets/web-ui/sbom-owasp-compliance.png)

**SBOM, Drift & Baseline** turns scan output into an OWASP MCP Top 10 compliance view, searchable component inventory, and configuration drift detector.

**Step-by-step:**

1. **Review the OWASP MCP Top 10 Scorecard** — The top grid displays the overall compliance posture (`COMPLIANT`, `PARTIAL`, `NON_COMPLIANT`) alongside per-category scores and finding counts for `MCP01` through `MCP10`.
2. **Explore and export SBOM components** — Use **Search components…** to filter by package name or PURL, inspect version, type, and license columns, and click **Download CycloneDX 1.6** or **Download SPDX 2.3** to export the active run's SBOM.
3. **Manage Baseline & Inventory Drift**:
   - Click **Refresh Baseline** to list suppressed finding fingerprints and their reasons, and click **Unsuppress** on any row to re-enable it.
   - Paste a configs JSON array (or leave blank to snapshot the active scan), click **Save Inventory Snapshot** to store a baseline, and click **Diff Inventory** to inspect configuration drift.

---

### 6. Stream & MCP Server + `⌘K` Command Palette & Activity Drawer

The **Stream & MCP Server** tab and global header overlays tie live monitoring, IDE setup, and keyboard navigation together.

**In Stream & MCP Server:**

1. **Inspect the activity & stream timeline** — Type in **Filter activity…** to search live backend events alongside any indexed `.jsonl` or `mcp_stream.log` file you selected or dropped into the Posture Ribbon.
2. **Probe the local MCP server** — Under **MCP Server Status**, click **Refresh Status** to check whether `verity serve` is `RUNNING` or `OFFLINE`, view its URL, and inspect its health JSON.
3. **Register Verity in your IDE** — Under **IDE Registrations**, copy the pre-built `mcpServers` JSON snippet for **Claude Desktop**, **Cursor**, **VS Code**, **Windsurf**, or **Antigravity** using each card's **Copy** button.

**Global productivity shortcuts:**

- **`⌘K` Command Palette** — Press `⌘K` (macOS) / `Ctrl+K` (Linux/Windows) or click **`⌘K Actions`** in the header to filter and run commands with the keyboard (`↑`/`↓` + `Enter`, `Esc` or click outside to close): jump to **Scan Studio**, **Guards**, **Intel**, **SBOM**, or **Stream**; switch themes (**Theme: Dark**, **Theme: Light**, **Theme: System**); or run **Copy Session URL**.
- **Activity Drawer** — Click **`Activity`** in the header to open the live popover showing the latest 100 sanitized actions from the backend's 500-entry ring buffer (updated in real time over SSE, with a **Refresh** button to re-fetch).
- **Keyboard navigation** — Use `ArrowLeft`, `ArrowRight`, `Home`, and `End` to move between the six primary view tabs, and `/` in **Findings & Reports** to focus the search box.

---

## Exporting Reports & Offline SARIF Viewing

The Control Center supports both exporting findings from local scans and inspecting archived reports offline without any network upload:

- **Client-side `.sarif`, `.json`, and `.jsonl` loading** — Drag and drop an existing report onto **Drop .json / .sarif / .jsonl** in the Posture Ribbon (or click **Open File**) to parse and triage it directly in your browser. Loaded `.sarif` artifacts populate the **Findings & Reports** table, severity filters, and inspector views completely offline.
- **Indexing archived report folders at launch** — Pass one or more directories or files to `verity view` (for example, `verity view ./artifacts ~/.verity/reports --read-only`) to browse historical runs side by side in the run selector without allowing accidental baseline edits or new scans.
- **Exporting deliverables for teams and audits** — From **Findings & Reports**, use **Export ▾** to save **JSON**, **Markdown**, **HTML**, **CycloneDX 1.6**, or **SPDX 2.3** outputs. You can also export dedicated **CycloneDX 1.6** and **SPDX 2.3** SBOM files directly from the **SBOM, Drift & Baseline** tab.
- **Free vs. Pro report capabilities** — Viewing, filtering, and exporting single-repo **SARIF v2.1.0** reports work out of the box in `verity-redteam-core` (Free; uses the Pro exporter when installed). Running **Explain Finding**, fleet/multi-repo governance, `verity drift check --format sarif`, and signed multi-framework compliance bundles require **Verity Pro** (`verity-pro`).
- **Sharing views safely across tabs** — Because session authentication uses `#token=...` in the URL fragment, use **Copy Session URL** in the header (or `⌘K` → **Copy Session URL**) whenever you open a second browser tab against a running instance.

---

## Keyboard Shortcuts & Tips

| Shortcut | Scope | Action |
| :--- | :--- | :--- |
| `⌘K` / `Ctrl+K` | Global | Open the Command Palette (`↑`/`↓` + `Enter` to run, `Esc` to close) |
| `ArrowLeft` / `ArrowRight` | Tab bar | Move to the previous or next primary view tab |
| `Home` / `End` | Tab bar | Jump to the first or last primary view tab |
| `/` | Findings & Reports | Focus the **Search findings…** filter box |
| `Enter` / `Space` | Findings table | Open the focused finding in the right-hand inspector |
| `Enter` / `Cmd+Enter` | SQL Guard Workbench | Execute **Run Guard** for the current SQL statement |

**Practical workflow tips:**
- Use **Copy `# verity-ignore`** from the finding inspector when you want an inline code suppression rather than a workspace-level baseline entry.
- In **Scan Studio**, assemble flags visually first and click **Copy GitHub Action YAML** to keep CI gate thresholds (`--fail-on-findings`) aligned with local triage.

---

## Related Documentation

- [Local Web Control Center CLI & API Reference](../cli/web-viewer.md) — full command flags, exit codes, security model, and REST/SSE endpoint reference.
- [CLI Command Reference](../cli/reference.md) — `verity scan`, `verity test`, `verity view`, and `verity serve` commands.
- [MCP Server & IDEs](../mcp/server-and-ides.md) — configuring `verity serve` across supported editors and AI agents.
