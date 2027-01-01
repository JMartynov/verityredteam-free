// SBOM, Drift & Baseline view.

import { runBaseline, downloadExport } from "../api.js";
import {
  el,
  clearNode,
  badge,
  btn,
  codeBlock,
  showToast,
} from "../dom.js";

const MCP_LABELS = {
  MCP01: "Token Mismanagement & Secret Exposure",
  MCP02: "Privilege Escalation via Scope Creep",
  MCP03: "Tool Poisoning",
  MCP04: "Software Supply Chain Attacks & Dependency Tampering",
  MCP05: "Command Injection & Execution",
  MCP06: "Intent Flow Subversion",
  MCP07: "Insufficient Authentication & Authorization",
  MCP08: "Lack of Audit and Telemetry",
  MCP09: "Shadow MCP Servers",
  MCP10: "Context Injection & Over-Sharing",
};

function tierFor(score) {
  if (score === undefined || score === null) {
    return { label: "—", variant: "info" };
  }
  if (score >= 0.9) return { label: "COMPLIANT", variant: "ok" };
  if (score >= 0.5) return { label: "PARTIAL", variant: "warn" };
  return { label: "NON_COMPLIANT", variant: "danger" };
}

function renderScorecard(detail) {
  const host = document.getElementById("sbom-scorecard");
  if (!host) return;
  clearNode(host);
  const compliance = detail?.compliance || detail?.payload?.compliance;
  if (!compliance || typeof compliance !== "object") {
    host.appendChild(
      el("p", { class: "muted" }, "No compliance data on the selected run.")
    );
    return;
  }
  const categories =
    compliance.categories && typeof compliance.categories === "object"
      ? compliance.categories
      : compliance;
  if (compliance.score !== undefined && compliance.score !== null) {
    const raw = Number(compliance.score);
    const normalized = raw > 1 ? raw / 100 : raw;
    const tier = tierFor(normalized);
    const header = el(
      "header",
      { class: "scorecard-header" },
      el("strong", null, String(compliance.standard || "Compliance")),
      badge(tier.label, tier.variant)
    );
    header.appendChild(
      el("p", { class: "muted" }, `Score: ${Math.round(normalized * 100)}%`)
    );
    if (compliance.findings_count !== undefined) {
      header.appendChild(
        el("p", { class: "muted" }, `Findings: ${compliance.findings_count}`)
      );
    }
    host.appendChild(header);
  }
  for (const key of Object.keys(MCP_LABELS)) {
    const entry = categories[key] || categories[key.toLowerCase()] || {};
    const findingCount = entry?.finding_count ?? entry?.count;
    let normalized;
    if (entry?.score !== undefined && entry?.score !== null) {
      const raw = Number(entry.score);
      normalized = raw > 1 ? raw / 100 : raw;
    } else if (
      entry?.severity_counts &&
      typeof entry.severity_counts === "object"
    ) {
      const sc = entry.severity_counts;
      const deduction =
        (Number(sc.CRITICAL) || 0) * 20 +
        (Number(sc.HIGH) || 0) * 15 +
        (Number(sc.MEDIUM) || 0) * 5 +
        (Number(sc.LOW) || 0) * 1;
      normalized = Math.max(0, 100 - deduction) / 100;
    } else if (findingCount !== undefined && findingCount !== null) {
      normalized = Number(findingCount) === 0 ? 1 : 0;
    }
    const tier = tierFor(normalized);
    const cell = el(
      "article",
      { class: "scorecard-cell" },
      el(
        "header",
        null,
        el("code", null, key),
        el("span", null, entry?.name || MCP_LABELS[key])
      ),
      badge(tier.label, tier.variant)
    );
    if (normalized !== undefined) {
      cell.appendChild(
        el("p", { class: "muted" }, `Score: ${Math.round(normalized * 100)}%`)
      );
    }
    if (findingCount !== undefined && findingCount !== null) {
      cell.appendChild(
        el("p", { class: "muted" }, `Findings: ${findingCount}`)
      );
    }
    host.appendChild(cell);
  }
}

function extractComponents(detail) {
  if (!detail) return [];
  const components = detail.components || detail.payload?.components || [];
  const packages = detail.packages || detail.payload?.packages || [];
  const source = components.length ? components : packages;
  return source.map((component) => ({
    name: String(component?.name || ""),
    version: String(component?.version || ""),
    type: String(component?.type || component?.primaryPackagePurpose || ""),
    purl: String(
      component?.purl ||
        component?.externalRefs?.[0]?.referenceLocator ||
        ""
    ),
    license: String(
      component?.license ||
        component?.licenseConcluded ||
        component?.licenses?.[0]?.license?.id ||
        ""
    ),
  }));
}

function renderComponents(detail) {
  const tableWrap = document.getElementById("sbom-table-wrap");
  if (!tableWrap) return;
  const searchInput = document.getElementById("sbom-search");
  const filter = String(searchInput?.value || "").toLowerCase();
  const rows = extractComponents(detail).filter((row) => {
    if (!filter) return true;
    return (
      row.name.toLowerCase().includes(filter) ||
      row.purl.toLowerCase().includes(filter)
    );
  });
  clearNode(tableWrap);
  const table = el("table");
  table.appendChild(el("caption", null, `Components (${rows.length})`));
  const thead = el(
    "thead",
    null,
    el(
      "tr",
      null,
      el("th", { scope: "col" }, "Name"),
      el("th", { scope: "col" }, "Version"),
      el("th", { scope: "col" }, "Type"),
      el("th", { scope: "col" }, "License"),
      el("th", { scope: "col" }, "PURL")
    )
  );
  table.appendChild(thead);
  const tbody = el("tbody");
  for (const row of rows) {
    tbody.appendChild(
      el(
        "tr",
        null,
        el("td", null, row.name || "-"),
        el("td", null, row.version || "-"),
        el("td", null, row.type || "-"),
        el("td", null, row.license || "-"),
        el(
          "td",
          null,
          el("span", { class: "cell-truncate", title: row.purl }, row.purl || "-")
        )
      )
    );
  }
  table.appendChild(tbody);
  tableWrap.appendChild(table);
}

function renderBaselineTable(entries) {
  const host = document.getElementById("sbom-baseline-table");
  if (!host) return;
  clearNode(host);
  const rows = Object.entries(entries || {});
  if (rows.length === 0) {
    host.appendChild(
      el("p", { class: "muted" }, "No suppressed fingerprints.")
    );
    return;
  }
  const table = el("table");
  table.appendChild(el("caption", null, `Baseline (${rows.length})`));
  const thead = el(
    "thead",
    null,
    el(
      "tr",
      null,
      el("th", { scope: "col" }, "Fingerprint"),
      el("th", { scope: "col" }, "Reason"),
      el("th", { scope: "col" }, "Actions")
    )
  );
  table.appendChild(thead);
  const tbody = el("tbody");
  for (const [fingerprint, entry] of rows) {
    tbody.appendChild(
      el(
        "tr",
        null,
        el("td", null, el("code", null, fingerprint)),
        el("td", null, String(entry?.reason || "")),
        el(
          "td",
          null,
          btn("Unsuppress", {
            class: "btn btn-ghost",
            "data-mutates": "true",
            onclick: () => {
              runBaseline({ action: "unsuppress", fingerprint })
                .then(() => runBaseline({ action: "status" }))
                .then((result) => renderBaselineTable(result.entries || {}))
                .catch((error) =>
                  showToast(error?.message || "Unsuppress failed", {
                    kind: "danger",
                  })
                );
            },
          })
        )
      )
    );
  }
  table.appendChild(tbody);
  host.appendChild(table);
}

function renderInventoryDiff(drift) {
  const host = document.getElementById("sbom-inventory-result");
  if (!host) return;
  clearNode(host);
  host.appendChild(codeBlock(JSON.stringify(drift || {}, null, 2), "json"));
}

function parseConfigs() {
  const textarea = document.getElementById("sbom-inventory-configs");
  const text = String(textarea?.value || "").trim();
  if (!text) return [];
  return JSON.parse(text);
}

function wireButtons(ctx) {
  const refreshBaseline = document.getElementById("sbom-baseline-refresh");
  if (refreshBaseline) {
    refreshBaseline.addEventListener("click", () => {
      runBaseline({ action: "status" })
        .then((result) => renderBaselineTable(result.entries || {}))
        .catch((error) =>
          showToast(error?.message || "Baseline fetch failed", {
            kind: "danger",
          })
        );
    });
  }

  const cyclonedx = document.getElementById("sbom-export-cyclonedx");
  if (cyclonedx) {
    cyclonedx.addEventListener("click", () => {
      const runId = ctx.store.activeRunId;
      if (!runId) {
        showToast("Select a run first", { kind: "warn" });
        return;
      }
      downloadExport(runId, "cyclonedx").catch((error) => {
        if (!error?.isProRequired) {
          showToast(error?.message || "Export failed", { kind: "danger" });
        }
      });
    });
  }

  const spdx = document.getElementById("sbom-export-spdx");
  if (spdx) {
    spdx.addEventListener("click", () => {
      const runId = ctx.store.activeRunId;
      if (!runId) {
        showToast("Select a run first", { kind: "warn" });
        return;
      }
      downloadExport(runId, "spdx").catch((error) => {
        if (!error?.isProRequired) {
          showToast(error?.message || "Export failed", { kind: "danger" });
        }
      });
    });
  }

  const save = document.getElementById("sbom-inventory-save");
  if (save) {
    save.addEventListener("click", () => {
      if (ctx.guardReadOnly()) return;
      let configs;
      try {
        configs = parseConfigs();
      } catch (error) {
        showToast(error?.message || "Invalid JSON", { kind: "danger" });
        return;
      }
      runBaseline({ action: "save_inventory", configs })
        .then((result) => {
          showToast(`Snapshot saved: ${result.path || ""}`, { kind: "ok" });
        })
        .catch((error) =>
          showToast(error?.message || "Save failed", { kind: "danger" })
        );
    });
  }

  const diff = document.getElementById("sbom-inventory-diff");
  if (diff) {
    diff.addEventListener("click", () => {
      if (ctx.guardReadOnly()) return;
      let configs;
      try {
        configs = parseConfigs();
      } catch (error) {
        showToast(error?.message || "Invalid JSON", { kind: "danger" });
        return;
      }
      runBaseline({ action: "diff_inventory", configs })
        .then((result) => renderInventoryDiff(result.drift))
        .catch((error) =>
          showToast(error?.message || "Diff failed", { kind: "danger" })
        );
    });
  }
}

export async function mount(host, ctx) {
  clearNode(host);

  const scorecardSection = el(
    "section",
    { id: "sbom-scorecard-wrap", "aria-label": "OWASP MCP Top 10" },
    el("div", { id: "sbom-scorecard", class: "scorecard" })
  );

  const searchInput = el("input", {
    id: "sbom-search",
    type: "search",
    placeholder: "Search components…",
  });
  searchInput.addEventListener("input", () => render(host, ctx));

  const explorerSection = el(
    "section",
    { id: "sbom-explorer-wrap", "aria-label": "SBOM Components" },
    searchInput,
    btn("Download CycloneDX 1.6", {
      id: "sbom-export-cyclonedx",
      class: "btn btn-secondary",
    }),
    btn("Download SPDX 2.3", {
      id: "sbom-export-spdx",
      class: "btn btn-secondary",
    }),
    el("div", { id: "sbom-table-wrap", class: "table-wrapper", tabindex: "0" })
  );

  const baselineSection = el(
    "section",
    { class: "card" },
    el("h2", null, "Baseline & Inventory Drift"),
    btn("Refresh Baseline", {
      id: "sbom-baseline-refresh",
      class: "btn btn-secondary",
    }),
    el("div", { id: "sbom-baseline-table", class: "table-wrapper" }),
    el("textarea", {
      id: "sbom-inventory-configs",
      rows: "4",
      placeholder: "configs JSON array (optional; defaults to active scan)",
    }),
    el(
      "div",
      { class: "preset-row" },
      btn("Save Inventory Snapshot", {
        id: "sbom-inventory-save",
        class: "btn btn-secondary",
        "data-mutates": "true",
      }),
      btn("Diff Inventory", {
        id: "sbom-inventory-diff",
        class: "btn btn-secondary",
        "data-mutates": "true",
      })
    ),
    el("div", { id: "sbom-inventory-result" })
  );

  host.appendChild(scorecardSection);
  host.appendChild(explorerSection);
  host.appendChild(baselineSection);

  wireButtons(ctx);

  host._unsub = ctx.subscribe(() => render(host, ctx));
}

export function render(host, ctx) {
  void host;
  const detail = ctx.store.activeRunDetail;
  renderScorecard(detail);
  renderComponents(detail);
}
