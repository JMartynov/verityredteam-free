// Findings & Reports view.

import {
  getRun,
  runBaseline,
  requestExplain,
  downloadExport,
} from "../api.js";
import {
  el,
  clearNode,
  badge,
  btn,
  codeBlock,
  showToast,
  copyText,
} from "../dom.js";

const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

function sevVariant(sev) {
  const upper = String(sev || "").toUpperCase();
  if (upper === "CRITICAL") return "danger";
  if (upper === "HIGH") return "warn";
  if (upper === "MEDIUM") return "warn";
  return "info";
}

function sevRank(sev) {
  const upper = String(sev || "").toUpperCase();
  const rank = SEV_ORDER.indexOf(upper);
  return rank === -1 ? SEV_ORDER.length : rank;
}

function deriveScanner(f) {
  const explicit = f?.scanner || f?.tool || f?.source;
  if (explicit) return String(explicit);
  const rule = String(f?.rule_id || f?.id || "").toUpperCase();
  if (f?.advisory_id || f?.cve_id || rule.includes("VULN")) return "vuln";
  if (rule.startsWith("VERITY-AST-")) return "ast";
  if (rule.startsWith("VERITY-TAINT-")) return "taint";
  if (
    rule.includes("SECRET") ||
    rule.includes("PEM-PRIVATE-KEY") ||
    String(f?.category || "").toUpperCase() === "SECRET"
  ) {
    return "secret";
  }
  if (rule.includes("TYPOSQUAT")) return "typosquat";
  if (rule.includes("CONFLICT")) return "conflict";
  if (rule.startsWith("VERITY-STATIC-")) return "static";
  if (rule.startsWith("SEC-STATIC-")) return "config";
  return "";
}

function normalizeScan(detail) {
  const findings = detail?.findings || detail?.payload?.findings || [];
  return findings.map((f) => {
    const baseLoc =
      f?.file_path || f?.location || f?.file || f?.path || f?.target || "";
    const line = f?.line_number ?? f?.line;
    let loc = String(baseLoc || "");
    if (
      loc &&
      line !== undefined &&
      line !== null &&
      line !== "" &&
      line !== "-"
    ) {
      const suffix = `:${line}`;
      if (!loc.endsWith(suffix)) {
        loc = `${loc}${suffix}`;
      }
    }
    const cweRaw =
      f?.cwe_id ||
      (Array.isArray(f?.cwe_ids) ? f.cwe_ids.join(", ") : f?.cwe_ids) ||
      (Array.isArray(f?.cwe) ? f.cwe.join(", ") : f?.cwe) ||
      "";
    const cwe = String(cweRaw || f?.owasp_mcp_id || f?.owasp_category || "");
    return {
      severity: String(f?.severity || "INFO").toUpperCase(),
      ruleId: String(f?.rule_id || f?.id || ""),
      location: loc,
      scanner: String(deriveScanner(f) || ""),
      cwe,
      suppressed: Boolean(f?.suppressed || f?.suppression),
      raw: f,
    };
  });
}

function normalizeSarif(detail) {
  const runs = detail?.runs || detail?.payload?.runs || [];
  const rows = [];
  for (const run of runs) {
    const scanner = String(run?.tool?.driver?.name || "");
    for (const result of run?.results || []) {
      rows.push({
        severity: String(result?.level || "INFO").toUpperCase(),
        ruleId: String(result?.ruleId || ""),
        location: String(
          result?.locations?.[0]?.physicalLocation?.artifactLocation?.uri || ""
        ),
        scanner,
        cwe: String(
          result?.properties?.cwe || result?.properties?.cwe_id || ""
        ),
        suppressed: Boolean(
          result?.suppressions && result.suppressions.length
        ),
        raw: result,
      });
    }
  }
  return rows;
}

function readTestResults(detail) {
  return detail?.results || detail?.payload?.results || [];
}

function readRows(detail, kind) {
  if (kind === "sarif.v2.1.0") return normalizeSarif(detail);
  if (kind === "verity.test.v1") return [];
  return normalizeScan(detail);
}

function matchesFilter(row, store) {
  const text = String(store.filterText || "").toLowerCase();
  if (text) {
    const hay = `${row.ruleId} ${row.location} ${row.scanner}`.toLowerCase();
    if (!hay.includes(text)) return false;
  }
  const sev = store.severityFilter || "ALL";
  if (sev === "ALL") {
    // pass
  } else if (sev === "SUPPRESSED") {
    if (!row.suppressed) return false;
  } else if (String(row.severity).toUpperCase() !== sev) {
    return false;
  }
  const scannerFilter = document.getElementById("findings-scanner");
  const scannerValue = scannerFilter ? scannerFilter.value : "";
  if (scannerValue && row.scanner !== scannerValue) return false;
  const owaspFilter = document.getElementById("findings-owasp");
  const owaspValue = owaspFilter ? owaspFilter.value : "";
  if (owaspValue && !String(row.cwe).includes(owaspValue)) return false;
  return true;
}

function sortRows(rows, store) {
  const collator = new Intl.Collator();
  const dir = store.sortDir === "asc" ? 1 : -1;
  const key = store.sortKey || "severity";
  const sorted = [...rows];
  sorted.sort((a, b) => {
    if (key === "severity") {
      const diff = sevRank(a.severity) - sevRank(b.severity);
      if (diff !== 0) return diff * dir;
      return collator.compare(a.ruleId, b.ruleId);
    }
    const fieldMap = {
      ruleId: "ruleId",
      location: "location",
      scanner: "scanner",
      cwe: "cwe",
      status: "suppressed",
    };
    const field = fieldMap[key] || "ruleId";
    return (
      collator.compare(String(a[field] || ""), String(b[field] || "")) * dir
    );
  });
  return sorted;
}

function buildTable(rows, store) {
  const table = el("table");
  const caption = el(
    "caption",
    { id: "findings-caption" },
    `Findings (${rows.length}) — ${store.activeRunId || "-"}`
  );
  table.appendChild(caption);
  const thead = el("thead");
  const headRow = el("tr");
  const columns = [
    ["Severity", "severity"],
    ["Rule ID", "ruleId"],
    ["Location", "location"],
    ["Scanner", "scanner"],
    ["CWE", "cwe"],
    ["Status", "status"],
  ];
  for (const [label, key] of columns) {
    const th = el("th", { scope: "col" });
    const button = el(
      "button",
      { type: "button", class: "sort-btn", "data-sort": key },
      label
    );
    th.appendChild(button);
    if (store.sortKey === key) {
      th.setAttribute(
        "aria-sort",
        store.sortDir === "asc" ? "ascending" : "descending"
      );
    }
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);
  table.appendChild(thead);
  const tbody = el("tbody");
  rows.forEach((row, index) => {
    const rowTr = el(
      "tr",
      {
        "data-index": String(index),
        tabindex: "0",
        "aria-selected": "false",
      },
      el("td", null, row.severity),
      el(
        "td",
        null,
        el(
          "span",
          { class: "cell-truncate", title: row.ruleId },
          row.ruleId || "-"
        )
      ),
      el(
        "td",
        null,
        el(
          "span",
          { class: "cell-truncate", title: row.location },
          row.location || "-"
        )
      ),
      el("td", null, row.scanner || "-"),
      el(
        "td",
        null,
        el("span", { class: "cell-truncate", title: row.cwe }, row.cwe || "-")
      ),
      el(
        "td",
        null,
        row.suppressed ? badge("SUPPRESSED", "warn") : badge("ACTIVE", "ok")
      )
    );
    tbody.appendChild(rowTr);
  });
  table.appendChild(tbody);
  return table;
}

function renderTestCards(host, results) {
  clearNode(host);
  for (const r of results) {
    const status = String(r?.status || "PASS");
    const article = el(
      "article",
      { class: "test-card" },
      el(
        "header",
        null,
        el("strong", null, String(r?.name || "test")),
        badge(status, status === "PASS" ? "ok" : "danger")
      )
    );
    if (r?.vulnerable_breached !== undefined) {
      article.appendChild(
        el(
          "p",
          { class: "muted" },
          `vulnerable_breached=${r.vulnerable_breached} · secure_defended=${r.secure_defended}`
        )
      );
    }
    if (r?.evidence) {
      article.appendChild(codeBlock(String(r.evidence)));
    }
    if (r?.message) {
      article.appendChild(el("p", null, String(r.message)));
    }
    host.appendChild(article);
  }
}

async function refreshDetail(ctx) {
  if (!ctx.store.activeRunId) return;
  try {
    const detail = await getRun(ctx.store.activeRunId);
    ctx.store.activeRunDetail = detail;
    ctx.store.activeRunKind = detail?.kind || ctx.store.activeRunKind;
  } catch {
    // ignore
  }
}

function renderInspector(mainHost, inspectorHost, row, runId, ctx) {
  clearNode(inspectorHost);
  if (!row) {
    inspectorHost.appendChild(
      el("p", { class: "muted" }, "Select a finding to inspect.")
    );
    return;
  }
  inspectorHost.appendChild(
    el(
      "h2",
      null,
      row.ruleId || "Finding",
      " ",
      badge(row.severity || "INFO", sevVariant(row.severity))
    )
  );

  const tabButtons = ["Evidence", "Remediation", "Raw JSON"].map((label, index) =>
    el(
      "button",
      {
        type: "button",
        role: "tab",
        class: "tab-btn",
        "aria-selected": index === 0 ? "true" : "false",
      },
      label
    )
  );
  const tabBar = el(
    "div",
    { class: "tab-bar", focusgroup: "tablist nomemory", role: "tablist" },
    ...tabButtons
  );
  inspectorHost.appendChild(tabBar);

  const panels = [
    { key: "evidence", body: row.location || "No evidence available." },
    {
      key: "remediation",
      body: row.raw?.remediation || "No remediation available.",
    },
    { key: "raw", body: codeBlock(JSON.stringify(row.raw || {}, null, 2), "json") },
  ];

  const panelNodes = panels.map((panel, index) => {
    const body =
      panel.key === "raw" ? panel.body : el("p", null, String(panel.body));
    const node = el(
      "div",
      { "data-inspector-panel": panel.key },
      el("div", { class: "tab-panel-body" }, body)
    );
    if (index !== 0) {
      node.setAttribute("hidden", "until-found");
    }
    node.addEventListener("beforematch", () => {
      tabButtons.forEach((btnNode, btnIndex) => {
        btnNode.setAttribute(
          "aria-selected",
          btnIndex === index ? "true" : "false"
        );
      });
    });
    inspectorHost.appendChild(node);
    return node;
  });

  tabButtons.forEach((btnNode, btnIndex) => {
    btnNode.addEventListener("click", () => {
      panelNodes.forEach((panel, panelIndex) => {
        if (panelIndex === btnIndex) {
          panel.removeAttribute("hidden");
        } else {
          panel.setAttribute("hidden", "until-found");
        }
      });
      tabButtons.forEach((b, i) => {
        b.setAttribute("aria-selected", i === btnIndex ? "true" : "false");
      });
    });
  });

  const actions = el("div", { class: "inspector-actions" });
  const fingerprint = row.raw?.fingerprint || "";
  const suppressLabel = row.suppressed ? "Unsuppress" : "Suppress in Baseline";
  actions.appendChild(
    btn(suppressLabel, {
      class: "btn btn-secondary",
      "data-mutates": "true",
      onclick: async () => {
        if (!fingerprint) {
          showToast("Missing fingerprint", { kind: "warn" });
          return;
        }
        if (ctx.guardReadOnly()) return;
        try {
          await runBaseline({
            action: row.suppressed ? "unsuppress" : "suppress",
            fingerprint,
            reason: "Accepted risk",
          });
          await refreshDetail(ctx);
          render(mainHost, ctx);
        } catch (error) {
          showToast(error?.message || "Baseline failed", { kind: "danger" });
        }
      },
    })
  );
  actions.appendChild(
    btn("Copy # verity-ignore", {
      class: "btn btn-ghost",
      onclick: () => copyText(`# verity-ignore: ${row.ruleId}`),
    })
  );
  actions.appendChild(
    btn("Export ▾", {
      id: "export-flyout-toggle",
      class: "btn btn-secondary",
      popovertarget: "export-flyout",
    })
  );

  const exportFlyout = el("div", {
    id: "export-flyout",
    popover: "auto",
    class: "popover-panel",
  });
  const formats = [
    ["JSON", "json"],
    ["Markdown", "md"],
    ["HTML", "html"],
    ["CycloneDX 1.6", "cyclonedx"],
    ["SPDX 2.3", "spdx"],
    ["SARIF v2.1.0 [Pro]", "sarif"],
  ];
  for (const [label, fmt] of formats) {
    exportFlyout.appendChild(
      btn(label, {
        class: "btn btn-ghost",
        onclick: () => {
          if (!runId) {
            showToast("Select a run first", { kind: "warn" });
            return;
          }
          downloadExport(runId, fmt).catch((err) => {
            if (!err?.isProRequired) {
              showToast(err?.message || "Export failed", { kind: "danger" });
            }
          });
        },
      })
    );
  }

  actions.appendChild(
    btn("Explain Finding [Pro]", {
      class: "btn btn-secondary",
      onclick: () => {
        requestExplain({ run_id: runId, fingerprint }).catch((err) => {
          if (!err?.isProRequired) {
            showToast(err?.message || "Explain failed", { kind: "danger" });
          }
        });
      },
    })
  );

  inspectorHost.appendChild(actions);
  inspectorHost.appendChild(exportFlyout);
}

function selectRow(host, rows, index, ctx) {
  const tbody = host.querySelector("tbody");
  if (!tbody) return;
  for (const tr of tbody.querySelectorAll("tr[data-index]")) {
    tr.setAttribute(
      "aria-selected",
      Number(tr.dataset.index) === index ? "true" : "false"
    );
  }
  const inspector = host.querySelector("#findings-inspector");
  if (inspector && rows[index]) {
    renderInspector(host, inspector, rows[index], ctx.store.activeRunId, ctx);
  }
}

function populateScanners(detail, kind) {
  const scanner = document.getElementById("findings-scanner");
  if (!scanner) return;
  const currentValue = scanner.value;
  const options = new Set();
  for (const row of readRows(detail, kind)) {
    if (row.scanner) options.add(row.scanner);
  }
  clearNode(scanner);
  scanner.appendChild(el("option", { value: "" }, "All scanners"));
  for (const opt of [...options].sort()) {
    scanner.appendChild(el("option", { value: opt }, opt));
  }
  if (currentValue && options.has(currentValue)) {
    scanner.value = currentValue;
  }
}

function populateOwasp(detail, kind) {
  const owasp = document.getElementById("findings-owasp");
  if (!owasp) return;
  const currentValue = owasp.value;
  const options = new Set();
  for (const row of readRows(detail, kind)) {
    for (const piece of String(row.cwe || "").split(/,\s*/)) {
      const trimmed = piece.trim();
      if (trimmed) options.add(trimmed);
    }
  }
  clearNode(owasp);
  owasp.appendChild(el("option", { value: "" }, "All CWEs"));
  for (const opt of [...options].sort()) {
    owasp.appendChild(el("option", { value: opt }, opt));
  }
  if (currentValue && options.has(currentValue)) {
    owasp.value = currentValue;
  }
}

export async function mount(host, ctx) {
  clearNode(host);

  const search = el("input", {
    id: "findings-search",
    type: "search",
    placeholder: "Search findings…",
    "aria-label": "Search findings",
  });
  const scanner = el("select", {
    id: "findings-scanner",
    "aria-label": "Scanner filter",
  });
  const owasp = el("select", {
    id: "findings-owasp",
    "aria-label": "OWASP/CWE filter",
  });
  const toolbar = el(
    "div",
    { class: "findings-toolbar" },
    search,
    scanner,
    owasp
  );

  const tableWrapper = el("div", {
    id: "findings-table-wrapper",
    class: "table-wrapper",
    tabindex: "0",
    role: "region",
    "aria-labelledby": "findings-caption",
  });
  const inspector = el("aside", {
    id: "findings-inspector",
    class: "inspector",
  });
  const split = el(
    "div",
    { class: "split-layout" },
    el("div", null, tableWrapper),
    inspector
  );

  host.appendChild(toolbar);
  host.appendChild(split);

  search.addEventListener("input", () => {
    ctx.store.filterText = String(search.value || "");
    render(host, ctx);
  });
  scanner.addEventListener("change", () => render(host, ctx));
  owasp.addEventListener("change", () => render(host, ctx));

  host.addEventListener("keydown", (event) => {
    const tag = document.activeElement?.tagName?.toLowerCase();
    const isEditable =
      tag === "input" || tag === "textarea" || tag === "select";
    if (isEditable) return;
    if (event.isComposing || event.keyCode === 229) return;
    if (event.key === "/") {
      event.preventDefault();
      search.focus();
    }
  });

  host._unsub = ctx.subscribe(() => render(host, ctx));
}

export function render(host, ctx) {
  const detail = ctx.store.activeRunDetail;
  const kind = ctx.store.activeRunKind || detail?.kind || "";
  const tableWrapper = host.querySelector("#findings-table-wrapper");
  const inspector = host.querySelector("#findings-inspector");
  if (!tableWrapper || !inspector) {
    return;
  }

  if (!detail) {
    clearNode(tableWrapper);
    tableWrapper.appendChild(el("p", { class: "muted" }, "No run selected."));
    clearNode(inspector);
    return;
  }

  populateScanners(detail, kind);
  populateOwasp(detail, kind);

  if (kind === "verity.test.v1") {
    renderTestCards(tableWrapper, readTestResults(detail));
    clearNode(inspector);
    inspector.appendChild(
      el(
        "p",
        { class: "muted" },
        "Test results do not have a per-finding inspector."
      )
    );
    return;
  }

  const rows = readRows(detail, kind);
  const filtered = rows.filter((row) => matchesFilter(row, ctx.store));
  const sorted = sortRows(filtered, ctx.store);

  clearNode(tableWrapper);
  if (sorted.length === 0) {
    tableWrapper.appendChild(el("p", { class: "muted" }, "No findings match."));
    clearNode(inspector);
    return;
  }

  const table = buildTable(sorted, ctx.store);
  tableWrapper.appendChild(table);

  const tbody = table.querySelector("tbody");
  if (tbody) {
    for (const tr of tbody.querySelectorAll("tr[data-index]")) {
      ctx.reorder(tbody, tr, null);
    }
    tbody.addEventListener("click", (event) => {
      const target = event.target;
      if (!(target instanceof HTMLElement)) return;
      const tr = target.closest("tr[data-index]");
      if (!tr) return;
      selectRow(host, sorted, Number(tr.dataset.index), ctx);
    });
    tbody.addEventListener("keydown", (event) => {
      const target = event.target;
      if (!(target instanceof HTMLElement)) return;
      const tr = target.closest("tr[data-index]");
      if (!tr) return;
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectRow(host, sorted, Number(tr.dataset.index), ctx);
      }
    });
  }

  for (const thButton of table.querySelectorAll("th [data-sort]")) {
    thButton.addEventListener("click", () => {
      const key = thButton.dataset.sort || "severity";
      if (ctx.store.sortKey === key) {
        ctx.store.sortDir = ctx.store.sortDir === "asc" ? "desc" : "asc";
      } else {
        ctx.store.sortKey = key;
        ctx.store.sortDir = key === "severity" ? "desc" : "asc";
      }
      render(host, ctx);
    });
  }

  if (!inspector.querySelector("h2")) {
    renderInspector(host, inspector, sorted[0], ctx.store.activeRunId, ctx);
  }
}
