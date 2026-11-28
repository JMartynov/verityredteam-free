// Passports & CVEs view.

import { runLookup } from "../api.js";
import { el, clearNode, badge, btn, codeBlock, showToast } from "../dom.js";

const CHIPS = [
  {
    label: "mcp-remote",
    mode: "vuln",
    field: "identifier",
    value: "mcp-remote",
  },
  {
    label: "CVE-2025-49596",
    mode: "vuln",
    field: "identifier",
    value: "CVE-2025-49596",
  },
  { label: "CWE-78", mode: "search", field: "by-cwe", value: "CWE-78" },
];

const SAMPLE_TOOLS = [
  { name: "read_file", description: "Read a file" },
  { name: "list_directory", description: "List a directory" },
  { name: "search_files", description: "Search files for a string" },
];

let currentMode = "vuln";

function sevVariant(sev) {
  const upper = String(sev || "").toUpperCase();
  if (upper === "CRITICAL") return "danger";
  if (upper === "HIGH") return "warn";
  if (upper === "MEDIUM") return "warn";
  return "info";
}

function setMode(mode) {
  currentMode = mode;
  for (const button of document.querySelectorAll("[data-lookup-mode]")) {
    button.setAttribute(
      "aria-pressed",
      button.dataset.lookupMode === mode ? "true" : "false"
    );
  }
}

function renderLookupResultCard(item) {
  const card = el("article", { class: "lookup-card" });
  const severity = item?.max_severity || item?.severity || "UNKNOWN";
  card.appendChild(badge(severity, sevVariant(severity)));
  if (item?.id) {
    card.appendChild(el("strong", null, String(item.id)));
  }
  if (item?.max_cvss_score !== undefined && item?.max_cvss_score !== null) {
    card.appendChild(el("p", { class: "muted" }, `CVSS: ${item.max_cvss_score}`));
  }
  if (item?.upgrade_advice) {
    card.appendChild(el("p", null, String(item.upgrade_advice)));
  }
  const vulns = item?.vulnerabilities;
  if (Array.isArray(vulns) && vulns.length > 0) {
    card.appendChild(codeBlock(JSON.stringify(vulns, null, 2), "json"));
  }
  return card;
}

function renderSearchRow(item) {
  const li = el("li", { class: "search-row" });
  li.appendChild(
    el("strong", null, String(item?.vulnerability_id || item?.id || ""))
  );
  if (item?.package_name) {
    li.appendChild(el("span", { class: "muted" }, ` ${item.package_name}`));
  }
  li.appendChild(badge(`×${item?.vulnerability_count || 1}`, "info"));
  if (item?.sample_summary) {
    li.appendChild(el("p", { class: "muted" }, String(item.sample_summary)));
  }
  const cwes = Array.isArray(item?.cwe_ids) ? item.cwe_ids.join(", ") : "";
  if (cwes) {
    li.appendChild(el("p", { class: "muted" }, `CWE: ${cwes}`));
  }
  const tools = Array.isArray(item?.vulnerable_tools)
    ? item.vulnerable_tools.join(", ")
    : "";
  if (tools) {
    li.appendChild(el("p", { class: "muted" }, `Tools: ${tools}`));
  }
  return li;
}

function renderLookupResponse(r) {
  const host = document.getElementById("intel-lookup-result");
  if (!host) return;
  clearNode(host);
  if (!r.ok) {
    host.appendChild(el("p", { class: "muted" }, r.error || "Lookup failed"));
    return;
  }
  const items = r.results || [];
  if (items.length === 0) {
    host.appendChild(el("p", { class: "muted" }, "No results."));
    return;
  }
  const looksLikeResult = items.some(
    (item) => item && (item.vulnerabilities || item.max_severity)
  );
  if (looksLikeResult) {
    for (const item of items) {
      host.appendChild(renderLookupResultCard(item));
    }
  } else {
    const list = el("ul");
    for (const item of items) {
      list.appendChild(renderSearchRow(item));
    }
    host.appendChild(list);
  }
}

function runLookupNow(ctx) {
  if (ctx.guardReadOnly()) return;
  const identifier = document.getElementById("intel-identifier")?.value || "";
  const version = document.getElementById("intel-version")?.value || "";
  const query = document.getElementById("intel-query")?.value || "";
  const byTool = document.getElementById("intel-by-tool")?.value || "";
  const byCwe = document.getElementById("intel-by-cwe")?.value || "";
  const limit = document.getElementById("intel-limit")?.value || "50";

  let payload;
  if (currentMode === "search") {
    payload = {
      mode: "vuln",
      query,
      by_tool: byTool || undefined,
      by_cwe: byCwe || undefined,
      limit: Number(limit) || 50,
    };
  } else {
    payload = {
      mode: "vuln",
      identifier: identifier || undefined,
      version: version || undefined,
    };
  }
  for (const key of Object.keys(payload)) {
    if (payload[key] === undefined) {
      delete payload[key];
    }
  }
  runLookup(payload)
    .then(renderLookupResponse)
    .catch((error) =>
      showToast(error?.message || "Lookup failed", { kind: "danger" })
    );
}

function runPassport(ctx) {
  if (ctx.guardReadOnly()) return;
  const serverName =
    document.getElementById("passport-server-name")?.value || "";
  const toolsText = document.getElementById("passport-tools")?.value || "";
  const promptsText = document.getElementById("passport-prompts")?.value || "";
  const resourcesText =
    document.getElementById("passport-resources")?.value || "";
  let tools = [];
  let prompts = [];
  let resources = [];
  try {
    if (toolsText.trim()) tools = JSON.parse(toolsText);
    if (promptsText.trim()) prompts = JSON.parse(promptsText);
    if (resourcesText.trim()) resources = JSON.parse(resourcesText);
  } catch (error) {
    showToast(error?.message || "Invalid JSON", { kind: "danger" });
    return;
  }
  runLookup({
    mode: "fingerprint",
    tools,
    prompts,
    resources,
    server_name_hint: serverName || undefined,
  })
    .then((r) => {
      const host = document.getElementById("passport-result");
      if (!host) return;
      clearNode(host);
      if (!r.ok) {
        host.appendChild(el("p", { class: "muted" }, r.error || "Failed"));
        return;
      }
      const match = r.match;
      if (!match) {
        host.appendChild(el("p", { class: "muted" }, "No passport matched."));
        return;
      }
      const card = el("article", { class: "passport-card" });
      card.appendChild(badge(match.package_name || "matched", "accent"));
      if (match.purl) {
        card.appendChild(el("p", null, String(match.purl)));
      }
      const confidence = match.confidence;
      if (confidence !== undefined && confidence !== null) {
        const value =
          typeof confidence === "number" ? confidence.toFixed(2) : confidence;
        card.appendChild(el("p", null, `Confidence: ${value}`));
      }
      if (
        Array.isArray(match.unmatched_tools) &&
        match.unmatched_tools.length > 0
      ) {
        card.appendChild(
          el(
            "p",
            { class: "muted" },
            `Unmatched: ${match.unmatched_tools.join(", ")}`
          )
        );
      }
      host.appendChild(card);
    })
    .catch((error) =>
      showToast(error?.message || "Passport match failed", { kind: "danger" })
    );
}

function buildChips(ctx) {
  return el(
    "div",
    { class: "chip-row" },
    ...CHIPS.map((chip) =>
      btn(chip.label, {
        class: "btn btn-ghost chip",
        onclick: () => {
          if (chip.field === "identifier") {
            setMode("vuln");
            const input = document.getElementById("intel-identifier");
            if (input) input.value = chip.value;
          } else if (chip.field === "by-cwe") {
            setMode("search");
            const input = document.getElementById("intel-by-cwe");
            if (input) input.value = chip.value;
          }
          runLookupNow(ctx);
        },
      })
    )
  );
}

export async function mount(host, ctx) {
  clearNode(host);

  const vulnButton = el(
    "button",
    {
      type: "button",
      "data-lookup-mode": "vuln",
      "aria-pressed": "true",
    },
    "By identifier"
  );
  const searchButton = el(
    "button",
    {
      type: "button",
      "data-lookup-mode": "search",
      "aria-pressed": "false",
    },
    "Search index"
  );
  vulnButton.addEventListener("click", () => setMode("vuln"));
  searchButton.addEventListener("click", () => setMode("search"));

  const identifier = el("input", {
    id: "intel-identifier",
    type: "text",
    placeholder: "Package, CVE, or GHSA ID",
  });
  const version = el("input", { id: "intel-version", type: "text" });
  const query = el("input", { id: "intel-query", type: "text" });
  const byTool = el("input", { id: "intel-by-tool", type: "text" });
  const byCwe = el("input", { id: "intel-by-cwe", type: "text" });
  const limit = el("input", {
    id: "intel-limit",
    type: "number",
    value: "50",
  });

  const lookupCard = el(
    "section",
    { class: "card" },
    el("h2", null, "OSV Lookup"),
    el("div", { class: "preset-row" }, vulnButton, searchButton),
    buildChips(ctx),
    el("label", { class: "field" }, el("span", null, "Identifier"), identifier),
    el("label", { class: "field" }, el("span", null, "Version"), version),
    el("label", { class: "field" }, el("span", null, "Query"), query),
    el("label", { class: "field" }, el("span", null, "By tool"), byTool),
    el("label", { class: "field" }, el("span", null, "By CWE"), byCwe),
    el("label", { class: "field" }, el("span", null, "Limit"), limit),
    btn("Lookup", {
      id: "intel-lookup-run",
      class: "btn btn-primary",
      "data-mutates": "true",
      onclick: () => runLookupNow(ctx),
    }),
    el("div", { id: "intel-lookup-result", class: "result-list" })
  );

  const passportName = el("input", {
    id: "passport-server-name",
    type: "text",
    placeholder: "Server name hint (optional)",
  });
  const passportTools = el("textarea", {
    id: "passport-tools",
    rows: "4",
    placeholder: "Tools JSON array",
  });
  const passportPrompts = el("textarea", {
    id: "passport-prompts",
    rows: "2",
    placeholder: "Prompts JSON array (optional)",
  });
  const passportResources = el("textarea", {
    id: "passport-resources",
    rows: "2",
    placeholder: "Resources JSON array (optional)",
  });

  const passportCard = el(
    "section",
    { class: "card" },
    el("h2", null, "MCP Server Passport"),
    el(
      "label",
      { class: "field" },
      el("span", null, "Server name"),
      passportName
    ),
    passportTools,
    passportPrompts,
    passportResources,
    el(
      "div",
      { class: "preset-row" },
      btn("Load Sample Filesystem Tools", {
        class: "btn btn-ghost",
        onclick: () => {
          passportTools.value = JSON.stringify(SAMPLE_TOOLS, null, 2);
        },
      }),
      btn("Match Passport", {
        id: "passport-run",
        class: "btn btn-primary",
        "data-mutates": "true",
        onclick: () => runPassport(ctx),
      })
    ),
    el("div", { id: "passport-result", class: "result-list" })
  );

  host.appendChild(lookupCard);
  host.appendChild(passportCard);

  host._unsub = ctx.subscribe(() => render(host, ctx));
}

export function render(host, ctx) {
  void host;
  const cve = ctx.store.quickCve;
  if (!cve) return;
  const input = document.getElementById("intel-identifier");
  if (!input) return;
  if (input.value !== cve) {
    input.value = cve;
    setMode("vuln");
    ctx.store.quickCve = "";
    runLookupNow(ctx);
  } else {
    ctx.store.quickCve = "";
  }
}
