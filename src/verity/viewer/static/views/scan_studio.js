// Scan Studio view.

import { runScan } from "../api.js";
import { el, clearNode, codeBlock, btn, copyText, showToast } from "../dom.js";

const CLIENTS = [
  "claude_desktop",
  "claude_code",
  "cursor",
  "vscode",
  "windsurf",
  "zed",
  "goose",
  "junie",
  "antigravity",
  "openhands",
  "trae",
  "lmstudio",
  "librechat",
  "cline",
  "roo_code",
  "continue",
  "codex",
];

const SCANNERS = [
  "config",
  "vuln",
  "secret",
  "ast",
  "taint",
  "typosquat",
  "conflict",
];

function field(labelText, inputNode) {
  return el(
    "label",
    { class: "form-field" },
    el("span", null, labelText),
    inputNode
  );
}

function clientCheckbox(name) {
  const input = el("input", {
    id: `client-${name}`,
    type: "checkbox",
    "data-client-name": name,
  });
  return el("label", { class: "checkbox" }, input, ` ${name}`);
}

function scannerCheckbox(name) {
  const input = el("input", {
    id: `scanner-${name}`,
    type: "checkbox",
    "data-scanner-name": name,
  });
  return el("label", { class: "checkbox" }, input, ` ${name}`);
}

function collectPayload() {
  const path = document.getElementById("scan-path")?.value || ".";
  const configFile = document.getElementById("scan-config-file")?.value || "";
  const schemaFile = document.getElementById("scan-schema-file")?.value || "";
  const scanGlobal = Boolean(document.getElementById("scan-global")?.checked);
  const clients = CLIENTS.filter(
    (name) => document.getElementById(`client-${name}`)?.checked
  );
  const scanners = SCANNERS.filter(
    (name) => document.getElementById(`scanner-${name}`)?.checked
  );
  const typosquat = document.getElementById("scan-typosquat-threshold");
  const callAnalysis = Boolean(
    document.getElementById("scan-call-analysis")?.checked
  );
  const reachableOnly = Boolean(
    document.getElementById("scan-reachable-only")?.checked
  );
  const liveProbe = Boolean(document.getElementById("scan-live-probe")?.checked);
  const offline = Boolean(document.getElementById("scan-offline")?.checked);
  const compliance =
    document.getElementById("scan-compliance")?.value || "owasp-mcp-top-10";
  const failOn = document.getElementById("scan-fail-on-severity")?.value || "";
  const showSuppressed = Boolean(
    document.getElementById("scan-show-suppressed")?.checked
  );

  const payload = {
    path,
    config_file: configFile || undefined,
    schema_file: schemaFile || undefined,
    scan_global: scanGlobal || undefined,
    clients: clients.length ? clients : undefined,
    scanners: scanners.length ? scanners : undefined,
    typosquat_threshold: typosquat
      ? Number(typosquat.value) || undefined
      : undefined,
    call_analysis: callAnalysis || undefined,
    reachable_only: reachableOnly || undefined,
    live_probe: liveProbe || undefined,
    offline: offline || undefined,
    compliance,
    fail_on_severity: failOn || undefined,
    show_suppressed: showSuppressed || undefined,
  };
  for (const key of Object.keys(payload)) {
    if (payload[key] === undefined) {
      delete payload[key];
    }
  }
  return payload;
}

function buildCliText(payload) {
  const parts = ["verity", "scan", payload.path || "."];
  if (payload.config_file) parts.push("--config-file", payload.config_file);
  if (payload.schema_file) parts.push("--schema-file", payload.schema_file);
  if (payload.scan_global) parts.push("--scan-global");
  if (payload.offline) parts.push("--offline");
  if (payload.live_probe) parts.push("--live-probe");
  if (payload.compliance) parts.push("--compliance", payload.compliance);
  if (payload.fail_on_severity)
    parts.push("--fail-on-severity", payload.fail_on_severity);
  if (Array.isArray(payload.clients) && payload.clients.length)
    parts.push("--clients", payload.clients.join(","));
  if (Array.isArray(payload.scanners) && payload.scanners.length)
    parts.push("--scanners", payload.scanners.join(","));
  if (payload.typosquat_threshold)
    parts.push("--typosquat-threshold", String(payload.typosquat_threshold));
  if (payload.show_suppressed) parts.push("--show-suppressed");
  return parts.join(" ");
}

function buildGhaText(payload) {
  const path = payload.path || ".";
  const failOn = payload.fail_on_severity || "HIGH";
  return [
    "# .github/workflows/verity-scan.yml",
    "name: Verity Scan",
    "on:",
    "  push:",
    "    branches: [main]",
    "  pull_request:",
    "jobs:",
    "  verity:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "      - name: Run Verity scan",
    "        uses: verity-security/verity-scan@v1",
    "        with:",
    `          path: ${path}`,
    `          fail_on_severity: ${failOn}`,
    `          compliance: ${payload.compliance || "owasp-mcp-top-10"}`,
  ].join("\n");
}

function refreshPreviews() {
  const payload = collectPayload();
  const cliText = buildCliText(payload);
  const ghaText = buildGhaText(payload);
  const cliHost = document.getElementById("scan-cli-preview");
  const ghaHost = document.getElementById("scan-gha-preview");
  if (cliHost) {
    clearNode(cliHost);
    cliHost.appendChild(codeBlock(cliText, "bash"));
  }
  if (ghaHost) {
    clearNode(ghaHost);
    ghaHost.appendChild(codeBlock(ghaText, "yaml"));
  }
  return { payload, cliText, ghaText };
}

function runScanNow(ctx) {
  if (ctx.guardReadOnly()) return;
  const payload = collectPayload();
  ctx.setProgress(5, "Scanning…");
  runScan(payload)
    .then((result) => {
      ctx.setProgress(100, "Complete");
      ctx.refreshRuns();
      ctx.activate("findings");
      showToast(
        `Scan complete: ${result?.summary?.total_findings || 0} finding(s)`,
        { kind: "ok" }
      );
    })
    .catch((error) => {
      showToast(error?.message || "Scan failed", { kind: "danger" });
    })
    .finally(() => {
      setTimeout(() => ctx.setProgress(0, "Ready"), 800);
    });
}

function buildTargetFieldset() {
  const pathInput = el("input", { id: "scan-path", type: "text", value: "." });
  const configInput = el("input", { id: "scan-config-file", type: "text" });
  const schemaInput = el("input", { id: "scan-schema-file", type: "text" });
  const globalInput = el("input", { id: "scan-global", type: "checkbox" });
  return el(
    "fieldset",
    null,
    el("legend", null, "Target"),
    field("Path", pathInput),
    field("Config file", configInput),
    field("Schema file", schemaInput),
    el(
      "label",
      { class: "checkbox" },
      globalInput,
      " Scan global config directories"
    )
  );
}

function buildClientsFieldset() {
  return el(
    "fieldset",
    null,
    el("legend", null, "Clients"),
    el(
      "div",
      { class: "checkbox-grid" },
      ...CLIENTS.map((name) => clientCheckbox(name))
    ),
    el(
      "div",
      { class: "form-actions" },
      btn("Select All", {
        class: "btn btn-ghost",
        onclick: () => {
          for (const name of CLIENTS) {
            const input = document.getElementById(`client-${name}`);
            if (input) input.checked = true;
          }
          refreshPreviews();
        },
      }),
      btn("Clear", {
        class: "btn btn-ghost",
        onclick: () => {
          for (const name of CLIENTS) {
            const input = document.getElementById(`client-${name}`);
            if (input) input.checked = false;
          }
          refreshPreviews();
        },
      })
    )
  );
}

function buildScannersFieldset() {
  return el(
    "fieldset",
    null,
    el("legend", null, "Scanners"),
    el(
      "div",
      { class: "checkbox-grid" },
      ...SCANNERS.map((name) => scannerCheckbox(name))
    )
  );
}

function buildOptionsFieldset() {
  const typosquatInput = el("input", {
    id: "scan-typosquat-threshold",
    type: "number",
    min: "1",
    max: "3",
    value: "2",
  });
  const callAnalysis = el("input", {
    id: "scan-call-analysis",
    type: "checkbox",
  });
  const reachableOnly = el("input", {
    id: "scan-reachable-only",
    type: "checkbox",
  });
  const liveProbe = el("input", { id: "scan-live-probe", type: "checkbox" });
  const offline = el("input", { id: "scan-offline", type: "checkbox" });
  const complianceInput = el("input", {
    id: "scan-compliance",
    type: "text",
    value: "owasp-mcp-top-10",
  });
  const failOnSelect = el(
    "select",
    { id: "scan-fail-on-severity" },
    el("option", { value: "" }, "none"),
    el("option", { value: "LOW" }, "LOW"),
    el("option", { value: "MEDIUM" }, "MEDIUM"),
    el("option", { value: "HIGH" }, "HIGH"),
    el("option", { value: "CRITICAL" }, "CRITICAL")
  );
  const showSuppressed = el("input", {
    id: "scan-show-suppressed",
    type: "checkbox",
  });
  return el(
    "fieldset",
    null,
    el("legend", null, "Options"),
    el(
      "div",
      { class: "checkbox-grid" },
      el(
        "label",
        { class: "checkbox" },
        el("span", null, "Typosquat threshold "),
        typosquatInput
      ),
      el("label", { class: "checkbox" }, callAnalysis, " Call analysis"),
      el("label", { class: "checkbox" }, reachableOnly, " Reachable only"),
      el("label", { class: "checkbox" }, liveProbe, " Live probe"),
      el("label", { class: "checkbox" }, offline, " Offline"),
      el("label", { class: "checkbox" }, showSuppressed, " Show suppressed")
    ),
    field("Compliance standard", complianceInput),
    field("Fail-on severity", failOnSelect)
  );
}

function wireInputs(host) {
  for (const input of host.querySelectorAll("input, select, textarea")) {
    input.addEventListener("input", () => refreshPreviews());
    input.addEventListener("change", () => refreshPreviews());
  }
}

export async function mount(host, ctx) {
  clearNode(host);

  host.appendChild(buildTargetFieldset());
  host.appendChild(buildClientsFieldset());
  host.appendChild(buildScannersFieldset());
  host.appendChild(buildOptionsFieldset());

  const cliPreview = el("div", { id: "scan-cli-preview", class: "preview" });
  const ghaPreview = el("div", { id: "scan-gha-preview", class: "preview" });

  const previewArea = el(
    "div",
    { class: "previews" },
    el(
      "div",
      null,
      el("h3", null, "CLI command"),
      cliPreview,
      btn("Copy CLI", {
        class: "btn btn-ghost",
        onclick: () => copyText(buildCliText(collectPayload())),
      })
    ),
    el(
      "div",
      null,
      el("h3", null, "GitHub Action"),
      ghaPreview,
      btn("Copy GitHub Action YAML", {
        class: "btn btn-ghost",
        onclick: () => copyText(buildGhaText(collectPayload())),
      })
    )
  );
  host.appendChild(previewArea);

  host.appendChild(
    btn("Launch Scan Now", {
      id: "scan-run",
      class: "btn btn-primary",
      "data-mutates": "true",
      onclick: () => runScanNow(ctx),
    })
  );

  wireInputs(host);
  refreshPreviews();

  host._unsub = ctx.subscribe(() => render(host, ctx));
}

export function render(host, ctx) {
  void host;
  void ctx;
  if (!document.getElementById("scan-path")) {
    return;
  }
  refreshPreviews();
}
