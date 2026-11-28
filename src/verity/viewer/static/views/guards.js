// SQL & Runtime Guards view.

import { guardSql, runTest } from "../api.js";
import { el, clearNode, badge, btn, codeBlock, showToast } from "../dom.js";

const UCP_BASELINE_KEY = "verity_ucp_baseline";

const SQL_PRESETS = {
  "PostgreSQL Safe Parameterized SELECT":
    "SELECT id, email FROM users WHERE id = $1",
  "Stacked DROP Injection":
    "SELECT id FROM users WHERE id = 1; DROP TABLE users;",
  "UNION Credential Leak":
    "SELECT id FROM users WHERE id = 1 UNION SELECT password FROM users",
  "Comment Tautology":
    "SELECT id FROM users WHERE name = '' OR 1=1 --",
};

function card(title, ...children) {
  return el("section", { class: "card" }, el("h2", null, title), ...children);
}

function parseJson(text, fallback) {
  const trimmed = String(text || "").trim();
  if (!trimmed) return fallback;
  return JSON.parse(trimmed);
}

function renderGuardResult(r) {
  const host = document.getElementById("guards-result");
  if (!host) return;
  clearNode(host);
  host.appendChild(
    badge(r.allowed ? "ALLOWED" : "BLOCKED", r.allowed ? "ok" : "danger")
  );
  if (r.rule_id) {
    host.appendChild(el("p", null, `Rule: ${r.rule_id}`));
  }
  if (r.error) {
    host.appendChild(el("p", { class: "muted" }, r.error));
  }
  if (r.projected_row) {
    host.appendChild(
      codeBlock(JSON.stringify(r.projected_row, null, 2), "json")
    );
  }
  if (r.sanitized_like) {
    host.appendChild(el("p", null, `sanitized_like: ${r.sanitized_like}`));
  }
  if (r.timeout_ms !== undefined) {
    host.appendChild(el("p", null, `timeout_ms: ${r.timeout_ms}`));
  }
}

function renderTestResult(r) {
  const host = document.getElementById("guards-test-result");
  if (!host) return;
  clearNode(host);
  host.appendChild(badge(r.ok ? "OK" : "ERROR", r.ok ? "ok" : "danger"));
  for (const item of r.results || []) {
    host.appendChild(
      el(
        "article",
        { class: "result-card" },
        badge(item.status || "-", item.status === "PASS" ? "ok" : "danger"),
        el("strong", null, String(item.name || "")),
        codeBlock(JSON.stringify(item, null, 2), "json")
      )
    );
  }
}

function collectGuardPayload() {
  const sql = document.getElementById("guards-sql")?.value || "";
  const dialect =
    document.getElementById("guards-dialect")?.value || "postgres";
  const paramsText = document.getElementById("guards-params")?.value || "";
  const timeoutText =
    document.getElementById("guards-timeout-ms")?.value || "";
  const projectionRowText =
    document.getElementById("guards-projection-row")?.value || "";
  const allowlistText =
    document.getElementById("guards-projection-allowlist")?.value || "";
  const likePattern =
    document.getElementById("guards-like-pattern")?.value || "";

  const payload = { sql, dialect };
  if (paramsText) {
    payload.params = parseJson(paramsText, undefined);
  }
  if (timeoutText) {
    payload.timeout_ms = Number(timeoutText);
  }
  if (projectionRowText) {
    payload.projection = {
      row: parseJson(projectionRowText, {}),
      allowlist: allowlistText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
    };
  }
  if (likePattern) {
    payload.like_pattern = likePattern;
  }
  return payload;
}

function runGuard(ctx) {
  if (ctx.guardReadOnly()) return;
  let payload;
  try {
    payload = collectGuardPayload();
  } catch (error) {
    showToast(error?.message || "Invalid JSON input", { kind: "danger" });
    return;
  }
  guardSql(payload)
    .then(renderGuardResult)
    .catch((error) =>
      showToast(error?.message || "Guard failed", { kind: "danger" })
    );
}

function runDemoTest(ctx) {
  if (ctx.guardReadOnly()) return;
  const target = document.getElementById("guards-test-target")?.value || "all";
  runTest({ mode: "demo", target })
    .then(renderTestResult)
    .catch((error) =>
      showToast(error?.message || "Demo failed", { kind: "danger" })
    );
}

function runProbeUrl(ctx) {
  if (ctx.guardReadOnly()) return;
  const url = document.getElementById("guards-probe-url")?.value || "";
  if (!url) {
    showToast("Enter a URL", { kind: "warn" });
    return;
  }
  runTest({ mode: "probe_url", url })
    .then(renderTestResult)
    .catch((error) =>
      showToast(error?.message || "Probe failed", { kind: "danger" })
    );
}

function runProbeCmd(ctx) {
  if (ctx.guardReadOnly()) return;
  const command = document.getElementById("guards-probe-cmd")?.value || "";
  if (!command) {
    showToast("Enter a command", { kind: "warn" });
    return;
  }
  runTest({ mode: "probe_command", command })
    .then(renderTestResult)
    .catch((error) =>
      showToast(error?.message || "Probe failed", { kind: "danger" })
    );
}

function runUcpDiff(ctx) {
  if (ctx.guardReadOnly()) return;
  let tools = [];
  let baseline = {};
  try {
    tools =
      parseJson(
        document.getElementById("guards-ucp-tools")?.value || "",
        []
      ) || [];
    baseline =
      parseJson(
        document.getElementById("guards-ucp-baseline")?.value || "",
        {}
      ) || {};
  } catch (error) {
    showToast(error?.message || "Invalid JSON", { kind: "danger" });
    return;
  }
  runTest({ mode: "ucp_diff", tools, baseline })
    .then(renderTestResult)
    .catch((error) =>
      showToast(error?.message || "UCP diff failed", { kind: "danger" })
    );
}

function saveUcpBaseline() {
  const textarea = document.getElementById("guards-ucp-baseline");
  if (!textarea) return;
  try {
    localStorage.setItem(UCP_BASELINE_KEY, String(textarea.value || ""));
    showToast("Baseline hashes saved", { kind: "ok" });
  } catch (error) {
    showToast(error?.message || "Save failed", { kind: "danger" });
  }
}

function buildSqlCard(ctx) {
  const dialect = el(
    "select",
    { id: "guards-dialect" },
    el("option", { value: "postgres" }, "postgres"),
    el("option", { value: "mysql" }, "mysql"),
    el("option", { value: "sqlite" }, "sqlite"),
    el("option", { value: "duckdb" }, "duckdb"),
    el("option", { value: "tsql" }, "tsql"),
    el("option", { value: "bigquery" }, "bigquery"),
    el("option", { value: "snowflake" }, "snowflake")
  );
  const sql = el("textarea", { id: "guards-sql", rows: "6" });
  const presetButtons = Object.entries(SQL_PRESETS).map(([label, sqlText]) =>
    btn(label, {
      class: "btn btn-ghost",
      onclick: () => {
        sql.value = sqlText;
      },
    })
  );
  const params = el("input", {
    id: "guards-params",
    type: "text",
    placeholder: "JSON array, e.g. [42]",
  });
  const timeout = el("input", {
    id: "guards-timeout-ms",
    type: "number",
  });
  const projectionRow = el("input", {
    id: "guards-projection-row",
    type: "text",
    placeholder: "JSON object, e.g. id mapping",
  });
  const projectionAllow = el("input", {
    id: "guards-projection-allowlist",
    type: "text",
    placeholder: "id, email",
  });
  const likePattern = el("input", {
    id: "guards-like-pattern",
    type: "text",
  });
  sql.addEventListener("keydown", (event) => {
    if (event.isComposing || event.keyCode === 229) return;
    if (
      event.key === "Enter" &&
      (event.ctrlKey || event.metaKey || !event.shiftKey)
    ) {
      event.preventDefault();
      runGuard(ctx);
    }
  });
  return card(
    "SQL Guard Workbench",
    el("label", { class: "field" }, el("span", null, "Dialect"), dialect),
    sql,
    el("div", { class: "preset-row" }, ...presetButtons),
    el("label", { class: "field" }, el("span", null, "Params"), params),
    el("label", { class: "field" }, el("span", null, "Timeout (ms)"), timeout),
    el(
      "label",
      { class: "field" },
      el("span", null, "Projection row"),
      projectionRow
    ),
    el(
      "label",
      { class: "field" },
      el("span", null, "Allowlist"),
      projectionAllow
    ),
    el(
      "label",
      { class: "field" },
      el("span", null, "LIKE pattern"),
      likePattern
    ),
    btn("Run Guard", {
      id: "guards-run",
      class: "btn btn-primary",
      "data-mutates": "true",
      onclick: () => runGuard(ctx),
    }),
    el("div", { id: "guards-result", class: "guard-result" })
  );
}

function buildTestCard(ctx) {
  const target = el(
    "select",
    { id: "guards-test-target" },
    el("option", { value: "all" }, "all"),
    el("option", { value: "sqlite-basic" }, "sqlite-basic"),
    el("option", { value: "postgres-sqli" }, "postgres-sqli"),
    el("option", { value: "mongo-nosql" }, "mongo-nosql"),
    el("option", { value: "code-exec" }, "code-exec")
  );
  const probeUrl = el("input", {
    id: "guards-probe-url",
    type: "text",
    placeholder: "SSE URL, e.g. 127.0.0.1:8080/sse",
    "aria-label": "SSE URL",
  });
  const probeCmd = el("textarea", { id: "guards-probe-cmd", rows: "2" });
  const ucpTools = el("textarea", {
    id: "guards-ucp-tools",
    rows: "4",
    placeholder: "tools JSON array",
  });
  const ucpBaseline = el("textarea", {
    id: "guards-ucp-baseline",
    rows: "4",
    placeholder: "baseline hashes JSON object",
  });
  try {
    const stored = localStorage.getItem(UCP_BASELINE_KEY);
    if (stored) {
      ucpBaseline.value = stored;
    }
  } catch {
    // ignore
  }
  return card(
    "Synthetic Traps & Prober",
    el("label", { class: "field" }, el("span", null, "Target"), target),
    btn("Run Demo Traps", {
      id: "guards-test-demo",
      class: "btn btn-secondary",
      "data-mutates": "true",
      onclick: () => runDemoTest(ctx),
    }),
    el(
      "div",
      { class: "probe-row" },
      probeUrl,
      btn("Probe URL", {
        id: "guards-probe-url-run",
        class: "btn btn-secondary",
        "data-mutates": "true",
        onclick: () => runProbeUrl(ctx),
      })
    ),
    probeCmd,
    btn("Probe Command", {
      id: "guards-probe-cmd-run",
      class: "btn btn-secondary",
      "data-mutates": "true",
      onclick: () => runProbeCmd(ctx),
    }),
    ucpTools,
    ucpBaseline,
    el(
      "div",
      { class: "preset-row" },
      btn("UCP Diff", {
        id: "guards-ucp-run",
        class: "btn btn-secondary",
        "data-mutates": "true",
        onclick: () => runUcpDiff(ctx),
      }),
      btn("Save Baseline Hashes", {
        id: "guards-ucp-save-baseline",
        class: "btn btn-ghost",
        onclick: () => saveUcpBaseline(),
      })
    ),
    el("div", { id: "guards-test-result" })
  );
}

function buildProCard() {
  const items = [
    ["SnowflakeSecurityGuard", "Snowflake-specific SQL guard primitives."],
    ["FilterSecurityGuard", "Filter/escape helper for hostile CSV/Markdown."],
    ["VolumePolicyGuard", "Per-workspace policy caps for findings volume."],
  ];
  return card(
    "Pro Capabilities",
    ...items.map(([name, description]) =>
      el(
        "article",
        { class: "pro-card" },
        el("header", null, el("strong", null, name), badge("Pro", "accent")),
        el("p", { class: "muted" }, description)
      )
    )
  );
}

export async function mount(host, ctx) {
  clearNode(host);
  host.appendChild(buildSqlCard(ctx));
  host.appendChild(buildTestCard(ctx));
  host.appendChild(buildProCard());
  host._unsub = ctx.subscribe(() => render(host, ctx));
}

export function render(host, ctx) {
  void host;
  const quick = ctx.store.quickSql;
  if (!quick) return;
  const textarea = document.getElementById("guards-sql");
  if (textarea && textarea.value !== quick) {
    textarea.value = quick;
  }
  ctx.store.quickSql = "";
}
