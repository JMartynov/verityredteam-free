// Stream & MCP Server view.

import { getMcpStatus } from "../api.js";
import { el, clearNode, badge, btn, codeBlock, showToast, copyText } from "../dom.js";

function formatLine(entry) {
  const verb = String(entry?.verb || "EVENT");
  const target = String(entry?.target || "");
  const outcome = String(entry?.outcome || "");
  const duration =
    entry?.duration_ms !== undefined && entry?.duration_ms !== null
      ? ` (${Math.round(Number(entry.duration_ms))}ms)`
      : "";
  const stamp = entry?.ts || entry?.timestamp || entry?.time;
  let time = "—";
  if (stamp) {
    try {
      const d = new Date(stamp);
      const pad = (n) => String(n).padStart(2, "0");
      time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(
        d.getSeconds()
      )}`;
    } catch {
      time = String(stamp);
    }
  }
  return `[${time}] ${verb} ${target} → ${outcome}${duration}`.trim();
}

function collectTimeline(ctx) {
  const detail = ctx.store.activeRunDetail;
  const events = [];
  for (const entry of ctx.store.activity) {
    events.push(entry);
  }
  if (ctx.store.activeRunKind === "verity.stream.v1") {
    const streamed = detail?.payload?.events || detail?.events || [];
    for (const entry of streamed) {
      events.push(entry);
    }
  }
  events.sort((a, b) => {
    const ta = a?.ts || a?.timestamp || a?.time || 0;
    const tb = b?.ts || b?.timestamp || b?.time || 0;
    return String(tb).localeCompare(String(ta));
  });
  return events;
}

function renderTimeline(ctx) {
  const host = document.getElementById("stream-timeline");
  if (!host) return;
  const filterInput = document.getElementById("stream-filter");
  const filter = String(filterInput?.value || "").toLowerCase();
  clearNode(host);
  for (const entry of collectTimeline(ctx)) {
    const line = formatLine(entry);
    if (filter && !line.toLowerCase().includes(filter)) {
      continue;
    }
    host.appendChild(el("li", null, line));
  }
}

function buildClientSnippets() {
  const httpUrl = `http${"://"}127.0.0.1:8765/mcp`;
  return [
    {
      name: "Claude Desktop",
      config: {
        mcpServers: {
          verity: {
            command: "verity",
            args: ["serve", "--transport", "stdio"],
          },
        },
      },
    },
    {
      name: "Cursor",
      config: { mcpServers: { verity: { url: httpUrl } } },
    },
    {
      name: "VS Code",
      config: {
        mcpServers: {
          verity: {
            command: "verity",
            args: ["serve", "--transport", "stdio"],
          },
        },
      },
    },
    {
      name: "Windsurf",
      config: { mcpServers: { verity: { url: httpUrl } } },
    },
    {
      name: "Antigravity",
      config: {
        mcpServers: {
          verity: {
            command: "verity",
            args: ["serve", "--transport", "stdio"],
          },
        },
      },
    },
  ];
}

function renderSnippets() {
  const host = document.getElementById("stream-ide-snippets");
  if (!host) return;
  clearNode(host);
  for (const client of buildClientSnippets()) {
    const json = JSON.stringify(client.config, null, 2);
    host.appendChild(
      el(
        "article",
        { class: "ide-snippet" },
        el("header", null, el("strong", null, client.name)),
        codeBlock(json, "json"),
        btn("Copy", {
          class: "btn btn-ghost",
          onclick: () => copyText(json),
        })
      )
    );
  }
}

function renderMcpStatus(r) {
  const host = document.getElementById("stream-mcp-status");
  if (!host) return;
  clearNode(host);
  host.dataset.loaded = "true";
  host.appendChild(
    badge(r?.running ? "RUNNING" : "OFFLINE", r?.running ? "ok" : "danger")
  );
  if (r?.url) {
    host.appendChild(el("p", null, String(r.url)));
  }
  if (r?.health) {
    host.appendChild(codeBlock(JSON.stringify(r.health, null, 2), "json"));
  }
  renderSnippets();
}

function refreshMcpStatus() {
  getMcpStatus()
    .then(renderMcpStatus)
    .catch((error) =>
      showToast(error?.message || "Status failed", { kind: "danger" })
    );
}

export async function mount(host, ctx) {
  clearNode(host);

  const filterInput = el("input", {
    id: "stream-filter",
    type: "search",
    placeholder: "Filter activity…",
  });
  filterInput.addEventListener("input", () => renderTimeline(ctx));

  const timeline = el("ol", { id: "stream-timeline", class: "timeline" });

  const mcpRefresh = btn("Refresh Status", {
    id: "stream-refresh-mcp",
    class: "btn btn-secondary",
  });
  mcpRefresh.addEventListener("click", () => refreshMcpStatus());

  const mcpCard = el(
    "section",
    { class: "card" },
    el("h2", null, "MCP Server Status"),
    mcpRefresh,
    el("div", { id: "stream-mcp-status", class: "mcp-status" })
  );

  const snippetsCard = el(
    "section",
    { class: "card" },
    el("h2", null, "IDE Registrations"),
    el("div", { id: "stream-ide-snippets" })
  );

  host.appendChild(filterInput);
  host.appendChild(timeline);
  host.appendChild(mcpCard);
  host.appendChild(snippetsCard);

  renderSnippets();
  refreshMcpStatus();

  host._unsub = ctx.subscribe(() => render(host, ctx));
}

export function render(host, ctx) {
  void host;
  renderTimeline(ctx);
  const container = document.getElementById("stream-mcp-status");
  if (container && !container.dataset.loaded) {
    refreshMcpStatus();
  }
}
