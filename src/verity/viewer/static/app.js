// Verity View — control center module (tabs, theme, SSE, palette, drop zone).

import {
  getHealth,
  listRuns,
  getRun,
  listTabs,
  listActivity,
  subscribeEvents,
  setOnProRequired,
  getSessionUrl,
  runScan,
  runTest,
  PRO_FEATURE_REQUIRED,
} from "./api.js";
import {
  el,
  clearNode,
  setText,
  badge,
  btn,
  showToast,
  announceStatus,
  copyText,
} from "./dom.js";

export const TABS = [
  "findings",
  "scan-studio",
  "guards",
  "intel",
  "sbom",
  "stream",
];

const VIEW_MODULES = {
  findings: () => import("./views/findings.js"),
  "scan-studio": () => import("./views/scan_studio.js"),
  guards: () => import("./views/guards.js"),
  intel: () => import("./views/intel.js"),
  sbom: () => import("./views/sbom_drift.js"),
  stream: () => import("./views/stream.js"),
};

const THEMES = ["system", "dark", "light"];
const THEME_KEY = "verity_theme";

const loadedModules = new Map();

export { PRO_FEATURE_REQUIRED };

export const store = {
  runs: [],
  activeRunId: null,
  activeRunDetail: null,
  activeRunKind: null,
  severityFilter: "ALL",
  filterText: "",
  sortKey: "severity",
  sortDir: "desc",
  quickSql: "",
  quickCve: "",
  activity: [],
  offlineRuns: [],
  tabs: [],
  health: null,
};

const listeners = new Set();

function notify() {
  for (const fn of [...listeners]) {
    try {
      fn(store);
    } catch {
      // A misbehaving listener must not break others.
    }
  }
}

export function subscribe(fn) {
  if (typeof fn !== "function") {
    return () => {};
  }
  listeners.add(fn);
  try {
    fn(store);
  } catch {
    // ignore immediate failures
  }
  return () => {
    listeners.delete(fn);
  };
}

function setStatus(text) {
  const node = document.getElementById("status");
  if (node) {
    node.textContent = text;
  }
}

export function reorder(parent, node, ref) {
  if (Object.hasOwn(Element.prototype, "moveBefore")) {
    parent.moveBefore(node, ref);
  } else if (ref) {
    parent.insertBefore(node, ref);
  } else {
    parent.appendChild(node);
  }
}

export function guardReadOnly() {
  if (document.body.classList.contains("readonly")) {
    showToast("Read-only mode — actions disabled", { kind: "warn" });
    return true;
  }
  return false;
}

export function openProDialog(error) {
  const dialog = document.getElementById("pro-dialog");
  if (!dialog) {
    showToast(error?.message || "This action requires Verity Pro.", {
      kind: "warn",
    });
    return;
  }
  const message = document.getElementById("pro-dialog-message");
  if (message) {
    setText(message, error?.message || "This action requires Verity Pro.");
  }
  if (typeof dialog.showModal === "function") {
    try {
      dialog.showModal();
    } catch {
      // Already open
    }
  }
  const close = document.getElementById("pro-dialog-close");
  if (close && !close._wired) {
    close._wired = true;
    close.addEventListener("click", () => dialog.close());
  }
  if (close) {
    close.focus();
  }
}

setOnProRequired((error) => openProDialog(error));

function setProgress(pct, label) {
  const wrapper = document.getElementById("live-progress");
  const bar = document.getElementById("progress-bar");
  const text = document.getElementById("progress-label");
  if (!wrapper || !bar || !text) {
    return;
  }
  const value = Number(pct) || 0;
  if (value <= 0) {
    wrapper.hidden = true;
    bar.value = 0;
    text.textContent = label || "Ready";
    return;
  }
  wrapper.hidden = false;
  bar.value = Math.min(100, Math.max(0, value));
  text.textContent = label || `${value}%`;
}

function renderRunSelect() {
  const select = document.getElementById("run-select");
  if (!select) {
    return;
  }
  clearNode(select);
  const runs = [...store.runs, ...store.offlineRuns];
  for (const run of runs) {
    const id = String(run.id || "");
    const label = `${run.kind || "run"} · ${run.title || id}`;
    select.appendChild(el("option", { value: id }, label));
  }
  if (store.activeRunId) {
    select.value = String(store.activeRunId);
  }
}

export function selectRun(runId) {
  store.activeRunId = runId;
  notify();
  try {
    history.replaceState(
      null,
      "",
      `?tab=findings&run=${encodeURIComponent(runId)}`
    );
  } catch {
    // ignore
  }
  getRun(runId)
    .then((detail) => {
      store.activeRunDetail = detail;
      store.activeRunKind = detail?.kind || detail?.payload?.kind || null;
      notify();
    })
    .catch(() => {
      store.activeRunDetail = null;
      store.activeRunKind = null;
      notify();
    });
}

export function refreshRuns() {
  listRuns()
    .then((payload) => {
      store.runs = Array.isArray(payload?.runs) ? payload.runs : [];
      renderRunSelect();
      if (!store.activeRunId && store.runs[0]) {
        selectRun(store.runs[0].id);
      }
      notify();
    })
    .catch(() => {
      // ignore
    });
}

export function setSeverityFilter(sev) {
  store.severityFilter = String(sev || "ALL").toUpperCase();
  notify();
  for (const button of document.querySelectorAll("#severity-pills button")) {
    const active = button.dataset.severity === store.severityFilter;
    button.setAttribute("aria-pressed", active ? "true" : "false");
  }
  updateCiGateBadge();
}

function findPluginTab(tabId) {
  if (!tabId) {
    return null;
  }
  const id = String(tabId);
  for (const entry of store.tabs || []) {
    if (typeof entry === "string") {
      if (entry === id) {
        return { name: entry };
      }
    } else if (entry && typeof entry === "object") {
      if (entry.name === id || entry.id === id) {
        return entry;
      }
    }
  }
  return null;
}

function resolveTabId(tabId) {
  if (TABS.includes(tabId)) {
    return tabId;
  }
  const pluginTab = findPluginTab(tabId);
  if (pluginTab) {
    return pluginTab.name || pluginTab.id || tabId;
  }
  return "findings";
}

function ensurePluginPanel(name, pluginTab) {
  const main = document.getElementById("main-content");
  if (!main || !name) {
    return null;
  }
  let host = document.getElementById(name);
  if (!host) {
    host = el("section", {
      id: name,
      class: "view-panel",
      "data-tab-panel": name,
      hidden: true,
    });
    main.appendChild(host);
  }
  return host;
}

function renderPluginContent(tabId, host, pluginTab) {
  clearNode(host);
  const tab = pluginTab || findPluginTab(tabId) || {};
  const title = tab.label || tab.name || tab.id || tabId;
  host.appendChild(el("h2", null, String(title)));
  if (tab.description) {
    host.appendChild(el("p", { class: "muted" }, String(tab.description)));
  }
  if (tab.metadata !== undefined && tab.metadata !== null) {
    host.appendChild(el("h3", null, "Metadata"));
    const metadataText =
      typeof tab.metadata === "string"
        ? tab.metadata
        : JSON.stringify(tab.metadata, null, 2);
    host.appendChild(el("pre", { class: "code-block" }, metadataText));
  }
  const detail = store.activeRunDetail;
  if (detail) {
    host.appendChild(el("h3", null, "Run Artifact"));
    const payload =
      detail.payload && typeof detail.payload === "object"
        ? detail.payload
        : detail;
    host.appendChild(
      el("pre", { class: "code-block" }, JSON.stringify(payload, null, 2))
    );
  }
}

function mountPluginView(tabId, host, pluginTab) {
  renderPluginContent(tabId, host, pluginTab);
  if (!host._unsub) {
    host._unsub = subscribe(() =>
      renderPluginContent(tabId, host, findPluginTab(tabId) || pluginTab)
    );
  }
}

async function mountView(tabId, host) {
  clearNode(host);
  const pluginTab = findPluginTab(tabId);
  if (!VIEW_MODULES[tabId] && pluginTab) {
    mountPluginView(tabId, host, pluginTab);
    return;
  }
  try {
    let mod = loadedModules.get(tabId);
    if (!mod) {
      mod = await VIEW_MODULES[tabId]();
      loadedModules.set(tabId, mod);
    }
    if (!mod) {
      host.appendChild(
        el("p", { class: "muted" }, `${tabId} view is not available.`)
      );
      return;
    }
    if (typeof mod.mount === "function") {
      await mod.mount(host, ctx);
    }
    if (!host._unsub && typeof mod.render === "function") {
      mod.render(host, ctx);
      host._unsub = subscribe(() => mod.render(host, ctx));
    }
  } catch {
    host.appendChild(
      el("p", { class: "muted" }, `${tabId} view is not available yet.`)
    );
  }
}

export function activate(tabId) {
  const target = resolveTabId(tabId);
  const pluginTab = findPluginTab(target);
  if (pluginTab) {
    ensurePluginPanel(target, pluginTab);
  }
  for (const panel of document.querySelectorAll("[data-tab-panel]")) {
    panel.hidden = panel.dataset.tabPanel !== target;
  }
  for (const button of document.querySelectorAll("[data-tab]")) {
    const active = button.dataset.tab === target;
    button.setAttribute("aria-selected", active ? "true" : "false");
    button.setAttribute("tabindex", active ? "0" : "-1");
  }
  const host = document.getElementById(target);
  if (host) {
    if (host._unsub) {
      try {
        host._unsub();
      } catch {
        // ignore
      }
      host._unsub = null;
    }
    mountView(target, host);
  }
  try {
    history.replaceState(null, "", `?tab=${target}`);
  } catch {
    // ignore
  }
  setStatus(`Viewing ${target}`);
  announceStatus(`Viewing ${target}`);
}

function applyTab(tabId) {
  const target = resolveTabId(tabId);
  const pluginTab = findPluginTab(target);
  if (pluginTab) {
    ensurePluginPanel(target, pluginTab);
  }
  activate(target);
}

// ------------------------------------------------------------------ theme

function readTheme() {
  let stored = "system";
  try {
    stored = localStorage.getItem(THEME_KEY) || "system";
  } catch {
    stored = "system";
  }
  return THEMES.includes(stored) ? stored : "system";
}

function applyTheme(choice) {
  const selected = THEMES.includes(choice) ? choice : "system";
  if (selected === "dark" || selected === "light") {
    document.documentElement.dataset.theme = selected;
  } else {
    delete document.documentElement.dataset.theme;
  }
  try {
    localStorage.setItem(THEME_KEY, selected);
  } catch {
    // Persistence is best-effort.
  }
  for (const button of document.querySelectorAll("[data-theme-choice]")) {
    const active = button.dataset.themeChoice === selected;
    button.setAttribute("aria-pressed", active ? "true" : "false");
  }
}

function wireThemeButtons() {
  for (const button of document.querySelectorAll("[data-theme-choice]")) {
    button.addEventListener("click", () => {
      applyTheme(button.dataset.themeChoice);
      announceStatus(`Theme: ${button.dataset.themeChoice}`);
    });
  }
}

// ------------------------------------------------------- progressive UI polyfills

function installFocusgroupPolyfill() {
  if (Object.hasOwn(HTMLElement.prototype, "focusGroup")) {
    return;
  }
  const group = document.getElementById("primary-tabs");
  if (!group) {
    return;
  }
  group.setAttribute("role", "tablist");
  const tabs = Array.from(group.querySelectorAll(".tab-btn"));
  for (const tab of tabs) {
    tab.setAttribute("role", "tab");
    tab.setAttribute(
      "tabindex",
      tab.getAttribute("aria-selected") === "true" ? "0" : "-1"
    );
  }
  group.addEventListener("keydown", (event) => {
    if (!["ArrowRight", "ArrowLeft", "Home", "End"].includes(event.key)) {
      return;
    }
    const current = tabs.findIndex(
      (tab) => tab.getAttribute("aria-selected") === "true"
    );
    let next = current;
    if (event.key === "ArrowRight") {
      next = current < 0 ? 0 : (current + 1) % tabs.length;
    } else if (event.key === "ArrowLeft") {
      next = current <= 0 ? tabs.length - 1 : current - 1;
    } else if (event.key === "Home") {
      next = 0;
    } else if (event.key === "End") {
      next = tabs.length - 1;
    }
    event.preventDefault();
    const targetTab = tabs[next];
    if (targetTab) {
      applyTab(targetTab.dataset.tab);
      targetTab.focus();
    }
  });
}

function installClosedbyFallback() {
  if ("closedBy" in HTMLDialogElement.prototype) {
    return;
  }
  let start = null;
  document.addEventListener("pointerdown", (event) => {
    start = { x: event.clientX, y: event.clientY, target: event.target };
  });
  document.addEventListener("pointerup", (event) => {
    if (!start) {
      return;
    }
    const dialog = start.target?.closest?.("dialog");
    start = null;
    if (!dialog || !dialog.open) {
      return;
    }
    const rect = dialog.getBoundingClientRect();
    const inside =
      event.clientX >= rect.left &&
      event.clientX <= rect.right &&
      event.clientY >= rect.top &&
      event.clientY <= rect.bottom;
    if (!inside) {
      dialog.close();
    }
  });
  for (const dialog of document.querySelectorAll("dialog")) {
    dialog.addEventListener("close", () => {
      dialog.returnValue = "";
    });
  }
}

// ---------------------------------------------------------------- read-only

function applyReadOnly(readOnly) {
  const flag = Boolean(readOnly);
  document.body.classList.toggle("readonly", flag);
  for (const node of document.querySelectorAll("[data-mutates]")) {
    if (flag) {
      node.setAttribute("aria-disabled", "true");
    } else {
      node.removeAttribute("aria-disabled");
    }
  }
}

// ----------------------------------------------------------- command palette

const COMMANDS = [
  {
    id: "tab-scan-studio",
    label: "Scan Studio",
    run: () => applyTab("scan-studio"),
  },
  { id: "tab-guards", label: "Guards", run: () => applyTab("guards") },
  { id: "tab-intel", label: "Intel", run: () => applyTab("intel") },
  { id: "tab-sbom", label: "SBOM", run: () => applyTab("sbom") },
  { id: "tab-stream", label: "Stream", run: () => applyTab("stream") },
  {
    id: "theme-dark",
    label: "Theme: Dark",
    run: () => applyTheme("dark"),
  },
  {
    id: "theme-light",
    label: "Theme: Light",
    run: () => applyTheme("light"),
  },
  {
    id: "theme-system",
    label: "Theme: System",
    run: () => applyTheme("system"),
  },
  {
    id: "copy-url",
    label: "Copy Session URL",
    run: () => {
      copyText(getSessionUrl());
    },
  },
];

function wireCommandPalette() {
  const dialog = document.getElementById("command-palette");
  const input = document.getElementById("command-palette-input");
  const list = document.getElementById("command-palette-list");
  const openButton = document.getElementById("command-palette-open");
  const closeButton = document.getElementById("command-palette-close");
  if (!dialog || !input || !list) {
    return;
  }

  let visible = COMMANDS.slice();
  let selected = 0;

  function render() {
    clearNode(list);
    visible.forEach((command, index) => {
      const item = el(
        "li",
        {
          role: "option",
          "aria-selected": index === selected ? "true" : "false",
          onclick: () => {
            selected = index;
            runSelection();
          },
        },
        command.label
      );
      list.appendChild(item);
    });
  }

  function runSelection() {
    const command = visible[selected];
    if (!command) {
      return;
    }
    dialog.close();
    command.run();
  }

  function openPalette() {
    input.value = "";
    visible = COMMANDS.slice();
    selected = 0;
    render();
    if (typeof dialog.showModal === "function") {
      try {
        dialog.showModal();
      } catch {
        // ignore re-show
      }
    }
    input.focus();
  }

  input.addEventListener("input", () => {
    const term = String(input.value || "").trim().toLowerCase();
    visible = COMMANDS.filter((command) =>
      command.label.toLowerCase().includes(term)
    );
    selected = 0;
    render();
  });

  input.addEventListener("keydown", (event) => {
    if (event.isComposing || event.keyCode === 229) {
      return;
    }
    if (event.key === "Enter") {
      event.preventDefault();
      runSelection();
    } else if (event.key === "Escape") {
      event.preventDefault();
      dialog.close();
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      selected = Math.min(selected + 1, Math.max(visible.length - 1, 0));
      render();
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      selected = Math.max(selected - 1, 0);
      render();
    }
  });

  if (openButton && typeof dialog.showModal !== "function") {
    openButton.addEventListener("click", openPalette);
  }
  if (closeButton) {
    closeButton.addEventListener("click", () => dialog.close());
  }

  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      openPalette();
    }
  });
}

// ------------------------------------------------------------- offline files

export function addOfflineRun(runMeta, detail) {
  const meta = { ...runMeta };
  if (!meta.id) {
    meta.id = `offline-${Date.now()}`;
  }
  store.offlineRuns.push(meta);
  store.activeRunId = meta.id;
  store.activeRunDetail = detail;
  store.activeRunKind = detail?.kind || runMeta.kind || null;
  renderRunSelect();
  notify();
}

async function handleOfflineFile(file) {
  const name = String(file && file.name ? file.name : "");
  const lower = name.toLowerCase();
  try {
    const text = await file.text();
    if (lower.endsWith(".sarif")) {
      const parsed = JSON.parse(text);
      addOfflineRun(
        { id: `offline-sarif-${Date.now()}`, kind: "sarif.v2.1.0", title: name },
        { kind: "sarif.v2.1.0", ...parsed }
      );
      applyTab("findings");
      return;
    }
    if (lower.endsWith(".jsonl") || lower.endsWith(".log")) {
      const events = String(text)
        .split(/\r?\n/)
        .filter((line) => line.trim().length > 0)
        .map((line) => {
          try {
            return JSON.parse(line);
          } catch {
            return { verb: "LOG", outcome: line };
          }
        });
      addOfflineRun(
        {
          id: `offline-stream-${Date.now()}`,
          kind: "verity.stream.v1",
          title: name,
        },
        { kind: "verity.stream.v1", events }
      );
      applyTab("stream");
      return;
    }
    if (lower.endsWith(".json")) {
      const parsed = JSON.parse(text);
      const kind = String(parsed?.kind || "");
      if (
        kind === "verity.scan.v1" ||
        kind === "verity.test.v1" ||
        kind === "verity.sbom.v1" ||
        kind === "sarif.v2.1.0" ||
        Array.isArray(parsed?.runs)
      ) {
        const detected =
          kind ||
          (Array.isArray(parsed?.runs) ? "sarif.v2.1.0" : "verity.scan.v1");
        addOfflineRun(
          { id: `offline-json-${Date.now()}`, kind: detected, title: name },
          { ...parsed, kind: detected }
        );
        if (detected === "verity.sbom.v1") {
          applyTab("sbom");
        } else {
          applyTab("findings");
        }
        return;
      }
      showToast("Unrecognized JSON shape", { kind: "warn" });
      return;
    }
    showToast("Unsupported file type", { kind: "warn" });
  } catch (error) {
    const message = error && error.message ? error.message : String(error);
    showToast(`Preview failed: ${message}`, { kind: "danger" });
  }
}

function wireDropZone() {
  const zone = document.getElementById("drop-zone");
  const input = document.getElementById("drop-zone-input");
  if (!zone || !input) {
    return;
  }

  const setActive = (active) => {
    zone.classList.toggle("drop-zone--active", Boolean(active));
  };

  zone.addEventListener("dragover", (event) => {
    event.preventDefault();
    setActive(true);
  });
  zone.addEventListener("dragleave", () => setActive(false));
  zone.addEventListener("dragend", () => setActive(false));
  zone.addEventListener("drop", (event) => {
    event.preventDefault();
    setActive(false);
    const files = event.dataTransfer ? event.dataTransfer.files : null;
    const file = files && files.length > 0 ? files[0] : null;
    if (file) {
      handleOfflineFile(file);
    }
  });
  zone.addEventListener("click", () => input.click());
  zone.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      input.click();
    }
  });
  input.addEventListener("change", () => {
    const file = input.files && input.files.length > 0 ? input.files[0] : null;
    if (file) {
      handleOfflineFile(file);
    }
  });
}

// --------------------------------------------------------- activity feed

export function loadActivity() {
  listActivity({ limit: 200 })
    .then((payload) => {
      store.activity = Array.isArray(payload?.events) ? payload.events : [];
      renderActivityFeed();
      notify();
    })
    .catch(() => {
      // ignore
    });
}

function formatActivityLine(entry) {
  const verb = String(entry?.verb || "EVENT");
  const target = String(entry?.target || "");
  const outcome = String(entry?.outcome || "");
  const duration =
    entry?.duration_ms !== undefined && entry?.duration_ms !== null
      ? ` (${Math.round(Number(entry.duration_ms))}ms)`
      : "";
  const stamp = entry?.ts || entry?.timestamp || entry?.time;
  let time = "--:--:--";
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

function renderActivityFeed() {
  const feed = document.getElementById("activity-feed");
  if (feed) {
    clearNode(feed);
    for (const entry of store.activity.slice(-100)) {
      feed.appendChild(el("p", null, formatActivityLine(entry)));
    }
  }
  const count = document.getElementById("activity-count");
  if (count) {
    setText(count, String(store.activity.length));
  }
}

// -------------------------------------------------------------- pulse events

function wireEvents() {
  const unsubscribe = subscribeEvents({
    activity: (data) => {
      const entry = data && typeof data === "object" ? data : {};
      store.activity.push(entry);
      renderActivityFeed();
      notify();
    },
    scan_progress: (data) => {
      const pct =
        data && typeof data === "object" && data.progress !== undefined
          ? data.progress
          : 0;
      const message =
        data && typeof data === "object" && data.message ? data.message : "";
      setProgress(pct, message || `Scan ${pct}%`);
    },
    test_progress: (data) => {
      const pct =
        data && typeof data === "object" && data.progress !== undefined
          ? data.progress
          : 50;
      const stage =
        data && typeof data === "object" && data.stage ? data.stage : "start";
      setProgress(pct, `Test ${stage}`);
    },
    artifact_added: () => {
      refreshRuns();
    },
    artifact_updated: () => {
      refreshRuns();
    },
  });
  window.addEventListener("beforeunload", () => unsubscribe(), { once: true });
}

// ------------------------------------------------------------------ hero

function wireHero() {
  const workstation = document.getElementById("btn-quick-workstation");
  if (workstation) {
    workstation.addEventListener("click", () => {
      if (guardReadOnly()) {
        return;
      }
      setProgress(5, "Workstation scan…");
      runScan({ preset: "workstation" })
        .then(() => {
          setProgress(100, "Complete");
          refreshRuns();
          applyTab("findings");
        })
        .catch((err) =>
          showToast(err?.message || "Scan failed", { kind: "danger" })
        )
        .finally(() => setProgress(0, "Ready"));
    });
  }

  const scanButton = document.getElementById("btn-quick-scan");
  if (scanButton) {
    scanButton.addEventListener("click", () => {
      if (guardReadOnly()) {
        return;
      }
      const pathInput = document.getElementById("quick-scan-path");
      const presetSelect = document.getElementById("quick-scan-preset");
      const path = String(pathInput?.value || ".").trim() || ".";
      const preset = String(presetSelect?.value || "full");
      let payload;
      if (preset === "ci_gate") {
        payload = {
          path,
          preset: "full",
          compliance: "owasp-mcp-top-10",
          fail_on_severity: "HIGH",
        };
      } else if (preset === "offline") {
        payload = { path, preset: "offline" };
      } else if (preset === "owasp_sbom") {
        payload = {
          path,
          preset: "owasp_sbom",
          compliance: "owasp-mcp-top-10",
        };
      } else {
        payload = { path };
      }
      setProgress(5, "Scanning…");
      runScan(payload)
        .then(() => {
          setProgress(100, "Complete");
          refreshRuns();
          applyTab("findings");
        })
        .catch((err) =>
          showToast(err?.message || "Scan failed", { kind: "danger" })
        )
        .finally(() => setProgress(0, "Ready"));
    });
  }

  const demo = document.getElementById("btn-quick-demo");
  if (demo) {
    demo.addEventListener("click", () => {
      if (guardReadOnly()) {
        return;
      }
      setProgress(5, "Running demo lab…");
      runTest({ mode: "demo", target: "all" })
        .then(() => {
          setProgress(100, "Complete");
          refreshRuns();
          applyTab("findings");
        })
        .catch((err) =>
          showToast(err?.message || "Demo failed", { kind: "danger" })
        )
        .finally(() => setProgress(0, "Ready"));
    });
  }

  const checkInput = document.getElementById("quick-check-input");
  if (checkInput) {
    checkInput.addEventListener("keydown", (event) => {
      if (event.isComposing || event.keyCode === 229) {
        return;
      }
      if (event.key === "Enter") {
        event.preventDefault();
        store.quickSql = String(checkInput.value || "");
        applyTab("guards");
      }
    });
  }

  const quickSql = document.getElementById("btn-quick-sql");
  if (quickSql) {
    quickSql.addEventListener("click", () => {
      store.quickSql = String(checkInput?.value || "");
      applyTab("guards");
    });
  }

  const quickCve = document.getElementById("btn-quick-cve");
  if (quickCve) {
    quickCve.addEventListener("click", () => {
      store.quickCve = String(checkInput?.value || "");
      applyTab("intel");
    });
  }

  const copySession = document.getElementById("btn-copy-session");
  if (copySession) {
    copySession.addEventListener("click", () => {
      copyText(getSessionUrl());
    });
  }

  const pathInput = document.getElementById("quick-scan-path");
  if (pathInput) {
    pathInput.addEventListener("keydown", (event) => {
      if (event.isComposing || event.keyCode === 229) {
        return;
      }
      if (event.key === "Enter") {
        event.preventDefault();
        scanButton?.click();
      }
    });
  }
}

// ---------------------------------------------------------------- ribbon

function updateCiGateBadge() {
  const node = document.getElementById("ci-gate-badge");
  if (!node) {
    return;
  }
  const summary = store.activeRunDetail?.summary || {};
  const high = Number(summary?.by_severity?.high || 0);
  const critical = Number(summary?.by_severity?.critical || 0);
  node.classList.remove("pill--ok", "pill--danger", "pill--warn");
  if (high > 0 || critical > 0) {
    node.classList.add("pill--danger");
    setText(node, "GATE: FAIL (≥HIGH)");
  } else {
    node.classList.add("pill--ok");
    setText(node, "GATE: PASS");
  }
}

function updateKpis() {
  const detail = store.activeRunDetail || {};
  const summary = detail?.summary || detail?.payload?.summary || {};
  const findings = detail?.findings || detail?.payload?.findings || [];
  const suppressedCount = summary.suppressed_counts
    ? Object.values(summary.suppressed_counts).reduce(
        (acc, n) => acc + (Number(n) || 0),
        0
      )
    : 0;
  setText(
    document.getElementById("kpi-findings"),
    String(summary.total_findings ?? findings.length ?? 0)
  );
  setText(
    document.getElementById("kpi-files"),
    String(summary.files_scanned ?? summary.total_files ?? 0)
  );
  const compliance = detail?.compliance || detail?.payload?.compliance;
  let owaspValue = "—";
  if (compliance && typeof compliance === "object") {
    const categoriesObj =
      compliance.categories && typeof compliance.categories === "object"
        ? compliance.categories
        : compliance;
    const categories = Object.entries(categoriesObj);
    const compliant = categories.filter(([, entry]) => {
      if (!entry || typeof entry !== "object") return false;
      if (entry.score !== undefined) {
        const s = Number(entry.score);
        const norm = s > 1 ? s / 100 : s;
        return norm >= 0.9;
      }
      return (entry.count ?? 0) === 0;
    }).length;
    if (categories.length > 0) {
      owaspValue = `${compliant}/${categories.length}`;
    }
  }
  setText(document.getElementById("kpi-owasp"), owaspValue);
  setText(document.getElementById("kpi-suppressed"), String(suppressedCount));
}

function wireRibbon() {
  const select = document.getElementById("run-select");
  if (select) {
    select.addEventListener("change", () => {
      if (select.value) {
        selectRun(select.value);
      }
    });
  }
  const refresh = document.getElementById("btn-refresh-runs");
  if (refresh) {
    refresh.addEventListener("click", () => refreshRuns());
  }
  const severityPills = document.getElementById("severity-pills");
  if (severityPills) {
    severityPills.addEventListener("click", (event) => {
      const target = event.target;
      if (target instanceof HTMLElement) {
        const button = target.closest("button[data-severity]");
        if (button) {
          setSeverityFilter(button.dataset.severity);
        }
      }
    });
  }
  const activityRefresh = document.getElementById("btn-refresh-activity");
  if (activityRefresh) {
    activityRefresh.addEventListener("click", () => loadActivity());
  }
}

// ----------------------------------------------------------- plugin tabs

function renderPluginTabs() {
  const group = document.getElementById("primary-tabs");
  if (!group) {
    return;
  }
  const existing = new Set(
    Array.from(group.querySelectorAll("[data-tab]")).map(
      (node) => node.dataset.tab
    )
  );
  for (const tab of store.tabs) {
    const name = typeof tab === "string" ? tab : tab?.name || tab?.id;
    if (!name) {
      continue;
    }
    ensurePluginPanel(name, tab);
    if (existing.has(name)) {
      continue;
    }
    const label = tab?.label || name;
    const button = el(
      "button",
      {
        type: "button",
        class: "tab-btn",
        "data-tab": name,
        "aria-selected": "false",
        tabindex: "-1",
      },
      String(label)
    );
    button.addEventListener("click", () => applyTab(name));
    group.appendChild(button);
    existing.add(name);
  }
}

function refreshTabBadges() {
  return listTabs()
    .then((payload) => {
      store.tabs = Array.isArray(payload?.tabs) ? payload.tabs : [];
      renderPluginTabs();
    })
    .catch(() => {
      // Tab listing is advisory only.
    });
}

// ------------------------------------------------------------------ health

function updatePills() {
  const health = store.health || {};
  const workspace = document.getElementById("workspace-pill");
  if (workspace) {
    setText(workspace, `Workspace: ${health.workspace_root || "—"}`);
  }
  const status = document.getElementById("server-status-pill");
  if (status) {
    setText(
      status,
      health.read_only ? "Read-only Mode" : "Loopback · Watch ON"
    );
    status.classList.toggle("pill--warn", Boolean(health.read_only));
    status.classList.toggle("pill--ok", !health.read_only);
  }
  const pro = document.getElementById("pro-badge");
  if (pro) {
    pro.hidden = !health.pro_enabled;
  }
  updateCiGateBadge();
  updateKpis();
}

// -------------------------------------------------------------- activation

function initialTabFromUrl() {
  if (typeof location === "undefined") {
    return "findings";
  }
  const params = new URLSearchParams(location.search);
  return params.get("tab") || "findings";
}

export const ctx = {
  store,
  subscribe,
  reorder,
  guardReadOnly,
  openProDialog,
  activate: applyTab,
  selectRun,
  refreshRuns,
  setSeverityFilter,
  loadActivity,
  setProgress,
};

// ------------------------------------------------------------------ bootstrap

document.addEventListener("DOMContentLoaded", () => {
  applyTheme(readTheme());
  installFocusgroupPolyfill();
  installClosedbyFallback();
  wireCommandPalette();
  wireThemeButtons();
  wireHero();
  wireRibbon();
  wireDropZone();
  wireEvents();

  getHealth()
    .then((health) => {
      store.health = health;
      applyReadOnly(Boolean(health && health.read_only));
      updatePills();
    })
    .catch(() => {
      applyReadOnly(false);
    });

  refreshRuns();
  loadActivity();

  subscribe(() => {
    updateCiGateBadge();
    updateKpis();
  });

  for (const button of document.querySelectorAll("[data-tab]")) {
    button.addEventListener("click", () => applyTab(button.dataset.tab));
  }

  refreshTabBadges().finally(() => {
    applyTab(initialTabFromUrl());
  });
});
