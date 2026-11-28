// Verity View — Wave A placeholder module.
// Wave B will wire interactive actions, SSE consumption, and dialogs.

export const TABS = [
  "findings",
  "scan-studio",
  "guards",
  "intel",
  "sbom",
  "stream",
];

function setStatus(text) {
  const node = document.getElementById("status");
  if (node) {
    node.textContent = text;
  }
}

export function reorder(parent, node, ref) {
  if (typeof parent.moveBefore === "function") {
    parent.moveBefore(node, ref);
  } else if (ref) {
    parent.insertBefore(node, ref);
  } else {
    parent.appendChild(node);
  }
}

export function activate(tabId) {
  for (const el of document.querySelectorAll("[data-tab-panel]")) {
    el.hidden = el.dataset.tabPanel !== tabId;
  }
  setStatus(`Viewing ${tabId}`);
}

document.addEventListener("DOMContentLoaded", () => {
  for (const btn of document.querySelectorAll("[data-tab]")) {
    btn.addEventListener("click", () => activate(btn.dataset.tab));
  }
});
