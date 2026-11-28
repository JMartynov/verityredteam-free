// Verity View — safe DOM primitives (no innerHTML / HTML-string sinks).

const BOOLEAN_ATTRS = [
  "hidden",
  "disabled",
  "checked",
  "open",
  "popover",
  "required",
  "readonly",
  "autofocus",
];

const FORBIDDEN_ATTRS = ["html", "innerHTML"];

function toKebab(name) {
  return String(name).replace(/[A-Z]/g, (match) => `-${match.toLowerCase()}`);
}

function appendChild(node, child) {
  if (child === null || child === undefined || child === false) {
    return;
  }
  if (child instanceof Node) {
    node.appendChild(child);
    return;
  }
  node.appendChild(document.createTextNode(String(child)));
}

function applyAttr(node, name, value) {
  if (FORBIDDEN_ATTRS.includes(name)) {
    throw new Error("el() rejects innerHTML; use children or text");
  }
  if (name === "class") {
    node.setAttribute("class", String(value));
    return;
  }
  if (name === "dataset" && value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      node.dataset[key] = String(item);
    }
    return;
  }
  if (name === "style" && value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      node.style.setProperty(toKebab(key), String(item));
    }
    return;
  }
  if (name === "text") {
    node.textContent = String(value);
    return;
  }
  if (name.startsWith("on") && typeof value === "function") {
    node.addEventListener(name.slice(2).toLowerCase(), value);
    return;
  }
  if (value === false || value === null || value === undefined) {
    return;
  }
  if (BOOLEAN_ATTRS.includes(name)) {
    if (value) {
      node.setAttribute(name, "");
    }
    return;
  }
  node.setAttribute(name, String(value));
}

/**
 * Build an element from a tag, an attribute map, and child nodes/strings.
 */
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs || {})) {
    applyAttr(node, name, value);
  }
  for (const child of children) {
    appendChild(node, child);
  }
  return node;
}

/** Remove every child of `node` and return it. */
export function clearNode(node) {
  node.replaceChildren();
  return node;
}

/** Set text content safely (null becomes an empty string). */
export function setText(node, text) {
  if (node) {
    node.textContent = text == null ? "" : String(text);
  }
  return node;
}

/** Render a small status badge. */
export function badge(text, variant = "info") {
  return el(
    "span",
    { class: `badge badge--${variant}`, role: "note" },
    text
  );
}

/** Render preformatted code without any HTML parsing. */
export function codeBlock(text, language = "") {
  return el(
    "pre",
    { class: "code-block" },
    el("code", { class: language ? `language-${language}` : "" }, text)
  );
}

/** Build a `button type="button"` with a leading label node. */
export function btn(label, attrs = {}, ...children) {
  return el(
    "button",
    { type: "button", ...attrs },
    label == null ? null : label,
    ...children
  );
}

function ensureToastRegion() {
  let region = document.getElementById("toast-region");
  if (!region) {
    region = el("div", {
      id: "toast-region",
      popover: "manual",
      class: "toast-region",
    });
    document.body.appendChild(region);
  }
  return region;
}

/** Show a transient toast; returns the toast node. */
export function showToast(message, { kind = "info", timeout = 4000 } = {}) {
  const region = ensureToastRegion();
  const node = el(
    "div",
    { class: `toast toast--${kind}`, role: "status" },
    message
  );
  region.appendChild(node);
  if (typeof region.showPopover === "function" && region.children.length > 0) {
    try {
      region.showPopover();
    } catch {
      // popover may already be open
    }
  }
  if (timeout > 0) {
    setTimeout(() => {
      node.remove();
      if (
        typeof region.hidePopover === "function" &&
        region.children.length === 0
      ) {
        try {
          region.hidePopover();
        } catch {
          // popover may already be closed
        }
      }
    }, timeout);
  }
  return node;
}

/** Update an off-screen live region for screen readers. */
export function announceStatus(message) {
  let node = document.getElementById("sr-status");
  if (!node) {
    node = el("div", {
      id: "sr-status",
      role: "status",
      "aria-live": "polite",
      class: "sr-only",
    });
    document.body.appendChild(node);
  }
  setText(node, message);
}

/** Copy text to the clipboard, falling back to a hidden textarea. */
export async function copyText(text) {
  const value = String(text == null ? "" : text);
  try {
    await navigator.clipboard.writeText(value);
    showToast("Copied", { kind: "ok", timeout: 1500 });
    return true;
  } catch {
    // Fall through to the legacy selection-based path.
  }
  try {
    const area = el("textarea", { class: "sr-only" });
    area.value = value;
    document.body.appendChild(area);
    area.select();
    const copied = document.execCommand("copy");
    area.remove();
    if (copied) {
      showToast("Copied", { kind: "ok", timeout: 1500 });
    }
    return Boolean(copied);
  } catch {
    return false;
  }
}
