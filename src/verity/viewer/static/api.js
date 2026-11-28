// Verity View — loopback API client.
//
// Wave B Turn 1 conventions (these resolve the three open questions):
//
// 1. Pro gating — register the handler with `setOnProRequired(fn)`; it returns
//    the previously registered handler so callers can save/restore it. A
//    mutable `onProRequired` property or a config-object key is deliberately
//    NOT exposed: the setter keeps registration idempotent and testable. The
//    callback receives the `ApiError` for any response carrying
//    `error: "PRO_FEATURE_REQUIRED"` — the same gate used by
//    `POST /api/v1/explain` and by Pro-only export formats such as `sarif`.
//
// 2. `subscribeEvents(handlers)` — keys are the *raw* SSE event names emitted
//    by the server (`activity`, `scan_progress`, `test_progress`,
//    `artifact_added`, `artifact_updated`). Unprefixed keys mirror the wire
//    protocol exactly, so no name-translation table can drift from the server.
//    The function returns a cleanup closure (NOT the EventSource); callers must
//    invoke it to detach listeners and close the stream.
//
// 3. `downloadExport(runId, fmt)` — performs the browser download itself
//    (authenticated fetch -> Blob -> object URL -> anchor click) and resolves
//    with `{ filename, contentType, size }`. It cannot be a plain link or
//    `location` navigation because the session token only travels in a header.

const TOKEN_HEADER = "X-Verity-View-Token";
const TOKEN_HASH_KEY = "token";
const SESSION_STORAGE_KEY = "verity_view_token";

export const PRO_FEATURE_REQUIRED = "PRO_FEATURE_REQUIRED";

let sessionToken = "";
let bootstrapped = false;
let proRequiredHandler = null;

/**
 * Pin the viewer session token. Called once at boot (usually from the
 * `#token=...` fragment) before any request is issued.
 */
export function setToken(token) {
  sessionToken = String(token || "");
  try {
    if (sessionToken) sessionStorage.setItem(SESSION_STORAGE_KEY, sessionToken);
    else sessionStorage.removeItem(SESSION_STORAGE_KEY);
  } catch {}
}

/** Return the active token, lazily adopting `#token=` from the URL fragment. */
export function getToken() {
  if (bootstrapped) return sessionToken;
  bootstrapped = true;
  try {
    const stored = sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (stored) sessionToken = stored;
  } catch {}
  const hash =
    typeof globalThis.location === "undefined"
      ? ""
      : String(globalThis.location.hash || "");
  if (hash.length > 1) {
    const params = new URLSearchParams(hash.slice(1));
    const fromHash = params.get(TOKEN_HASH_KEY);
    if (fromHash) {
      sessionToken = fromHash;
      try {
        sessionStorage.setItem(SESSION_STORAGE_KEY, sessionToken);
      } catch {}
      try {
        history.replaceState(
          null,
          "",
          location.pathname + location.search
        );
      } catch {}
    }
  }
  return sessionToken;
}

/**
 * Register the Pro-required handler. Returns the previous handler (or null) so
 * callers can restore it; pass a non-function to clear.
 */
export function setOnProRequired(handler) {
  const previous = proRequiredHandler;
  proRequiredHandler = typeof handler === "function" ? handler : null;
  return previous;
}

export class ApiError extends Error {
  constructor(status, payload) {
    const code =
      (payload && (payload.error || payload.code)) ||
      (status ? `HTTP_${status}` : "NETWORK_ERROR");
    const message =
      (payload && (payload.message || payload.error)) || String(code);
    super(message);
    this.name = "ApiError";
    this.status = Number(status) || 0;
    this.code = String(code);
    this.payload = payload ?? null;
  }

  get isProRequired() {
    return this.code === PRO_FEATURE_REQUIRED;
  }
}

async function readPayload(response) {
  let text = "";
  try {
    text = await response.text();
  } catch {
    return null;
  }
  if (!text) {
    return null;
  }
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function notifyProRequired(error) {
  const handler = proRequiredHandler;
  if (!handler) {
    return;
  }
  try {
    handler(error);
  } catch {
    // A misbehaving handler must never break request handling.
  }
}

function buildInit(method, options) {
  const { body, headers, signal } = options || {};
  const init = { method, headers: { ...(headers || {}) } };
  if (signal) {
    init.signal = signal;
  }
  const token = getToken();
  if (token) {
    init.headers[TOKEN_HEADER] = token;
  }
  if (body !== undefined && body !== null) {
    init.headers["Content-Type"] = "application/json";
    init.body = typeof body === "string" ? body : JSON.stringify(body);
  }
  return init;
}

/** Issue a request and return the raw `Response` (used for binary downloads). */
export async function requestRaw(method, path, options) {
  const response = await fetch(path, buildInit(method, options));
  if (!response.ok) {
    const payload = await readPayload(response);
    const error = new ApiError(response.status, payload);
    if (error.isProRequired) {
      notifyProRequired(error);
    }
    throw error;
  }
  return response;
}

/** Issue a request and return the decoded JSON (or text) payload. */
export async function request(method, path, options) {
  const response = await requestRaw(method, path, options);
  return readPayload(response);
}

export function getSessionUrl() {
  const token = getToken();
  const origin = typeof globalThis.location === "undefined" ? "" : location.origin;
  const path = typeof globalThis.location === "undefined" ? "" : location.pathname;
  const base = `${origin}${path}`;
  return token ? `${base}#token=${encodeURIComponent(token)}` : base;
}

export function apiGet(path, options) {
  return request("GET", path, options);
}

export function apiPost(path, body, options) {
  return request("POST", path, { ...(options || {}), body });
}

export function getHealth() {
  return request("GET", "/api/v1/health");
}

export function listRuns() {
  return request("GET", "/api/v1/runs");
}

export function listTabs() {
  return request("GET", "/api/v1/tabs");
}

export function listActivity(options) {
  const { sinceId, limit } = options || {};
  const params = new URLSearchParams();
  if (sinceId !== undefined && sinceId !== null) {
    params.set("since_id", String(sinceId));
  }
  if (limit !== undefined && limit !== null) {
    params.set("limit", String(limit));
  }
  const suffix = params.toString() ? `?${params.toString()}` : "";
  return request("GET", `/api/v1/activity${suffix}`);
}

export function getRun(runId, options) {
  const { offset, limit } = options || {};
  const params = new URLSearchParams();
  if (offset !== undefined && offset !== null) {
    params.set("offset", String(offset));
  }
  if (limit !== undefined && limit !== null) {
    params.set("limit", String(limit));
  }
  const suffix = params.toString() ? `?${params.toString()}` : "";
  return request("GET", `/api/v1/runs/${encodeURIComponent(runId)}${suffix}`);
}

export function getMcpStatus() {
  return request("GET", "/api/v1/actions/mcp-status");
}

export function runScan(payload, options) {
  return request("POST", "/api/v1/actions/scan", {
    ...(options || {}),
    body: payload || {},
  });
}

export function runTest(payload, options) {
  return request("POST", "/api/v1/actions/test", {
    ...(options || {}),
    body: payload || {},
  });
}

export function guardSql(payload, options) {
  return request("POST", "/api/v1/actions/guard-sql", {
    ...(options || {}),
    body: payload || {},
  });
}

export function runLookup(payload, options) {
  return request("POST", "/api/v1/actions/lookup", {
    ...(options || {}),
    body: payload || {},
  });
}

export function runBaseline(payload, options) {
  return request("POST", "/api/v1/actions/baseline", {
    ...(options || {}),
    body: payload || {},
  });
}

export function requestExplain(payload, options) {
  return request("POST", "/api/v1/explain", {
    ...(options || {}),
    body: payload || {},
  });
}

function filenameFrom(response, fallback) {
  const disposition = response.headers.get("Content-Disposition") || "";
  const match = /filename\s*=\s*"?([^";]+)"?/i.exec(disposition);
  if (match && match[1]) {
    return match[1].trim();
  }
  return fallback;
}

function triggerDownload(blob, filename) {
  if (typeof document === "undefined") {
    return;
  }
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = "noopener";
  anchor.hidden = true;
  document.body.appendChild(anchor);
  anchor.dispatchEvent(new MouseEvent("click", { bubbles: false }));
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

/**
 * Fetch a run export and hand it to the browser as a file download.
 *
 * Resolves with `{ filename, contentType, size }` once the download has been
 * triggered; rejects with `ApiError` on failure (Pro formats raise the
 * registered `setOnProRequired` handler first).
 */
export async function downloadExport(runId, fmt = "json") {
  const normalized = String(fmt || "json");
  const params = new URLSearchParams({ fmt: normalized });
  const path =
    `/api/v1/runs/${encodeURIComponent(runId)}/export?` + params.toString();
  const response = await requestRaw("GET", path);
  const blob = await response.blob();
  const filename = filenameFrom(
    response,
    `${runId}.${normalized === "markdown" ? "md" : normalized}`
  );
  triggerDownload(blob, filename);
  return {
    filename,
    contentType: blob.type || response.headers.get("Content-Type") || "",
    size: blob.size,
  };
}

/**
 * Open the SSE stream. `handlers` maps raw event names to callbacks; each
 * callback receives the parsed JSON payload and the underlying `MessageEvent`.
 * Returns a cleanup function that detaches every listener and closes the stream.
 */
export function subscribeEvents(handlers) {
  const table = handlers || {};
  const source = new EventSource("/api/v1/events");
  const bound = [];

  for (const name of Object.keys(table)) {
    const callback = table[name];
    if (typeof callback !== "function") {
      continue;
    }
    const listener = (event) => {
      let data = event.data;
      if (typeof data === "string" && data.length > 0) {
        try {
          data = JSON.parse(data);
        } catch {
          // Comment frames and plain-text payloads stay as-is.
        }
      }
      try {
        callback(data, event);
      } catch {
        // One failing handler must not tear down the stream.
      }
    };
    source.addEventListener(name, listener);
    bound.push([name, listener]);
  }

  return function unsubscribe() {
    for (const [name, listener] of bound) {
      source.removeEventListener(name, listener);
    }
    bound.length = 0;
    source.close();
  };
}
