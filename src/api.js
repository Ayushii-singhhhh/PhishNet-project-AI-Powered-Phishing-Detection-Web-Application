const CLIENT_ID_KEY = "phishnet_client_id";
const PRO_KEY_STORAGE = "phishnet_pro_key";

function randomHex36() {
  if (typeof crypto !== "undefined" && crypto.getRandomValues) {
    const bytes = new Uint8Array(18);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  let out = "";
  while (out.length < 36) {
    out += Math.floor(Math.random() * 16).toString(16);
  }
  return out;
}

export function clientId() {
  try {
    const existing = localStorage.getItem(CLIENT_ID_KEY);
    if (existing && /^[A-Za-z0-9_-]{16,64}$/.test(existing)) {
      return existing;
    }
  } catch {
    // Storage unavailable; fall through to ephemeral id.
  }
  const fresh = randomHex36();
  try {
    localStorage.setItem(CLIENT_ID_KEY, fresh);
  } catch {
    // Ignore storage write failures.
  }
  return fresh;
}

export function getProKey() {
  try {
    return localStorage.getItem(PRO_KEY_STORAGE) || "";
  } catch {
    return "";
  }
}

export function setProKey(key) {
  try {
    const cleaned = (key || "").trim();
    if (cleaned) {
      localStorage.setItem(PRO_KEY_STORAGE, cleaned);
    } else {
      localStorage.removeItem(PRO_KEY_STORAGE);
    }
  } catch {
    // Ignore storage write failures.
  }
}

async function call(path, options = {}) {
  const { headers = {}, body, blob = false, ...rest } = options;
  const reqHeaders = {
    "X-Client-Id": clientId(),
    ...headers,
  };
  if (body !== undefined && !reqHeaders["Content-Type"]) {
    reqHeaders["Content-Type"] = "application/json";
  }

  let response;
  try {
    response = await fetch(path, {
      ...rest,
      headers: reqHeaders,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Error(
      "Cannot reach the PhishNet server. Please check your connection and try again."
    );
  }

  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const errJson = await response.json();
      if (errJson && typeof errJson.detail === "string") {
        message = errJson.detail;
      }
    } catch {
      // Keep status-based fallback message.
    }
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }

  if (blob) {
    return response.blob();
  }
  return response.json();
}

export function scanUrl(url) {
  return call("/api/scan", {
    method: "POST",
    body: { url },
  });
}

export function getReport(id) {
  return call(`/api/report/${encodeURIComponent(id)}`, {
    method: "GET",
  });
}

export function sendFeedback(id, label, comment) {
  return call(`/api/report/${encodeURIComponent(id)}/feedback`, {
    method: "POST",
    body: { label, comment },
  });
}

export function getHistory() {
  return call("/api/history", { method: "GET" });
}

export function clearHistory() {
  return call("/api/history", { method: "DELETE" });
}

export function checkProKey(key) {
  return call("/api/pro/check", {
    method: "GET",
    headers: { "X-API-Key": (key || "").trim() },
  });
}

export function bulkScan(urls, key) {
  return call("/api/bulk", {
    method: "POST",
    headers: { "X-API-Key": (key || "").trim() },
    body: { urls },
  });
}

export function bulkCsv(urls, key) {
  return call("/api/bulk?format=csv", {
    method: "POST",
    headers: { "X-API-Key": (key || "").trim() },
    body: { urls },
    blob: true,
  });
}

export function getModelInfo() {
  return call("/api/model-info", { method: "GET" });
}
