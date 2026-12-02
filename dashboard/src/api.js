// Credentials are kept in memory only (never localStorage)
let adminKey = "";
let accessToken = "";
let refreshToken = "";

export const setAdminKey = (k) => { adminKey = k; };
export const setTokens = (access, refresh = "") => { accessToken = access || ""; refreshToken = refresh || ""; };
export const clearAuth = () => { adminKey = ""; accessToken = ""; refreshToken = ""; };

async function tryRefresh() {
  if (!refreshToken) return false;
  const res = await fetch("/api/auth/refresh", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: refreshToken }),
  });
  if (!res.ok) {
    clearAuth();
    return false;
  }
  const data = await res.json();
  accessToken = data.access_token || "";
  refreshToken = data.refresh_token || "";
  return Boolean(accessToken);
}

async function call(path, opts = {}, retry = true) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  else if (adminKey) headers["X-Admin-Key"] = adminKey;

  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401 && retry && refreshToken && !path.startsWith("/api/auth/")) {
    const ok = await tryRefresh();
    if (ok) return call(path, opts, false);
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || `HTTP ${res.status}`);
  }
  return res.json();
}

export const api = {
  login: async (email, password, orgSlug) => {
    const data = await call("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password, ...(orgSlug ? { org_slug: orgSlug } : {}) }),
    }, false);
    setTokens(data.access_token, data.refresh_token);
    return data;
  },
  logout: async () => {
    try {
      await call("/api/auth/logout", { method: "POST", body: JSON.stringify({ refresh_token: refreshToken || null }) }, false);
    } finally {
      clearAuth();
    }
  },
  me: () => call("/api/auth/me"),
  stats: (hours) => call(`/api/stats?hours=${hours}`),
  alerts: () => call("/api/alerts"),
  incidents: () => call("/api/incidents"),
  logs: () => call("/api/logs?limit=100"),
  clients: () => call("/api/clients"),
  blocklist: () => call("/api/blocklist"),
  investigate: (id) => call(`/api/alerts/${id}/investigate`, { method: "POST" }),
  approve: (id) => call(`/api/incidents/${id}/approve`, { method: "POST", body: JSON.stringify({ approver: "dashboard" }) }),
  reject: (id) => call(`/api/incidents/${id}/reject`, { method: "POST", body: JSON.stringify({ approver: "dashboard" }) }),
  runAnomaly: () => call("/api/anomaly/run", { method: "POST" }),
  siemAlerts: () => call("/api/siem/alerts"),
  siemAlert: (id) => call(`/api/siem/alerts/${id}`),
  siemInvestigate: (id) => call(`/api/siem/alerts/${id}/investigate`, { method: "POST" }),
  siemDemo: () => call("/api/siem/demo/load", { method: "POST" }),
  unblock: (id) => call(`/api/blocklist/${encodeURIComponent(id)}`, { method: "DELETE" }),
};
