const BASE_URL_KEY = "aisec.apiBaseUrl";
const TOKEN_KEY = "aisec.token";

export function getBaseUrl() {
  return localStorage.getItem(BASE_URL_KEY) || "http://localhost:8000";
}

export function setBaseUrl(url) {
  localStorage.setItem(BASE_URL_KEY, url);
}

export function getToken() {
  return localStorage.getItem(TOKEN_KEY) || "";
}

export function setToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

class ApiError extends Error {
  constructor(status, detail) {
    super(detail || `request failed (${status})`);
    this.status = status;
  }
}

async function request(path, { method = "GET", body, auth = true } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (auth) {
    const token = getToken();
    if (token) headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(`${getBaseUrl()}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  if (!res.ok) {
    let detail;
    try {
      detail = (await res.json()).detail;
    } catch {
      detail = res.statusText;
    }
    throw new ApiError(res.status, typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  if (res.status === 204) return null;
  return res.json();
}

export function healthz() {
  return request("/api/v1/healthz", { auth: false });
}

export function register(email, password) {
  return request("/api/v1/auth/register", { method: "POST", body: { email, password }, auth: false });
}

export function login(email, password) {
  return request("/api/v1/auth/login", { method: "POST", body: { email, password }, auth: false });
}

export function listProfiles() {
  return request("/api/v1/profiles", { auth: false });
}

export function listTargets() {
  return request("/api/v1/targets");
}

export function createTarget(name, configYaml) {
  return request("/api/v1/targets", { method: "POST", body: { name, config_yaml: configYaml } });
}

export function deleteTarget(targetId) {
  return request(`/api/v1/targets/${targetId}`, { method: "DELETE" });
}

export function listScans() {
  return request("/api/v1/scans");
}

export function createScan(targetId, profile, flags) {
  return request("/api/v1/scans", { method: "POST", body: { target_id: targetId, profile, flags } });
}

export function getScan(scanId) {
  return request(`/api/v1/scans/${scanId}`);
}

const LOCAL_EMAIL = "local@dashboard.local";
const LOCAL_PASSWORD = "local-dashboard-session-key";

export async function ensureSession() {
  if (getToken()) return true;
  try {
    const res = await login(LOCAL_EMAIL, LOCAL_PASSWORD);
    setToken(res.token);
    return true;
  } catch {
    try {
      const res = await register(LOCAL_EMAIL, LOCAL_PASSWORD);
      setToken(res.token);
      return true;
    } catch {
      return false;
    }
  }
}

function authHeaders() {
  const headers = {};
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  return headers;
}

async function requestText(path) {
  const res = await fetch(`${getBaseUrl()}${path}`, { headers: authHeaders() });
  if (!res.ok) throw new ApiError(res.status, res.statusText);
  return res.text();
}

export function getScanHtml(scanId) {
  return requestText(`/api/v1/scans/${scanId}/html`);
}

export function getScanMarkdown(scanId, baselineScanId) {
  const qs = baselineScanId ? `?baseline_scan_id=${encodeURIComponent(baselineScanId)}` : "";
  return requestText(`/api/v1/scans/${scanId}/markdown${qs}`);
}

export { ApiError };
