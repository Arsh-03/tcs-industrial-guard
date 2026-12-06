const SCADA_URL = import.meta.env.VITE_SCADA_URL || "http://localhost:8001";
const GATEWAY_URL = import.meta.env.VITE_GATEWAY_URL || "http://localhost:8000";

async function requestJson(url, options = {}) {
  const res = await fetch(url, {
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
    ...options,
  });

  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { detail: text };
    }
  }

  if (!res.ok) {
    const msg = data?.detail || `HTTP ${res.status}`;
    throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
  }
  return data;
}

export const scadaApi = {
  baseUrl: SCADA_URL,
  getHealth: () => requestJson(`${SCADA_URL}/health`),
  getAssets: () => requestJson(`${SCADA_URL}/scada/assets`),
  injectFault: (assetId) =>
    requestJson(`${SCADA_URL}/scada/assets/${encodeURIComponent(assetId)}/fault`, {
      method: "POST",
    }),
  resetAsset: (assetId) =>
    requestJson(`${SCADA_URL}/scada/assets/${encodeURIComponent(assetId)}/reset`, {
      method: "POST",
    }),
};

export const gatewayApi = {
  baseUrl: GATEWAY_URL,
  getHealth: () => requestJson(`${GATEWAY_URL}/health`),
  process: (payload) =>
    requestJson(`${GATEWAY_URL}/gateway/process`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getPendingHitl: () => requestJson(`${GATEWAY_URL}/gateway/hitl/pending`),
  approveHitl: (requestId, role, mfaCode) =>
    requestJson(`${GATEWAY_URL}/gateway/hitl/${encodeURIComponent(requestId)}/approve`, {
      method: "POST",
      body: JSON.stringify({ role, mfa_code: mfaCode }),
    }),
  rejectHitl: (requestId, role, mfaCode, reason) =>
    requestJson(`${GATEWAY_URL}/gateway/hitl/${encodeURIComponent(requestId)}/reject`, {
      method: "POST",
      body: JSON.stringify({ role, mfa_code: mfaCode, reason }),
    }),
  getAuditLog: () => requestJson(`${GATEWAY_URL}/gateway/audit`),
};
