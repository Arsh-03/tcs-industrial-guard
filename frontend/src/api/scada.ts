import { fetchJson } from "./client";
import type { SCADAAsset, ScadaHealthResponse } from "../types/api";

export const SCADA_BASE_URL =
  (import.meta.env.VITE_SCADA_URL as string | undefined) || "http://127.0.0.1:8001";

export async function getScadaHealth(): Promise<ScadaHealthResponse> {
  return fetchJson<ScadaHealthResponse>(`${SCADA_BASE_URL}/health`, {
    timeoutMs: 2500,
  });
}

export async function getScadaAssets(): Promise<SCADAAsset[]> {
  return fetchJson<SCADAAsset[]>(`${SCADA_BASE_URL}/scada/assets`, {
    timeoutMs: 3000,
  });
}

export async function getScadaAsset(assetId: string): Promise<SCADAAsset> {
  return fetchJson<SCADAAsset>(
    `${SCADA_BASE_URL}/scada/assets/${encodeURIComponent(assetId)}`,
    { timeoutMs: 3000 },
  );
}

export async function injectScadaFault(assetId: string): Promise<SCADAAsset> {
  return fetchJson<SCADAAsset>(
    `${SCADA_BASE_URL}/scada/assets/${encodeURIComponent(assetId)}/fault`,
    { method: "POST", timeoutMs: 4000 },
  );
}

export async function resetScadaAsset(assetId: string): Promise<SCADAAsset> {
  return fetchJson<SCADAAsset>(
    `${SCADA_BASE_URL}/scada/assets/${encodeURIComponent(assetId)}/reset`,
    { method: "POST", timeoutMs: 4000 },
  );
}

export async function resetAllScadaAssets(): Promise<SCADAAsset[]> {
  return fetchJson<SCADAAsset[]>(`${SCADA_BASE_URL}/scada/reset`, {
    method: "POST",
    timeoutMs: 4000,
  });
}
