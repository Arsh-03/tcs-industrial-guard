import { fetchJson } from "./client";
import type {
  AuditEntry,
  CompareRequest,
  CompareResponse,
  ControlGatewayHealthResponse,
  GatewayResponse,
  GatewayRole,
  HitlDecisionRequest,
  OrchestrateResponse,
  PendingHitlItem,
  ProcessGatewayRequest,
  TelemetryChatRequest,
  TelemetryChatResponse,
  TokenIssueResponse,
} from "../types/api";

export const CONTROL_GATEWAY_BASE_URL =
  (import.meta.env.VITE_CONTROL_GATEWAY_URL as string | undefined) ||
  "http://127.0.0.1:8000";

export async function getControlGatewayHealth(): Promise<ControlGatewayHealthResponse> {
  return fetchJson<ControlGatewayHealthResponse>(
    `${CONTROL_GATEWAY_BASE_URL}/health`,
    { timeoutMs: 2500 },
  );
}

export async function issueGatewayToken(
  role: GatewayRole,
  sub = "dashboard-user",
): Promise<TokenIssueResponse> {
  return fetchJson<TokenIssueResponse>(
    `${CONTROL_GATEWAY_BASE_URL}/gateway/auth/token`,
    {
      method: "POST",
      body: { role, sub },
      timeoutMs: 4000,
    },
  );
}

export async function processGateway(
  payload: ProcessGatewayRequest,
  token: string,
): Promise<GatewayResponse> {
  return fetchJson<GatewayResponse>(
    `${CONTROL_GATEWAY_BASE_URL}/gateway/process`,
    {
      method: "POST",
      body: payload,
      headers: {
        Authorization: `Bearer ${token}`,
      },
      timeoutMs: 25000,
    },
  );
}

export async function getAuditLog(): Promise<AuditEntry[]> {
  return fetchJson<AuditEntry[]>(`${CONTROL_GATEWAY_BASE_URL}/gateway/audit`, {
    timeoutMs: 4000,
  });
}

export async function getPendingHitl(): Promise<PendingHitlItem[]> {
  return fetchJson<PendingHitlItem[]>(
    `${CONTROL_GATEWAY_BASE_URL}/gateway/hitl/pending`,
    { timeoutMs: 4000 },
  );
}

export async function approveHitl(
  requestId: string,
  payload: HitlDecisionRequest,
): Promise<GatewayResponse> {
  return fetchJson<GatewayResponse>(
    `${CONTROL_GATEWAY_BASE_URL}/gateway/hitl/${encodeURIComponent(requestId)}/approve`,
    {
      method: "POST",
      body: payload,
      timeoutMs: 5000,
    },
  );
}

export async function rejectHitl(
  requestId: string,
  payload: HitlDecisionRequest,
): Promise<GatewayResponse> {
  return fetchJson<GatewayResponse>(
    `${CONTROL_GATEWAY_BASE_URL}/gateway/hitl/${encodeURIComponent(requestId)}/reject`,
    {
      method: "POST",
      body: payload,
      timeoutMs: 5000,
    },
  );
}

export async function sendTelemetryChat(
  payload: TelemetryChatRequest,
  token: string,
): Promise<TelemetryChatResponse> {
  return fetchJson<TelemetryChatResponse>(
    `${CONTROL_GATEWAY_BASE_URL}/gateway/chat`,
    {
      method: "POST",
      body: payload,
      headers: {
        Authorization: `Bearer ${token}`,
      },
      timeoutMs: 25000,
    },
  );
}

export async function compareEngines(
  payload: CompareRequest,
  token: string,
): Promise<CompareResponse> {
  return fetchJson<CompareResponse>(
    `${CONTROL_GATEWAY_BASE_URL}/gateway/compare`,
    {
      method: "POST",
      body: payload,
      headers: {
        Authorization: `Bearer ${token}`,
      },
      timeoutMs: 25000,
    },
  );
}

export async function orchestratePlant(
  instruction: string,
  token: string,
): Promise<OrchestrateResponse> {
  return fetchJson<OrchestrateResponse>(
    `${CONTROL_GATEWAY_BASE_URL}/gateway/orchestrate`,
    {
      method: "POST",
      body: { instruction },
      headers: {
        Authorization: `Bearer ${token}`,
      },
      timeoutMs: 25000,
    },
  );
}
