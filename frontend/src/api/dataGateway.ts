import { ApiError, fetchJson } from "./client";
import type {
  DataGatewayHealthResponse,
  ExtractionErrorDetail,
  ExtractionResult,
} from "../types/api";

export const DATA_GATEWAY_BASE_URL =
  (import.meta.env.VITE_DATA_GATEWAY_URL as string | undefined) ||
  "http://127.0.0.1:8002";

export class Room1ExtractionError extends Error {
  public readonly detail: ExtractionErrorDetail;

  constructor(detail: ExtractionErrorDetail) {
    super(detail.message);
    this.name = "Room1ExtractionError";
    this.detail = detail;
  }
}

export async function getDataGatewayHealth(): Promise<DataGatewayHealthResponse> {
  return fetchJson<DataGatewayHealthResponse>(`${DATA_GATEWAY_BASE_URL}/health`, {
    timeoutMs: 2500,
  });
}

export async function extractTicket(rawTicket: string): Promise<ExtractionResult> {
  try {
    return await fetchJson<ExtractionResult>(
      `${DATA_GATEWAY_BASE_URL}/data-gateway/extract`,
      {
        method: "POST",
        body: { raw_ticket: rawTicket },
        timeoutMs: 5000,
      },
    );
  } catch (err) {
    if (err instanceof ApiError && err.status === 422 && err.detail && typeof err.detail === "object") {
      const detail = err.detail as Partial<ExtractionErrorDetail>;
      if (typeof detail.error_code === "string" && typeof detail.message === "string") {
        throw new Room1ExtractionError({
          error_code: detail.error_code,
          message: detail.message,
          sanitized_text: typeof detail.sanitized_text === "string" ? detail.sanitized_text : "",
          injection_detected: Boolean(detail.injection_detected),
          injection_signals: Array.isArray(detail.injection_signals)
            ? detail.injection_signals.map(String)
            : [],
        });
      }
    }
    throw err;
  }
}
