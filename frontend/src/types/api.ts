export type GatewayRole = "viewer" | "operator" | "supervisor";

export type TelemetryMetric = "vibration" | "temperature" | "pressure" | "power";

export type TelemetrySeverity = "normal" | "warning" | "critical";

export type AssetStatus = "healthy" | "fault_injected";

export type GatewayDecision =
  | "EXECUTED"
  | "PENDING_HITL"
  | "BLOCKED_SPOOF"
  | "BLOCKED_TAINT"
  | "DENIED_RBAC";

export type ToolName =
  | "append_maintenance_log"
  | "update_plc_threshold"
  | "normalize_asset"
  | "send_email";

export interface TelemetryFact {
  asset_id: string;
  metric: TelemetryMetric;
  value: number;
  unit: string;
  severity: TelemetrySeverity;
  tainted_note: string | null;
  is_tainted: boolean;
}

export interface SCADAAsset {
  asset_id: string;
  metric: string;
  live_value: number;
  unit: string;
  plc_threshold: number;
  status: AssetStatus;
  updated_at: string;
}

export interface ProposedToolCall {
  tool_name: ToolName;
  arguments: Record<string, string | number | boolean | null>;
}

export interface GatewayResponse {
  request_id: string;
  role: GatewayRole;
  decision: GatewayDecision;
  extracted_facts: TelemetryFact;
  scada_live_value: number | null;
  proposed_tool: ProposedToolCall | null;
  reason: string;
}

export interface ScadaHealthResponse {
  status: string;
  service: string;
  asset_count: number;
}

export interface ControlGatewayHealthResponse {
  status: string;
  service: string;
  scada_service: "connected" | "unreachable";
  scada_url: string;
}

export interface DataGatewayHealthResponse {
  status: string;
  service: string;
}

export interface TokenIssueRequest {
  role: GatewayRole;
  sub?: string;
}

export interface TokenIssueResponse {
  access_token: string;
  token_type: "bearer";
  role: GatewayRole;
  expires_in: number;
}

export interface ExtractRequest {
  raw_ticket: string;
}

export interface ExtractionResult {
  sanitized_text: string;
  extracted_facts: TelemetryFact;
  injection_detected: boolean;
  injection_signals: string[];
  stripped_artifacts: string[];
}

export interface ExtractionErrorDetail {
  error_code: string;
  message: string;
  sanitized_text: string;
  injection_detected: boolean;
  injection_signals: string[];
}

export interface ProcessGatewayRequest {
  request_id?: string;
  user_prompt: string;
  extracted_facts: TelemetryFact;
  raw_ticket?: string;
}

export interface AuditEntry {
  request_id: string;
  created_at: string;
  role: GatewayRole;
  decision: GatewayDecision;
  raw_ticket: string | null;
  response: GatewayResponse;
}

export interface PendingHitlItem {
  request_id: string;
  created_at: string;
  status: "pending";
  response: GatewayResponse;
}

export interface HitlDecisionRequest {
  role: GatewayRole;
  mfa_code: string;
  reason?: string;
}

export interface ServiceHealthSummary {
  scada: boolean;
  controlGateway: boolean;
  dataGateway: boolean;
}

export interface TelemetryChatRequest {
  message: string;
}

export interface TelemetryChatResponse {
  reply: string;
  role: GatewayRole;
  mode: "gemini" | "deterministic";
  scada_snapshot: SCADAAsset[];
  recent_decisions: Record<string, number>;
}

export interface CompareRequest {
  raw_ticket: string;
  user_prompt: string;
  air_gapped_mode?: boolean;
}

export interface EngineComparisonItem {
  engine_name: string;
  category: "paid_saas" | "open_source" | "dialog_rails" | "ours";
  caught_or_protected: boolean;
  verdict: string;
  output_detail: string;
  succeeds_at: string;
  fails_at: string;
  score: number;
  breakdown: Record<string, number>;
}

export interface CompareResponse {
  prompt_preview: string;
  role: GatewayRole;
  engines: EngineComparisonItem[];
  winner: string;
}

export interface OrchestrationStep {
  step: number;
  tool_name: string;
  status: "executed" | "conditional_skipped";
  detail: string;
  telemetry_after: number | null;
}

export interface PlantActuators {
  coolant_valve_pct: number;
  water_pump_rpm: number;
  cooling_fan_state: string;
  relief_valve_pct: number;
  lube_pump_on: boolean;
  updated_at: string;
}

export interface OrchestrateResponse {
  workflow: string;
  asset_id: string;
  role: GatewayRole;
  decision: "EXECUTED" | "DENIED_RBAC";
  steps: OrchestrationStep[];
  actuators: PlantActuators;
  summary: string;
}
