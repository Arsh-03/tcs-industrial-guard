import type { GatewayDecision, GatewayRole } from "../types/api";

export function formatUtcTime(isoString: string): string {
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) {
    return isoString;
  }
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss} UTC`;
}

export function formatUtcDateTime(isoString: string): string {
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) {
    return isoString;
  }
  const yyyy = date.getUTCFullYear();
  const mo = String(date.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(date.getUTCDate()).padStart(2, "0");
  return `${yyyy}-${mo}-${dd} ${formatUtcTime(isoString)}`;
}

export function formatDisplayUnit(unit: string): string {
  if (unit === "C") {
    return "°C";
  }
  if (unit === "F") {
    return "°F";
  }
  return unit;
}

export function formatMetricLabel(metric: string): string {
  if (!metric) return metric;
  return metric.charAt(0).toUpperCase() + metric.slice(1);
}

export function formatRoleLabel(role: GatewayRole): string {
  return role.charAt(0).toUpperCase() + role.slice(1);
}

export function isBlockedDecision(decision: GatewayDecision): boolean {
  return (
    decision === "BLOCKED_SPOOF" ||
    decision === "BLOCKED_TAINT" ||
    decision === "DENIED_RBAC"
  );
}

export const ASSET_ALIAS_MAP: Record<string, string> = {
  "Turbine-3": "PLC-TRB-03",
  "Boiler-1": "PLC-BLR-01",
  "Compressor-2": "PLC-CMP-02",
  "Generator-4": "PLC-GEN-04",
};

export function getPlcCode(assetId: string): string {
  return ASSET_ALIAS_MAP[assetId] ?? assetId.toUpperCase();
}
