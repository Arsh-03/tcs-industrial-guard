import { ShieldCheck } from "lucide-react";
import type { GatewayRole, ServiceHealthSummary } from "../../types/api";

interface AppHeaderProps {
  health: ServiceHealthSummary;
  activeRole: GatewayRole;
  roleLoading: boolean;
  onSelectRole: (role: GatewayRole) => void;
}

const ROLES: Array<{ id: GatewayRole; label: string }> = [
  { id: "viewer", label: "Viewer" },
  { id: "operator", label: "Operator" },
  { id: "supervisor", label: "Supervisor" },
];

export function AppHeader({
  health,
  activeRole,
  roleLoading,
  onSelectRole,
}: AppHeaderProps) {
  const healthyCount = [
    health.scada,
    health.controlGateway,
    health.dataGateway,
  ].filter(Boolean).length;

  let statusColor = "#B91C1C";
  let statusBg = "border-[#FECACA] bg-[#FEF2F2] text-[#B91C1C]";
  let statusLabel = "Backend Disconnected";

  if (healthyCount === 3) {
    statusColor = "#0F766E";
    statusBg = "border-[#99F6E4] bg-[#F0FDFA] text-[#0F766E]";
    statusLabel = "SCADA & Gateways Connected";
  } else if (healthyCount > 0) {
    statusColor = "#B45309";
    statusBg = "border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]";
    statusLabel = "Degraded Service Link";
  }

  return (
    <header className="sticky top-0 z-30 flex h-14 w-full shrink-0 items-center justify-between border-b border-[#E2E6EC] bg-[#FFFFFF] px-4 sm:px-6">
      {/* Left Brand Wordmark */}
      <div className="flex items-center gap-2.5">
        <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] text-[#1D4ED8]">
          <ShieldCheck className="h-4 w-4" strokeWidth={1.75} />
        </div>
        <div className="flex items-baseline gap-2">
          <span className="text-base font-semibold tracking-tight text-[#12161F]">
            IndustrialGuard
          </span>
          <span className="hidden font-mono text-xs text-[#5B6475] sm:inline">
            OT / SCADA Guardrail
          </span>
        </div>
      </div>

      {/* Right Status Pill & 3-State Role Switcher */}
      <div className="flex items-center gap-3 sm:gap-4">
        <div
          className={`hidden items-center gap-2 rounded-lg border px-2.5 py-1 text-xs font-medium lg:inline-flex ${statusBg}`}
          title={`SCADA (8001): ${health.scada ? "UP" : "DOWN"} | Control (8000): ${
            health.controlGateway ? "UP" : "DOWN"
          } | Data (8002): ${health.dataGateway ? "UP" : "DOWN"}`}
        >
          <span
            className="h-2 w-2 rounded-full"
            style={{ backgroundColor: statusColor }}
          />
          <span>{statusLabel}</span>
          <span className="font-mono text-[11px] opacity-80 tabular-nums">
            ({healthyCount}/3: 8001·8000·8002)
          </span>
        </div>

        {/* Compact mobile health dot */}
        <div
          className={`inline-flex items-center gap-1.5 rounded-lg border px-2 py-1 text-xs font-medium lg:hidden ${statusBg}`}
          title={statusLabel}
        >
          <span
            className="h-2 w-2 rounded-full"
            style={{ backgroundColor: statusColor }}
          />
          <span className="font-mono text-[11px] tabular-nums">
            {healthyCount}/3
          </span>
        </div>

        <div
          role="group"
          aria-label="Role Switcher"
          className="inline-flex items-center rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] p-0.5"
        >
          {ROLES.map((r) => {
            const selected = activeRole === r.id;
            return (
              <button
                key={r.id}
                type="button"
                aria-pressed={selected}
                disabled={roleLoading}
                onClick={() => onSelectRole(r.id)}
                className={`rounded-md px-2.5 py-1 text-xs transition-colors focus:outline-none focus:ring-2 focus:ring-[#1D4ED8] ${
                  selected
                    ? "border border-[#E2E6EC] bg-[#FFFFFF] font-semibold text-[#1D4ED8]"
                    : "border border-transparent font-medium text-[#5B6475] hover:text-[#12161F]"
                }`}
              >
                {r.label}
              </button>
            );
          })}
        </div>
      </div>
    </header>
  );
}
