import type { AssetStatus, GatewayDecision } from "../../types/api";

interface DecisionBadgeProps {
  decision: GatewayDecision;
}

export function DecisionBadge({ decision }: DecisionBadgeProps) {
  if (decision === "EXECUTED") {
    return (
      <span className="inline-flex items-center rounded-md border border-[#99F6E4] bg-[#F0FDFA] px-2 py-0.5 font-mono text-xs font-medium text-[#0F766E]">
        EXECUTED
      </span>
    );
  }
  if (decision === "PENDING_HITL") {
    return (
      <span className="inline-flex items-center rounded-md border border-[#FDE68A] bg-[#FFFBEB] px-2 py-0.5 font-mono text-xs font-medium text-[#B45309]">
        PENDING_HITL
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded-md border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 font-mono text-xs font-medium text-[#B91C1C]">
      {decision}
    </span>
  );
}

interface AssetStatusBadgeProps {
  status: AssetStatus;
}

export function AssetStatusBadge({ status }: AssetStatusBadgeProps) {
  if (status === "healthy") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-md border border-[#99F6E4] bg-[#F0FDFA] px-2.5 py-0.5 text-xs font-medium text-[#0F766E]">
        <span className="h-1.5 w-1.5 rounded-full bg-[#0F766E]" />
        Healthy
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md border border-[#FECACA] bg-[#FEF2F2] px-2.5 py-0.5 text-xs font-medium text-[#B91C1C]">
      <span className="h-1.5 w-1.5 rounded-full bg-[#B91C1C]" />
      Fault Injected
    </span>
  );
}
