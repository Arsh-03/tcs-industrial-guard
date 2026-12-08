import { useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  CornerDownRight,
  GitBranch,
  Maximize2,
  PauseCircle,
  RotateCcw,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import type {
  ExtractionErrorDetail,
  ExtractionResult,
  GatewayResponse,
  OrchestrateResponse,
} from "../../types/api";

export interface ExecutionTraceSnapshot {
  rawTicket: string;
  userPrompt: string;
  extraction: ExtractionResult | null;
  room1Error: ExtractionErrorDetail | null;
  response: GatewayResponse | null;
  orchestration?: OrchestrateResponse | null;
}

interface MultiTaskTreeWidgetProps {
  trace: ExecutionTraceSnapshot | null;
  onOpenWhiteboard: () => void;
}

export function MultiTaskTreeWidget({
  trace,
  onOpenWhiteboard,
}: MultiTaskTreeWidgetProps) {
  const [expanded, setExpanded] = useState(true);

  if (!trace) return null;

  const { extraction, room1Error, response, orchestration } = trace;

  type TreeNode = {
    id: string;
    label: string;
    decision: string;
    tone: "pass" | "warn" | "block" | "loop";
    indent?: number;
  };

  const nodes: TreeNode[] = [];

  if (room1Error) {
    nodes.push({
      id: "r1",
      label: "Room 1 Ingress",
      decision: room1Error.error_code,
      tone: "block",
    });
  } else if (extraction) {
    nodes.push({
      id: "r1",
      label: "Room 1 Sanitizer",
      decision: extraction.injection_detected ? "DROPPED ATTACK" : "CLEAN",
      tone: extraction.injection_detected ? "warn" : "pass",
    });
    nodes.push({
      id: "r1_json",
      label: `Schema (${extraction.extracted_facts.asset_id})`,
      decision: `${extraction.extracted_facts.value} ${extraction.extracted_facts.unit}`,
      tone: "pass",
      indent: 1,
    });
  }

  if (response) {
    const d = response.decision;
    nodes.push({
      id: "r2",
      label: `Gates 1-4 (${response.proposed_tool?.tool_name ?? "plan"})`,
      decision: d,
      tone:
        d === "EXECUTED"
          ? "pass"
          : d === "PENDING_HITL"
            ? "warn"
            : "block",
    });
  }

  if (orchestration) {
    orchestration.steps.forEach((st, idx) => {
      const isLoopCheck = st.tool_name === "engage_cooling_fans";
      nodes.push({
        id: `orch_${st.step}`,
        label: isLoopCheck
          ? `↺ Loop Check -> ${st.tool_name}`
          : `${st.step}. ${st.tool_name}`,
        decision:
          st.status === "executed"
            ? st.telemetry_after !== null
              ? `${st.telemetry_after}`
              : "OK"
            : "SKIPPED",
        tone: isLoopCheck
          ? st.status === "executed"
            ? "loop"
            : "warn"
          : "pass",
        indent: idx > 0 ? 1 : 0,
      });
    });
  }

  return (
    <aside
      aria-label="Execution Decision Tree"
      className="fixed bottom-4 left-4 z-40 w-80 max-w-[calc(100vw-2rem)] rounded-xl border border-[#CBD5E1] bg-[#FFFFFF]/95 shadow-lg backdrop-blur-sm"
    >
      {/* Header */}
      <div className="flex items-center justify-between border-b border-[#E2E6EC] px-3 py-2">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          className="flex items-center gap-1.5 text-left text-xs font-semibold text-[#12161F]"
        >
          <GitBranch className="h-3.5 w-3.5 text-[#1D4ED8]" strokeWidth={1.75} />
          <span>Execution &amp; Loop-Back Tree</span>
          {expanded ? (
            <ChevronDown className="h-3.5 w-3.5 text-[#5B6475]" />
          ) : (
            <ChevronUp className="h-3.5 w-3.5 text-[#5B6475]" />
          )}
        </button>
        <button
          type="button"
          onClick={onOpenWhiteboard}
          title="Open Full Animated Whiteboard"
          className="inline-flex items-center gap-1 rounded border border-[#E2E6EC] bg-[#F7F8FA] px-2 py-0.5 text-[10px] font-medium text-[#1D4ED8] hover:border-[#1D4ED8]"
        >
          <Maximize2 className="h-3 w-3" />
          Graph
        </button>
      </div>

      {/* Tree Body */}
      {expanded ? (
        <div className="max-h-60 space-y-1 overflow-y-auto p-2.5">
          {nodes.map((n) => {
            const badgeColor =
              n.tone === "pass"
                ? "bg-[#F0FDFA] text-[#0F766E] border-[#99F6E4]"
                : n.tone === "warn"
                  ? "bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]"
                  : n.tone === "loop"
                    ? "bg-[#EFF6FF] text-[#1D4ED8] border-[#BFDBFE]"
                    : "bg-[#FEF2F2] text-[#B91C1C] border-[#FECACA]";

            return (
              <div
                key={n.id}
                className={`flex items-center justify-between gap-2 rounded-lg border border-[#E2E6EC] bg-[#FAFBFD] px-2 py-1.5 text-[11px] ${
                  n.indent ? "ml-3" : ""
                }`}
              >
                <span className="flex min-w-0 items-center gap-1.5 font-medium text-[#12161F]">
                  {n.indent ? (
                    <CornerDownRight className="h-3 w-3 shrink-0 text-[#94A3B8]" />
                  ) : null}
                  {n.tone === "pass" ? (
                    <CheckCircle2 className="h-3 w-3 shrink-0 text-[#0F766E]" />
                  ) : n.tone === "warn" ? (
                    <ShieldAlert className="h-3 w-3 shrink-0 text-[#D97706]" />
                  ) : n.tone === "loop" ? (
                    <RotateCcw className="h-3 w-3 shrink-0 text-[#1D4ED8]" />
                  ) : n.decision === "PENDING_HITL" ? (
                    <PauseCircle className="h-3 w-3 shrink-0 text-[#B45309]" />
                  ) : (
                    <XCircle className="h-3 w-3 shrink-0 text-[#B91C1C]" />
                  )}
                  <span className="truncate">{n.label}</span>
                </span>
                <span
                  className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${badgeColor}`}
                >
                  {n.decision}
                </span>
              </div>
            );
          })}
        </div>
      ) : null}
    </aside>
  );
}
