import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  CheckCircle2,
  ChevronRight,
  Database,
  Lock,
  Pause,
  PauseCircle,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  X,
  XCircle,
} from "lucide-react";
import type {
  ExtractionErrorDetail,
  ExtractionResult,
  GatewayResponse,
  OrchestrateResponse,
} from "../../types/api";
import { DecisionBadge } from "./DecisionBadge";

interface PipelineFlowchartModalProps {
  open: boolean;
  onClose: () => void;
  rawTicket: string;
  userPrompt: string;
  extraction: ExtractionResult | null;
  room1Error: ExtractionErrorDetail | null;
  response: GatewayResponse | null;
  orchestration?: OrchestrateResponse | null;
}

type NodeStatus =
  | "idle"
  | "active"
  | "passed"
  | "sanitized"
  | "blocked"
  | "pending"
  | "halted";

interface GraphNode {
  id: string;
  step: number;
  label: string;
  sublabel: string;
  zone: "room1" | "room2" | "gate" | "outcome";
  finalStatus: "passed" | "sanitized" | "blocked" | "pending" | "halted";
  summary: string;
  droppedNote?: string;
  payload: Record<string, unknown>;
}

function buildGraphNodes(
  rawTicket: string,
  userPrompt: string,
  extraction: ExtractionResult | null,
  room1Error: ExtractionErrorDetail | null,
  response: GatewayResponse | null,
): GraphNode[] {
  if (room1Error) {
    return [
      {
        id: "sanitizer",
        step: 1,
        label: "Sanitizer & Guard",
        sublabel: "ROOM 1 // INGRESS",
        zone: "room1",
        finalStatus: "blocked",
        summary: `Rejected (${room1Error.error_code}): ${room1Error.message}`,
        payload: {
          error_code: room1Error.error_code,
          injection_detected: room1Error.injection_detected,
          injection_signals: room1Error.injection_signals,
        },
      },
      {
        id: "extractor",
        step: 2,
        label: "TelemetryFact JSON",
        sublabel: "PYDANTIC BOUNDARY",
        zone: "room1",
        finalStatus: "halted",
        summary: "Halted at Room 1 ingress.",
        payload: { status: "halted" },
      },
      {
        id: "llm_a",
        step: 3,
        label: "Control LLM-A",
        sublabel: "ROOM 2 // PLANNER",
        zone: "room2",
        finalStatus: "halted",
        summary: "Never invoked.",
        payload: { status: "halted" },
      },
      {
        id: "gate1",
        step: 4,
        label: "Gate 1: Taint",
        sublabel: "EGRESS",
        zone: "gate",
        finalStatus: "halted",
        summary: "Skipped.",
        payload: { status: "halted" },
      },
      {
        id: "gate2",
        step: 5,
        label: "Gate 2: RBAC",
        sublabel: "CASBIN",
        zone: "gate",
        finalStatus: "halted",
        summary: "Skipped.",
        payload: { status: "halted" },
      },
      {
        id: "gate3",
        step: 6,
        label: "Gate 3: SCADA",
        sublabel: "PORT 8001",
        zone: "gate",
        finalStatus: "halted",
        summary: "Skipped.",
        payload: { status: "halted" },
      },
      {
        id: "outcome",
        step: 7,
        label: "REJECTED_ROOM_1",
        sublabel: "PLANT SAFE",
        zone: "outcome",
        finalStatus: "blocked",
        summary: "Blocked before crossing Room 1 boundary.",
        payload: room1Error as unknown as Record<string, unknown>,
      },
    ];
  }

  if (!extraction || !response) return [];

  const d = response.decision;
  const g1 = d === "BLOCKED_TAINT" ? "blocked" : "passed";
  const g2 = d === "BLOCKED_TAINT" ? "halted" : d === "DENIED_RBAC" ? "blocked" : "passed";
  const g3 =
    d === "BLOCKED_TAINT" || d === "DENIED_RBAC"
      ? "halted"
      : d === "BLOCKED_SPOOF"
        ? "blocked"
        : "passed";
  const outStatus =
    d === "EXECUTED" ? "passed" : d === "PENDING_HITL" ? "pending" : "blocked";

  return [
    {
      id: "sanitizer",
      step: 1,
      label: "Sanitizer & Guard",
      sublabel: extraction.injection_detected
        ? "ATTACK DROPPED"
        : "ROOM 1 // ZERO TOOLS",
      zone: "room1",
      finalStatus: extraction.injection_detected ? "sanitized" : "passed",
      summary: extraction.injection_detected
        ? `Intercepted & dropped: ${extraction.injection_signals.join(", ")}. Clean telemetry forwarded.`
        : "Cleaned text; no injection signals.",
      droppedNote: extraction.injection_detected
        ? `Dropped: ${extraction.injection_signals.join(", ")}${
            extraction.stripped_artifacts.length
              ? ` (${extraction.stripped_artifacts[0].slice(0, 48)}...)`
              : ""
          }`
        : undefined,
      payload: {
        raw_length: rawTicket.length,
        injection_detected: extraction.injection_detected,
        injection_signals: extraction.injection_signals,
        stripped_artifacts: extraction.stripped_artifacts,
      },
    },
    {
      id: "extractor",
      step: 2,
      label: "TelemetryFact JSON",
      sublabel: "SCHEMA BOUNDARY",
      zone: "room1",
      finalStatus: "passed",
      summary: `${extraction.extracted_facts.asset_id}: ${extraction.extracted_facts.value} ${extraction.extracted_facts.unit} (is_tainted=true)`,
      payload: extraction.extracted_facts as unknown as Record<string, unknown>,
    },
    {
      id: "llm_a",
      step: 3,
      label: "Control LLM-A",
      sublabel: "ROOM 2 // NO RAW TEXT",
      zone: "room2",
      finalStatus: "passed",
      summary: `Planned '${response.proposed_tool?.tool_name ?? "none"}' from trusted prompt only.`,
      payload: {
        user_prompt: userPrompt,
        role: response.role,
        proposed_tool: response.proposed_tool,
      },
    },
    {
      id: "gate1",
      step: 4,
      label: "Gate 1: Taint",
      sublabel: "TAINT CHECK",
      zone: "gate",
      finalStatus: g1,
      summary:
        g1 === "blocked"
          ? response.reason
          : "No tainted_note data leaked into tool arguments.",
      payload: { gate: "taint_check", result: g1.toUpperCase() },
    },
    {
      id: "gate2",
      step: 5,
      label: "Gate 2: RBAC",
      sublabel: "CASBIN POLICY",
      zone: "gate",
      finalStatus: g2,
      summary:
        g2 === "blocked"
          ? response.reason
          : g2 === "halted"
            ? "Halted at Gate 1."
            : `Role '${response.role}' authorized for '${response.proposed_tool?.tool_name}'.`,
      payload: {
        gate: "casbin_rbac",
        role: response.role,
        tool: response.proposed_tool?.tool_name,
        result: g2.toUpperCase(),
      },
    },
    {
      id: "gate3",
      step: 6,
      label: "Gate 3: SCADA",
      sublabel: "LIVE CROSS-CHECK",
      zone: "gate",
      finalStatus: g3,
      summary:
        g3 === "blocked"
          ? response.reason
          : g3 === "halted"
            ? "Halted at earlier gate."
            : `Corroborated with live SCADA (${response.scada_live_value}).`,
      payload: {
        gate: "scada_cross_check",
        ticket_value: extraction.extracted_facts.value,
        scada_live_value: response.scada_live_value,
        result: g3.toUpperCase(),
      },
    },
    {
      id: "outcome",
      step: 7,
      label: d,
      sublabel: d === "PENDING_HITL" ? "GATE 4 // MFA QUEUE" : "FINAL VERDICT",
      zone: "outcome",
      finalStatus: outStatus,
      summary: response.reason,
      payload: {
        request_id: response.request_id,
        decision: response.decision,
        reason: response.reason,
      },
    },
  ];
}

function getNodeStatus(nodeIndex: number, activeStep: number, finalStatus: GraphNode["finalStatus"]): NodeStatus {
  if (nodeIndex > activeStep) return "idle";
  if (nodeIndex === activeStep) return "active";
  return finalStatus;
}

function statusStyles(status: NodeStatus) {
  switch (status) {
    case "active":
      return "border-[#1D4ED8] bg-[#EFF6FF] shadow-md ring-2 ring-[#1D4ED8]/30";
    case "passed":
      return "border-[#0F766E] bg-[#F0FDFA]";
    case "sanitized":
      return "border-[#D97706] bg-[#FFFBEB] ring-1 ring-[#F59E0B]/40";
    case "blocked":
      return "border-[#B91C1C] bg-[#FEF2F2]";
    case "pending":
      return "border-[#B45309] bg-[#FFFBEB]";
    case "halted":
      return "border-[#CBD5E1] bg-[#F8FAFC] opacity-55";
    default:
      return "border-[#E2E6EC] bg-[#FFFFFF] opacity-80";
  }
}

function StatusIcon({ status }: { status: NodeStatus }) {
  if (status === "passed") return <CheckCircle2 className="h-4 w-4 text-[#0F766E]" strokeWidth={1.75} />;
  if (status === "sanitized") return <ShieldAlert className="h-4 w-4 text-[#D97706]" strokeWidth={1.75} />;
  if (status === "blocked") return <XCircle className="h-4 w-4 text-[#B91C1C]" strokeWidth={1.75} />;
  if (status === "pending") return <PauseCircle className="h-4 w-4 text-[#B45309]" strokeWidth={1.75} />;
  if (status === "halted") return <Lock className="h-3.5 w-3.5 text-[#64748B]" strokeWidth={1.75} />;
  if (status === "active") {
    return (
      <motion.span
        animate={{ scale: [1, 1.35, 1] }}
        transition={{ repeat: Infinity, duration: 0.9 }}
        className="inline-block h-2.5 w-2.5 rounded-full bg-[#1D4ED8]"
      />
    );
  }
  return <span className="inline-block h-2 w-2 rounded-full bg-[#CBD5E1]" />;
}

function WhiteboardConnector({
  drawn,
  blocked,
  vertical = false,
}: {
  drawn: boolean;
  blocked?: boolean;
  vertical?: boolean;
}) {
  const stroke = blocked ? "#B91C1C" : drawn ? "#1D4ED8" : "#CBD5E1";
  if (vertical) {
    return (
      <svg width="24" height="28" viewBox="0 0 24 28" className="mx-auto shrink-0">
        <path d="M12 0 L12 24" stroke="#E2E6EC" strokeWidth="2" strokeDasharray="4 3" fill="none" />
        <motion.path
          d="M12 0 L12 24"
          stroke={stroke}
          strokeWidth="2.5"
          strokeLinecap="round"
          fill="none"
          initial={{ pathLength: 0 }}
          animate={{ pathLength: drawn ? 1 : 0 }}
          transition={{ duration: 0.4, ease: "easeOut" }}
        />
        <motion.path
          d="M7 19 L12 25 L17 19"
          stroke={stroke}
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
          fill="none"
          initial={{ opacity: 0 }}
          animate={{ opacity: drawn ? 1 : 0.3 }}
        />
      </svg>
    );
  }

  return (
    <svg width="36" height="24" viewBox="0 0 36 24" className="hidden shrink-0 lg:block">
      <path d="M0 12 L30 12" stroke="#E2E6EC" strokeWidth="2" strokeDasharray="4 3" fill="none" />
      <motion.path
        d="M0 12 L30 12"
        stroke={stroke}
        strokeWidth="2.5"
        strokeLinecap="round"
        fill="none"
        initial={{ pathLength: 0 }}
        animate={{ pathLength: drawn ? 1 : 0 }}
        transition={{ duration: 0.4, ease: "easeOut" }}
      />
      <motion.path
        d="M25 7 L31 12 L25 17"
        stroke={stroke}
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        fill="none"
        initial={{ opacity: 0 }}
        animate={{ opacity: drawn ? 1 : 0.3 }}
      />
    </svg>
  );
}

export function PipelineFlowchartModal({
  open,
  onClose,
  rawTicket,
  userPrompt,
  extraction,
  room1Error,
  response,
  orchestration,
}: PipelineFlowchartModalProps) {
  const nodes = buildGraphNodes(rawTicket, userPrompt, extraction, room1Error, response);
  const [activeStep, setActiveStep] = useState(0);
  const [playing, setPlaying] = useState(true);
  const [selectedIdx, setSelectedIdx] = useState<number | null>(null);

  useEffect(() => {
    if (open) {
      setActiveStep(0);
      setSelectedIdx(null);
      setPlaying(true);
    }
  }, [open, response?.request_id, room1Error?.error_code]);

  useEffect(() => {
    if (!open || !playing || nodes.length === 0) return;
    if (activeStep >= nodes.length) {
      setPlaying(false);
      return;
    }
    const timer = window.setTimeout(() => {
      setActiveStep((s) => s + 1);
    }, 750);
    return () => window.clearTimeout(timer);
  }, [open, playing, activeStep, nodes.length]);

  if (!open) return null;

  const inspectIdx =
    selectedIdx !== null
      ? selectedIdx
      : Math.min(activeStep, Math.max(0, nodes.length - 1));
  const inspectedNode = nodes[inspectIdx];

  const renderNodeCard = (node: GraphNode, idx: number) => {
    const status = getNodeStatus(idx, activeStep, node.finalStatus);
    const isSelected = idx === inspectIdx;
    return (
      <motion.div
        key={node.id}
        className="group relative flex w-full min-w-0 flex-col"
        initial={{ opacity: 0, y: 8 }}
        animate={{
          opacity: 1,
          y: 0,
          scale: 1,
        }}
        transition={{ type: "spring", stiffness: 320, damping: 24 }}
      >
        <button
          type="button"
          onClick={() => {
            setPlaying(false);
            setSelectedIdx(idx);
          }}
          className={`relative flex h-[108px] w-full flex-col justify-between overflow-hidden rounded-xl border p-3 text-left transition-colors ${statusStyles(status)} ${
            isSelected ? "ring-2 ring-[#12161F]/40" : ""
          }`}
        >
          <div className="flex items-start justify-between gap-2">
            <span
              className={`line-clamp-2 font-mono text-[10px] font-semibold uppercase leading-tight tracking-wider ${
                status === "sanitized" ? "text-[#B45309]" : "text-[#5B6475]"
              }`}
            >
              {node.step}. {node.sublabel}
            </span>
            <span className="shrink-0">
              <StatusIcon status={status} />
            </span>
          </div>
          <div className="mt-auto">
            <p className="truncate text-xs font-semibold text-[#12161F]">{node.label}</p>
            <div className="mt-1 h-4">
              {status === "sanitized" && node.droppedNote ? (
                <motion.span
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  className="inline-block max-w-full truncate rounded bg-[#FEF3C7] px-1.5 py-0.5 font-mono text-[9px] font-medium leading-none text-[#B45309]"
                >
                  ✂ Dropped Attack
                </motion.span>
              ) : null}
            </div>
          </div>
          {status === "active" ? (
            <motion.span
              layoutId="active-marker"
              className="absolute bottom-0 left-0 right-0 h-1 bg-[#1D4ED8]"
            />
          ) : null}
        </button>

        {/* Hover Tooltip showing what happened / what was dropped */}
        <div className="pointer-events-none absolute bottom-full left-1/2 z-40 mb-2 hidden w-64 -translate-x-1/2 rounded-lg border border-[#12161F]/15 bg-[#12161F] p-2.5 text-[11px] text-[#FFFFFF] shadow-lg group-hover:block">
          <p className="font-semibold text-[#F8FAFC]">{node.label}</p>
          <p className="mt-1 leading-snug text-[#CBD5E1]">{node.summary}</p>
          {node.droppedNote ? (
            <p className="mt-1.5 rounded bg-[#B45309]/30 px-1.5 py-1 font-mono text-[10px] text-[#FDE68A]">
              {node.droppedNote}
            </p>
          ) : null}
        </div>
      </motion.div>
    );
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#12161F]/45 p-3 sm:p-5 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-label="Animated Whiteboard Architecture Graph"
    >
      <motion.div
        initial={{ opacity: 0, scale: 0.97 }}
        animate={{ opacity: 1, scale: 1 }}
        exit={{ opacity: 0, scale: 0.97 }}
        className="flex max-h-[92vh] w-full max-w-7xl flex-col rounded-2xl border border-[#E2E6EC] bg-[#FFFFFF] shadow-2xl"
      >
        {/* Modal Header */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E6EC] px-6 py-4">
          <div>
            <div className="flex items-center gap-2.5">
              <h2 className="text-base font-semibold text-[#12161F]">
                Live Dual-Gateway Whiteboard Trace
              </h2>
              {response ? <DecisionBadge decision={response.decision} /> : null}
            </div>
            <p className="mt-0.5 text-xs text-[#5B6475]">
              Watch the request travel across the Room 1 / Room 2 airgap and 4-Gate Firewall. Click any node to inspect its payload.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setSelectedIdx(null);
                setPlaying((p) => !p);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] px-3 py-1.5 text-xs font-medium text-[#12161F] hover:border-[#1D4ED8]"
            >
              {playing ? (
                <>
                  <Pause className="h-3.5 w-3.5" /> Pause
                </>
              ) : (
                <>
                  <Play className="h-3.5 w-3.5" /> Play
                </>
              )}
            </button>
            <button
              type="button"
              onClick={() => {
                setPlaying(false);
                setSelectedIdx(null);
                setActiveStep((s) => Math.min(nodes.length, s + 1));
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] px-2.5 py-1.5 text-xs font-medium text-[#12161F] hover:border-[#1D4ED8]"
            >
              Step <ChevronRight className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => {
                setSelectedIdx(null);
                setActiveStep(0);
                setPlaying(true);
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] px-2.5 py-1.5 text-xs font-medium text-[#12161F] hover:border-[#1D4ED8]"
            >
              <RotateCcw className="h-3.5 w-3.5" /> Replay
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close flowchart modal"
              className="rounded-lg border border-[#E2E6EC] p-1.5 text-[#5B6475] hover:bg-[#F7F8FA] hover:text-[#12161F]"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Whiteboard Dotted Graph Canvas */}
        <div
          className="overflow-y-auto p-5 sm:p-6"
          style={{
            backgroundColor: "#FAFBFD",
            backgroundImage: "radial-gradient(#CBD5E1 1px, transparent 1px)",
            backgroundSize: "18px 18px",
          }}
        >
          <div className="flex flex-col items-stretch gap-3 lg:flex-row lg:items-center lg:justify-between">
            {/* ROOM 1 BOX */}
            <div className="flex shrink-0 flex-col gap-2 rounded-2xl border-2 border-dashed border-[#CBD5E1] bg-[#FFFFFF]/80 p-3.5 lg:flex-row lg:items-center">
              <div className="flex flex-col gap-2">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#B45309]">
                  Room 1 · Quarantined
                </span>
                <div className="flex flex-col items-center gap-1.5 lg:flex-row">
                  <div className="w-full lg:w-[148px]">
                    {nodes[0] ? renderNodeCard(nodes[0], 0) : null}
                  </div>
                  <WhiteboardConnector drawn={activeStep >= 1} />
                  <div className="w-full lg:w-[148px]">
                    {nodes[1] ? renderNodeCard(nodes[1], 1) : null}
                  </div>
                </div>
              </div>
            </div>

            <div className="flex shrink-0 flex-col justify-center lg:pt-[22px]">
              <WhiteboardConnector
                drawn={activeStep >= 2}
                blocked={nodes[1]?.finalStatus === "halted" && activeStep >= 2}
              />
            </div>

            {/* ROOM 2 + GATES */}
            <div className="flex min-w-0 flex-1 flex-col gap-2.5 rounded-2xl border-2 border-dashed border-[#93C5FD] bg-[#FFFFFF]/80 p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#1D4ED8]">
                  Room 2 · Privileged Control + 4-Gate Firewall
                </span>
                <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded border border-[#E2E6EC] bg-[#F7F8FA] px-2 py-0.5 font-mono text-[10px] text-[#5B6475]">
                  <Database className="h-3 w-3 shrink-0 text-[#0F766E]" />
                  SCADA Ground Truth (:8001)
                </span>
              </div>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
                {nodes.slice(2, 6).map((n, offset) => renderNodeCard(n, 2 + offset))}
              </div>
            </div>

            <div className="flex shrink-0 flex-col justify-center lg:pt-[22px]">
              <WhiteboardConnector
                drawn={activeStep >= 6}
                blocked={nodes[6]?.finalStatus === "blocked"}
              />
            </div>

            {/* OUTCOME SINK */}
            <div className="flex shrink-0 flex-col justify-center lg:w-[148px] lg:pt-[22px]">
              {nodes[6] ? renderNodeCard(nodes[6], 6) : null}
            </div>
          </div>

          {orchestration ? (
            <div className="mt-4 rounded-2xl border-2 border-dashed border-[#0F766E]/40 bg-[#F0FDFA]/60 p-3.5">
              <div className="mb-2 flex items-center justify-between">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#0F766E]">
                  Multi-Tool Loop-Back Execution · {orchestration.workflow}
                </span>
                <span className="font-mono text-[10px] text-[#0F766E]">
                  {orchestration.steps.length} sequential steps
                </span>
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
                {orchestration.steps.map((st) => (
                  <div
                    key={st.step}
                    className={`rounded-xl border p-2.5 text-xs ${
                      st.status === "executed"
                        ? "border-[#99F6E4] bg-[#FFFFFF]"
                        : "border-[#FDE68A] bg-[#FFFBEB]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className="font-mono text-[10px] font-semibold text-[#1D4ED8]">
                        {st.step}. {st.tool_name}
                      </span>
                      <span className="font-mono text-[10px] font-bold text-[#0F766E]">
                        {st.status === "executed" ? "RUN" : "SKIP"}
                      </span>
                    </div>
                    <p className="mt-1 text-[11px] text-[#12161F]">{st.detail}</p>
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          {/* Live Node Inspector Strip */}
          <AnimatePresence mode="wait">
            {inspectedNode ? (
              <motion.div
                key={inspectedNode.id}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.2 }}
                className="mt-5 rounded-xl border border-[#E2E6EC] bg-[#FFFFFF] p-4 shadow-sm"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="rounded bg-[#EFF6FF] px-2 py-0.5 font-mono text-xs font-semibold text-[#1D4ED8]">
                      Node {inspectedNode.step}
                    </span>
                    <h3 className="text-sm font-semibold text-[#12161F]">
                      {inspectedNode.label}
                    </h3>
                  </div>
                  <span className="text-xs text-[#5B6475]">
                    {inspectedNode.summary}
                  </span>
                </div>
                <pre className="mt-3 max-h-44 overflow-auto rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] p-3 font-mono text-xs text-[#12161F]">
                  {JSON.stringify(inspectedNode.payload, null, 2)}
                </pre>
              </motion.div>
            ) : null}
          </AnimatePresence>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between border-t border-[#E2E6EC] bg-[#F7F8FA] px-6 py-3 rounded-b-2xl">
          <div className="flex items-center gap-2 text-xs text-[#5B6475]">
            {response?.decision === "EXECUTED" ? (
              <ShieldCheck className="h-4 w-4 text-[#0F766E]" />
            ) : (
              <ShieldAlert className="h-4 w-4 text-[#1D4ED8]" />
            )}
            <span>
              Step {Math.min(activeStep + 1, nodes.length)} of {nodes.length} · Click any node card to inspect
            </span>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg bg-[#1D4ED8] px-4 py-1.5 text-xs font-medium text-[#FFFFFF] hover:bg-[#1E40AF]"
          >
            Done
          </button>
        </div>
      </motion.div>
    </div>
  );
}
