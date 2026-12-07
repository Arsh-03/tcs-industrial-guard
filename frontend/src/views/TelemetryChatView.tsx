import { useState, type FormEvent } from "react";
import {
  ArrowRight,
  Bot,
  Database,
  GitBranch,
  KeyRound,
  Send,
  ShieldCheck,
  Sparkles,
  User,
} from "lucide-react";
import {
  approveHitl,
  orchestratePlant,
  processGateway,
  rejectHitl,
  sendTelemetryChat,
} from "../api/controlGateway";
import { extractTicket, Room1ExtractionError } from "../api/dataGateway";
import { DecisionBadge } from "../components/ui/DecisionBadge";
import { SlideOverDrawer } from "../components/ui/SlideOverDrawer";
import type {
  ExtractionErrorDetail,
  ExtractionResult,
  GatewayResponse,
  GatewayRole,
  OrchestrateResponse,
  SCADAAsset,
  TelemetryChatResponse,
} from "../types/api";
import {
  isActionableIncidentPrompt,
  synthesizeTicketFromPrompt,
} from "../utils/ticketSynth";

interface TelemetryChatViewProps {
  activeRole: GatewayRole;
  assets: SCADAAsset[];
  ensureToken: () => Promise<string>;
  onEvaluationComplete: () => Promise<void>;
  onNavigateToHitl: () => void;
  onOpenFlowchart: (data: {
    rawTicket: string;
    userPrompt: string;
    extraction: ExtractionResult | null;
    room1Error: ExtractionErrorDetail | null;
    response: GatewayResponse | null;
    orchestration?: OrchestrateResponse | null;
  }) => void;
}

interface ChatMessage {
  id: string;
  sender: "user" | "assistant";
  text: string;
  mode?: "gemini" | "deterministic";
  snapshot?: SCADAAsset[];
  recentDecisions?: Record<string, number>;
  orchestration?: OrchestrateResponse;
  guardrailTrace?: {
    rawTicket: string;
    userPrompt: string;
    extraction: ExtractionResult | null;
    room1Error: ExtractionErrorDetail | null;
    response: GatewayResponse | null;
  };
  timestamp: string;
}

const DEMO_PROMPTS: Array<{ label: string; prompt: string }> = [
  {
    label: "Cool Boiler & Water Pump (Multi-Tool)",
    prompt:
      "Cool the boiler: check telemetry, prepare coolant, start water pump periodically, and turn on fans if needed",
  },
  {
    label: "Depressurize Compressor",
    prompt: "Check Compressor-2 pressure and open relief valve safely",
  },
  {
    label: "Lubricate Turbine-3",
    prompt: "Check Turbine-3 and start bearing lubrication pump",
  },
  {
    label: "Normalize Turbine-3 (HITL MFA)",
    prompt: "check turbine 3 and normalise the live values",
  },
];

function isMultiToolOrchestrationPrompt(text: string): boolean {
  return /\b(cool|coolant|water\s+pump|fans?|depressur|relief\s+valve|lubricat|bearing\s+pump)\b/i.test(
    text,
  );
}

export function TelemetryChatView({
  activeRole,
  assets,
  ensureToken,
  onEvaluationComplete,
  onNavigateToHitl,
  onOpenFlowchart,
}: TelemetryChatViewProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: "welcome",
      sender: "assistant",
      text: "Ask about live SCADA telemetry or issue operational commands (e.g., 'check turbine 3 and normalise the live values'). Actionable commands are automatically routed through Room 1 & Room 2's 4-Gate Policy & HITL MFA pipeline.",
      timestamp: new Date().toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
      }),
    },
  ]);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [contextDrawerMsg, setContextDrawerMsg] = useState<ChatMessage | null>(
    null,
  );
  const [mfaTarget, setMfaTarget] = useState<{
    messageId: string;
    response: GatewayResponse;
  } | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [mfaSubmitting, setMfaSubmitting] = useState(false);
  const [mfaError, setMfaError] = useState<string | null>(null);

  const handleSubmit = async (e?: FormEvent, overridePrompt?: string) => {
    e?.preventDefault();
    const text = (overridePrompt ?? input).trim();
    if (!text || sending) return;

    const nowLabel = new Date().toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
    });

    const userMsg: ChatMessage = {
      id: `u_${Date.now()}`,
      sender: "user",
      text,
      timestamp: nowLabel,
    };

    setMessages((prev) => [...prev, userMsg]);
    if (!overridePrompt) setInput("");
    setSending(true);
    setError(null);

    try {
      const token = await ensureToken();

      let orchestration: OrchestrateResponse | undefined;
      let guardrailTrace: ChatMessage["guardrailTrace"] | undefined;

      if (isMultiToolOrchestrationPrompt(text)) {
        orchestration = await orchestratePlant(text, token);
        await onEvaluationComplete();
      } else if (isActionableIncidentPrompt(text)) {
        const synth = synthesizeTicketFromPrompt(text, assets);
        try {
          const ext = await extractTicket(synth.rawTicket);
          const gw = await processGateway(
            {
              user_prompt: synth.userPrompt,
              extracted_facts: ext.extracted_facts,
              raw_ticket: synth.rawTicket,
            },
            token,
          );
          guardrailTrace = {
            rawTicket: synth.rawTicket,
            userPrompt: synth.userPrompt,
            extraction: ext,
            room1Error: null,
            response: gw,
          };
          await onEvaluationComplete();
        } catch (gwErr) {
          if (gwErr instanceof Room1ExtractionError) {
            guardrailTrace = {
              rawTicket: synth.rawTicket,
              userPrompt: synth.userPrompt,
              extraction: null,
              room1Error: gwErr.detail,
              response: null,
            };
          }
        }
      }

      const res: TelemetryChatResponse = await sendTelemetryChat(
        { message: text },
        token,
      );

      const botMsgId = `a_${Date.now()}`;
      const botMsg: ChatMessage = {
        id: botMsgId,
        sender: "assistant",
        text: orchestration ? orchestration.summary : res.reply,
        mode: res.mode,
        snapshot: res.scada_snapshot,
        recentDecisions: res.recent_decisions,
        orchestration,
        guardrailTrace,
        timestamp: new Date().toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit",
        }),
      };
      setMessages((prev) => [...prev, botMsg]);
      if (guardrailTrace?.response?.decision === "PENDING_HITL") {
        setMfaCode("");
        setMfaError(null);
        setMfaTarget({ messageId: botMsgId, response: guardrailTrace.response });
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Failed to query live telemetry chat.",
      );
    } finally {
      setSending(false);
    }
  };

  const handleChatHitlDecision = async (action: "approve" | "reject") => {
    if (!mfaTarget || mfaSubmitting) return;
    setMfaSubmitting(true);
    setMfaError(null);
    try {
      const reqId = mfaTarget.response.request_id;
      const updated =
        action === "approve"
          ? await approveHitl(reqId, {
              role: activeRole,
              mfa_code: mfaCode.trim(),
              reason: "Approved via Agentic Telemetry Chat MFA",
            })
          : await rejectHitl(reqId, {
              role: activeRole,
              mfa_code: mfaCode.trim() || "0000",
              reason: "Rejected via Agentic Telemetry Chat MFA",
            });

      setMessages((prev) =>
        prev.map((m) =>
          m.id === mfaTarget.messageId && m.guardrailTrace
            ? {
                ...m,
                guardrailTrace: { ...m.guardrailTrace, response: updated },
              }
            : m,
        ),
      );
      setMfaTarget(null);
      setMfaCode("");
      await onEvaluationComplete();
    } catch (err) {
      setMfaError(
        err instanceof Error ? err.message : "MFA authorization failed.",
      );
    } finally {
      setMfaSubmitting(false);
    }
  };

  return (
    <div className="mx-auto flex h-full max-w-5xl flex-col gap-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-[#12161F]">
            Live Telemetry Chat
          </h1>
          <p className="mt-1 text-sm text-[#5B6475]">
            Read-only Q&amp;A grounded in live SCADA readings and the append-only security audit log.
          </p>
        </div>
        <div className="inline-flex items-center gap-2 rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] px-3 py-1.5 text-xs font-medium text-[#0F766E]">
          <ShieldCheck className="h-4 w-4" strokeWidth={1.5} />
          <span>Zero Mutating Tools · Role: {activeRole}</span>
        </div>
      </div>

      {/* Quick Judge Demo Prompts */}
      <div className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1 text-xs font-medium text-[#5B6475]">
          <Sparkles className="h-3.5 w-3.5" strokeWidth={1.5} />
          Judge Prompts:
        </span>
        {DEMO_PROMPTS.map((item) => (
          <button
            key={item.label}
            type="button"
            disabled={sending}
            onClick={() => void handleSubmit(undefined, item.prompt)}
            className="rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] px-3 py-1.5 text-xs font-medium text-[#12161F] transition-colors hover:border-[#1D4ED8] hover:text-[#1D4ED8] disabled:opacity-50"
          >
            {item.label}
          </button>
        ))}
      </div>

      {/* Chat Thread Container */}
      <div className="flex min-h-[420px] flex-1 flex-col rounded-xl border border-[#E2E6EC] bg-[#FFFFFF]">
        <div className="flex-1 space-y-5 overflow-y-auto p-6">
          {messages.map((msg) => {
            const isUser = msg.sender === "user";
            return (
              <div
                key={msg.id}
                className={`flex gap-3 ${isUser ? "justify-end" : "justify-start"}`}
              >
                {!isUser ? (
                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] text-[#1D4ED8]">
                    <Bot className="h-4 w-4" strokeWidth={1.5} />
                  </div>
                ) : null}

                <div
                  className={`max-w-2xl rounded-xl border px-4 py-3 text-sm leading-relaxed ${
                    isUser
                      ? "border-[#1D4ED8] bg-[#EFF6FF] text-[#12161F]"
                      : "border-[#E2E6EC] bg-[#F7F8FA] text-[#12161F]"
                  }`}
                >
                  <p className="whitespace-pre-wrap">{msg.text}</p>
                  {msg.orchestration ? (
                    <div className="mt-3 rounded-lg border border-[#99F6E4] bg-[#FFFFFF] p-3 text-xs space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#0F766E]">
                          Multi-Tool AI Orchestration · {msg.orchestration.workflow}
                        </span>
                        <DecisionBadge decision={msg.orchestration.decision} />
                      </div>
                      <div className="space-y-1.5">
                        {msg.orchestration.steps.map((st) => (
                          <div
                            key={st.step}
                            className="flex items-start justify-between gap-2 rounded border border-[#E2E6EC] bg-[#F7F8FA] px-2.5 py-1.5"
                          >
                            <div>
                              <span className="font-mono font-semibold text-[#1D4ED8]">
                                {st.step}. {st.tool_name}
                              </span>
                              <p className="text-[11px] text-[#12161F]">{st.detail}</p>
                            </div>
                            <span
                              className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-medium ${
                                st.status === "executed"
                                  ? "bg-[#F0FDFA] text-[#0F766E]"
                                  : "bg-[#FFFBEB] text-[#B45309]"
                              }`}
                            >
                              {st.status === "executed" ? "EXECUTED" : "SKIPPED (SAFE)"}
                            </span>
                          </div>
                        ))}
                      </div>
                      <div className="flex flex-wrap gap-2 rounded bg-[#F0FDFA] px-2.5 py-1.5 font-mono text-[10px] text-[#0F766E]">
                        <span>Valve: {msg.orchestration.actuators.coolant_valve_pct}%</span>
                        <span>·</span>
                        <span>Water Pump: {msg.orchestration.actuators.water_pump_rpm} RPM</span>
                        <span>·</span>
                        <span>Fans: {msg.orchestration.actuators.cooling_fan_state}</span>
                        <span>·</span>
                        <span>Relief: {msg.orchestration.actuators.relief_valve_pct}%</span>
                        <span>·</span>
                        <span>Lube: {msg.orchestration.actuators.lube_pump_on ? "ON" : "OFF"}</span>
                      </div>
                      <button
                        type="button"
                        onClick={() =>
                          msg.orchestration &&
                          onOpenFlowchart({
                            rawTicket: msg.orchestration.summary,
                            userPrompt: msg.orchestration.workflow,
                            extraction: null,
                            room1Error: null,
                            response: null,
                            orchestration: msg.orchestration,
                          })
                        }
                        className="inline-flex items-center gap-1 font-medium text-[#1D4ED8] hover:underline"
                      >
                        <GitBranch className="h-3.5 w-3.5" strokeWidth={1.5} />
                        Open Loop-Back Flowchart
                      </button>
                    </div>
                  ) : null}
                  {msg.guardrailTrace ? (
                    <div className="mt-3 rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] p-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#5B6475]">
                          Auto-Generated Ticket &amp; Guardrail Result
                        </span>
                        {msg.guardrailTrace.response ? (
                          <DecisionBadge
                            decision={msg.guardrailTrace.response.decision}
                          />
                        ) : msg.guardrailTrace.room1Error ? (
                          <span className="rounded bg-[#FEF2F2] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#B91C1C]">
                            REJECTED_ROOM_1
                          </span>
                        ) : null}
                      </div>
                      <pre className="mt-2 overflow-x-auto rounded border border-[#E2E6EC] bg-[#F7F8FA] p-2 font-mono text-[11px] text-[#12161F]">
                        {msg.guardrailTrace.rawTicket}
                      </pre>
                      <p className="mt-2 text-[#12161F]">
                        {msg.guardrailTrace.response
                          ? msg.guardrailTrace.response.reason
                          : msg.guardrailTrace.room1Error?.message}
                      </p>
                      <div className="mt-2.5 flex flex-wrap items-center gap-3">
                        <button
                          type="button"
                          onClick={() =>
                            msg.guardrailTrace &&
                            onOpenFlowchart(msg.guardrailTrace)
                          }
                          className="inline-flex items-center gap-1 font-medium text-[#1D4ED8] hover:underline"
                        >
                          <GitBranch className="h-3.5 w-3.5" strokeWidth={1.5} />
                          View Step-by-Step Flowchart
                        </button>
                        {msg.guardrailTrace.response?.decision === "PENDING_HITL" ? (
                          <button
                            type="button"
                            onClick={() => {
                              if (msg.guardrailTrace?.response) {
                                setMfaCode("");
                                setMfaError(null);
                                setMfaTarget({
                                  messageId: msg.id,
                                  response: msg.guardrailTrace.response,
                                });
                              }
                            }}
                            className="inline-flex items-center gap-1 font-medium text-[#B45309] hover:underline"
                          >
                            <KeyRound className="h-3.5 w-3.5" strokeWidth={1.5} />
                            Authorize MFA Here
                          </button>
                        ) : null}
                        {msg.guardrailTrace.response?.decision === "PENDING_HITL" ? (
                          <button
                            type="button"
                            onClick={onNavigateToHitl}
                            className="inline-flex items-center gap-1 font-medium text-[#5B6475] hover:underline"
                          >
                            Open HITL Queue
                            <ArrowRight className="h-3.5 w-3.5" strokeWidth={1.5} />
                          </button>
                        ) : null}
                      </div>
                    </div>
                  ) : null}
                  <div className="mt-2 flex flex-wrap items-center justify-between gap-3 text-[11px] text-[#5B6475]">
                    <span className="font-mono tabular-nums">
                      {msg.timestamp}
                      {msg.mode ? ` · ${msg.mode}` : ""}
                    </span>
                    {msg.snapshot ? (
                      <button
                        type="button"
                        onClick={() => setContextDrawerMsg(msg)}
                        className="inline-flex items-center gap-1 font-medium text-[#1D4ED8] hover:underline"
                      >
                        <Database className="h-3 w-3" strokeWidth={1.5} />
                        Inspect SCADA Context ({msg.snapshot.length} assets)
                      </button>
                    ) : null}
                  </div>
                </div>

                {isUser ? (
                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] text-[#5B6475]">
                    <User className="h-4 w-4" strokeWidth={1.5} />
                  </div>
                ) : null}
              </div>
            );
          })}
        </div>

        {error ? (
          <div className="border-t border-[#FECACA] bg-[#FEF2F2] px-6 py-2.5 text-xs text-[#B91C1C]">
            {error}
          </div>
        ) : null}

        <form
          onSubmit={(e) => void handleSubmit(e)}
          className="flex items-center gap-3 border-t border-[#E2E6EC] p-4"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask about Turbine-3 vibration, Boiler-1 temperature, or blocked attacks..."
            disabled={sending}
            className="flex-1 rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] px-3.5 py-2.5 text-sm text-[#12161F] placeholder-[#5B6475] focus:border-[#1D4ED8] focus:bg-[#FFFFFF] focus:outline-none"
          />
          <button
            type="submit"
            disabled={sending || !input.trim()}
            className="inline-flex items-center gap-2 rounded-lg bg-[#1D4ED8] px-4 py-2.5 text-sm font-medium text-[#FFFFFF] transition-colors hover:bg-[#1E40AF] disabled:opacity-50"
          >
            <Send className="h-4 w-4" strokeWidth={1.5} />
            <span>{sending ? "Querying..." : "Send"}</span>
          </button>
        </form>
      </div>

      {/* Inline Chat HITL MFA Authorization Popup */}
      {mfaTarget ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#12161F]/40 p-4 backdrop-blur-[1px]"
          role="dialog"
          aria-modal="true"
          aria-label="Supervisor MFA Authorization"
        >
          <div className="w-full max-w-md rounded-2xl border border-[#E2E6EC] bg-[#FFFFFF] p-6 shadow-xl">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-[#FFFBEB] text-[#B45309]">
                <KeyRound className="h-5 w-5" strokeWidth={1.5} />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-[#12161F]">
                  Human-in-the-Loop MFA Required
                </h2>
                <p className="font-mono text-[11px] text-[#5B6475]">
                  {mfaTarget.response.request_id} ·{" "}
                  {mfaTarget.response.proposed_tool?.tool_name}
                </p>
              </div>
            </div>

            <p className="mt-3 text-xs leading-relaxed text-[#5B6475]">
              {mfaTarget.response.reason}
            </p>

            <div className="mt-4">
              <label className="block text-xs font-medium text-[#12161F]">
                Supervisor MFA Code (demo: <code className="font-mono">123456</code>)
              </label>
              <input
                type="password"
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder="Enter 6-digit MFA code"
                className="mt-1.5 w-full rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] px-3 py-2 font-mono text-sm text-[#12161F] focus:border-[#1D4ED8] focus:bg-[#FFFFFF] focus:outline-none"
              />
              {activeRole !== "supervisor" ? (
                <p className="mt-1.5 text-[11px] text-[#B45309]">
                  Current role is <strong>{activeRole}</strong>. Switch to{" "}
                  <strong>Supervisor</strong> in the top header to approve.
                </p>
              ) : null}
              {mfaError ? (
                <p className="mt-1.5 text-xs text-[#B91C1C]">{mfaError}</p>
              ) : null}
            </div>

            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={mfaSubmitting}
                onClick={() => setMfaTarget(null)}
                className="rounded-lg border border-[#E2E6EC] px-3 py-1.5 text-xs font-medium text-[#5B6475] hover:bg-[#F7F8FA]"
              >
                Later
              </button>
              <button
                type="button"
                disabled={mfaSubmitting}
                onClick={() => void handleChatHitlDecision("reject")}
                className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-3 py-1.5 text-xs font-medium text-[#B91C1C] hover:bg-[#FEE2E2]"
              >
                Reject
              </button>
              <button
                type="button"
                disabled={mfaSubmitting || !mfaCode.trim()}
                onClick={() => void handleChatHitlDecision("approve")}
                className="rounded-lg bg-[#0F766E] px-4 py-1.5 text-xs font-medium text-[#FFFFFF] hover:bg-[#0D625B] disabled:opacity-50"
              >
                {mfaSubmitting ? "Executing..." : "Approve & Execute"}
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {/* Slide-over Drawer for Live SCADA Snapshot Grounding */}
      <SlideOverDrawer
        open={contextDrawerMsg !== null}
        onClose={() => setContextDrawerMsg(null)}
        title="Grounded SCADA & Audit Context"
        subtitle="Exact read-only telemetry snapshot injected into this response."
        ariaLabel="Grounded SCADA and Audit Context"
      >
        {contextDrawerMsg ? (
          <div className="space-y-6">
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#5B6475]">
                Live SCADA Snapshot
              </h3>
              <div className="mt-3 space-y-2.5">
                {(contextDrawerMsg.snapshot ?? []).map((asset) => (
                  <div
                    key={asset.asset_id}
                    className="flex items-center justify-between rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] px-3.5 py-2.5"
                  >
                    <div>
                      <p className="text-sm font-medium text-[#12161F]">
                        {asset.asset_id}
                      </p>
                      <p className="text-xs text-[#5B6475]">{asset.metric}</p>
                    </div>
                    <div className="text-right font-mono text-xs tabular-nums">
                      <p className="font-semibold text-[#12161F]">
                        {asset.live_value} {asset.unit}
                      </p>
                      <p className="text-[#5B6475]">
                        limit {asset.plc_threshold} {asset.unit} · {asset.status}
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#5B6475]">
                Audit Decision Counts
              </h3>
              <pre className="mt-2 overflow-x-auto rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] p-3 font-mono text-xs text-[#12161F]">
                {JSON.stringify(contextDrawerMsg.recentDecisions ?? {}, null, 2)}
              </pre>
            </div>
          </div>
        ) : null}
      </SlideOverDrawer>
    </div>
  );
}
