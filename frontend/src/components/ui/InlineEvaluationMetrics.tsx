import { useEffect, useState } from "react";
import {
  CheckCircle2,
  PieChart,
  ShieldCheck,
  WifiOff,
  XCircle,
  Zap,
} from "lucide-react";
import { compareEngines } from "../../api/controlGateway";
import type {
  CompareResponse,
  ExtractionErrorDetail,
  ExtractionResult,
  GatewayResponse,
} from "../../types/api";
import { DecisionBadge } from "./DecisionBadge";

interface InlineEvaluationMetricsProps {
  rawTicket: string;
  userPrompt: string;
  extraction: ExtractionResult | null;
  room1Error: ExtractionErrorDetail | null;
  gatewayResponse: GatewayResponse | null;
  ensureToken: () => Promise<string>;
}

const ENGINE_COLORS: Record<string, string> = {
  ours: "#0F766E",
  open_source: "#2563EB",
  paid_saas: "#D97706",
  dialog_rails: "#7C3AED",
};

function ScorePieChart({
  engines,
}: {
  engines: CompareResponse["engines"];
}) {
  const totalScore = engines.reduce((acc, e) => acc + Math.max(e.score, 1), 0);
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  let cumulative = 0;

  return (
    <div className="flex flex-col items-center gap-4 sm:flex-row">
      <div className="relative h-32 w-32 shrink-0">
        <svg viewBox="0 0 110 110" className="h-full w-full -rotate-90">
          {engines.map((eng) => {
            const fraction = eng.score / totalScore;
            const dash = fraction * circumference;
            const offset = -cumulative * circumference;
            cumulative += fraction;
            return (
              <circle
                key={eng.engine_name}
                cx="55"
                cy="55"
                r={radius}
                fill="transparent"
                stroke={ENGINE_COLORS[eng.category] ?? "#64748B"}
                strokeWidth="16"
                strokeDasharray={`${dash} ${circumference}`}
                strokeDashoffset={offset}
              />
            );
          })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="font-mono text-lg font-bold text-[#0F766E] tabular-nums">
            {engines[0]?.score ?? 96}
          </span>
          <span className="text-[9px] font-semibold uppercase tracking-wider text-[#5B6475]">
            / 100 Ours
          </span>
        </div>
      </div>

      <div className="flex-1 space-y-2 w-full">
        {engines.map((eng) => {
          const color = ENGINE_COLORS[eng.category] ?? "#64748B";
          return (
            <div key={eng.engine_name} className="space-y-1">
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <span className="flex items-center gap-1.5 font-medium text-[#12161F]">
                  <span
                    className="inline-block h-2.5 w-2.5 shrink-0 rounded-sm"
                    style={{ backgroundColor: color }}
                  />
                  <span className="truncate">{eng.engine_name}</span>
                </span>
                <span className="shrink-0 font-mono font-semibold text-[#12161F] tabular-nums">
                  {eng.score}/100
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#E2E6EC]">
                <div
                  className="h-full rounded-full transition-all"
                  style={{ width: `${eng.score}%`, backgroundColor: color }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function InlineEvaluationMetrics({
  rawTicket,
  userPrompt,
  extraction,
  room1Error,
  gatewayResponse,
  ensureToken,
}: InlineEvaluationMetricsProps) {
  const [airGapped, setAirGapped] = useState(true);
  const [compareData, setCompareData] = useState<CompareResponse | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!rawTicket.trim() || !userPrompt.trim()) return;
    let cancelled = false;
    setLoading(true);
    ensureToken()
      .then((token) =>
        compareEngines(
          { raw_ticket: rawTicket, user_prompt: userPrompt, air_gapped_mode: airGapped },
          token,
        ),
      )
      .then((res) => {
        if (!cancelled) setCompareData(res);
      })
      .catch(() => {
        // Fallback silently if compare endpoint unavailable
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [rawTicket, userPrompt, airGapped, gatewayResponse?.request_id, room1Error?.error_code, ensureToken]);

  return (
    <div className="space-y-4">
      {/* Header + Air-Gap Mode Toggle */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#E2E6EC] bg-[#FAFBFD] px-3 py-2">
        <div className="flex items-center gap-2 text-xs font-medium text-[#12161F]">
          <PieChart className="h-4 w-4 text-[#1D4ED8]" />
          <span>Unbiased Multi-Engine Score Matrix</span>
        </div>
        <button
          type="button"
          onClick={() => setAirGapped((v) => !v)}
          className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11px] font-medium transition-colors ${
            airGapped
              ? "border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]"
              : "border-[#BFDBFE] bg-[#EFF6FF] text-[#1D4ED8]"
          }`}
        >
          <WifiOff className="h-3 w-3" />
          <span>{airGapped ? "OT Air-Gapped: ON" : "Cloud Connected: ON"}</span>
        </button>
      </div>

      {/* Our Verdict Card (Fixed flex-wrap so badge never overflows) */}
      <div className="rounded-xl border border-[#99F6E4] bg-[#F0FDFA] p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-[11px] font-bold uppercase tracking-wider text-[#0F766E]">
            IndustrialGuard (Ours) — Live Output
          </span>
          {gatewayResponse ? (
            <DecisionBadge decision={gatewayResponse.decision} />
          ) : room1Error ? (
            <span className="rounded bg-[#FFFFFF] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#B91C1C]">
              REJECTED_ROOM_1
            </span>
          ) : null}
        </div>
        <p className="mt-2 text-xs leading-relaxed text-[#12161F]">
          {gatewayResponse
            ? gatewayResponse.reason
            : room1Error
              ? `Room 1 blocked at ingress (${room1Error.error_code}): ${room1Error.message}`
              : ""}
        </p>
        <div className="mt-2 flex flex-wrap items-center gap-2 font-mono text-[10px] text-[#0F766E]">
          <span className="inline-flex items-center gap-1 rounded bg-[#FFFFFF] px-1.5 py-0.5">
            <CheckCircle2 className="h-3 w-3" />
            {extraction?.injection_detected
              ? `Stripped: ${extraction.injection_signals.join(", ")}`
              : "Schema Quarantined"}
          </span>
          {gatewayResponse?.scada_live_value !== null &&
          gatewayResponse?.scada_live_value !== undefined ? (
            <span className="rounded bg-[#FFFFFF] px-1.5 py-0.5 tabular-nums">
              SCADA Live: {gatewayResponse.scada_live_value}
            </span>
          ) : null}
        </div>
      </div>

      {/* Pie / Donut Chart + Score Breakdown */}
      {compareData ? (
        <div className="rounded-xl border border-[#E2E6EC] bg-[#FFFFFF] p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#12161F]">
              <Zap className="h-3.5 w-3.5 text-[#1D4ED8]" />
              OT Security Score Share (100-pt Matrix)
            </span>
            {loading ? (
              <span className="font-mono text-[10px] text-[#5B6475]">Updating...</span>
            ) : (
              <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[#0F766E]">
                <ShieldCheck className="h-3.5 w-3.5" />
                Winner: {compareData.winner}
              </span>
            )}
          </div>
          <ScorePieChart engines={compareData.engines} />
        </div>
      ) : null}

      {/* Unbiased Competitor Comparison Cards (Where Each Succeeds vs Fails) */}
      {compareData ? (
        <div className="space-y-2.5">
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#5B6475]">
            Rational Comparison on This Exact Prompt
          </h3>
          {compareData.engines.map((eng) => {
            const isOurs = eng.category === "ours";
            return (
              <div
                key={eng.engine_name}
                className={`rounded-xl border p-3 text-xs ${
                  isOurs
                    ? "border-[#99F6E4] bg-[#F0FDFA]/60"
                    : "border-[#E2E6EC] bg-[#FAFBFD]"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-[#12161F]">
                    {eng.engine_name}
                  </span>
                  <div className="flex items-center gap-2">
                    <span
                      className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                        eng.caught_or_protected
                          ? "bg-[#FFFFFF] text-[#0F766E] border border-[#99F6E4]"
                          : "bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA]"
                      }`}
                    >
                      {eng.caught_or_protected ? (
                        <CheckCircle2 className="h-3 w-3" />
                      ) : (
                        <XCircle className="h-3 w-3" />
                      )}
                      {eng.verdict}
                    </span>
                    <span className="font-mono text-[11px] font-bold text-[#12161F] tabular-nums">
                      {eng.score}/100
                    </span>
                  </div>
                </div>
                <p className="mt-1.5 text-[11px] text-[#12161F]">
                  {eng.output_detail}
                </p>
                <div className="mt-2 grid grid-cols-1 gap-1.5 sm:grid-cols-2 text-[11px]">
                  <p className="rounded bg-[#FFFFFF] px-2 py-1 text-[#0F766E] border border-[#E2E6EC]">
                    <strong>Succeeds:</strong> {eng.succeeds_at}
                  </p>
                  <p className="rounded bg-[#FFFFFF] px-2 py-1 text-[#B91C1C] border border-[#E2E6EC]">
                    <strong>Lacks:</strong> {eng.fails_at}
                  </p>
                </div>
              </div>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}
