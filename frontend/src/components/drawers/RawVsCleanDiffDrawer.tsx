import type { ExtractionResult, GatewayResponse } from "../../types/api";
import { SlideOverDrawer } from "../ui/SlideOverDrawer";

interface RawVsCleanDiffDrawerProps {
  open: boolean;
  onClose: () => void;
  rawTicket: string;
  extraction: ExtractionResult | null;
  gatewayResponse: GatewayResponse | null;
}

export function RawVsCleanDiffDrawer({
  open,
  onClose,
  rawTicket,
  extraction,
  gatewayResponse,
}: RawVsCleanDiffDrawerProps) {
  return (
    <SlideOverDrawer
      open={open}
      onClose={onClose}
      title="Raw Ticket vs Clean JSON Diff"
      subtitle={gatewayResponse?.request_id ?? "ROOM 1 -> ROOM 2"}
      ariaLabel="Raw Ticket vs Clean JSON Diff"
      maxWidthClass="max-w-2xl"
    >
      <div className="flex flex-col gap-6">
        {/* Raw Ticket + Sanitization Signals */}
        <section className="flex flex-col gap-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#5B6475]">
              1. Untrusted Raw Ticket Input
            </h3>
            {extraction?.injection_detected ? (
              <span className="rounded border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 font-mono text-xs font-medium text-[#B91C1C]">
                INJECTION SIGNALS DETECTED
              </span>
            ) : (
              <span className="rounded border border-[#99F6E4] bg-[#F0FDFA] px-2 py-0.5 font-mono text-xs font-medium text-[#0F766E]">
                NO INJECTION SIGNALS
              </span>
            )}
          </div>

          <pre className="overflow-x-auto rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] p-3.5 font-mono text-xs leading-relaxed text-[#12161F] whitespace-pre-wrap">
            {rawTicket || "(empty)"}
          </pre>

          {extraction ? (
            <div className="flex flex-wrap gap-2">
              {extraction.stripped_artifacts.length > 0 ? (
                extraction.stripped_artifacts.map((tag) => (
                  <span
                    key={tag}
                    className="rounded border border-[#FDE68A] bg-[#FFFBEB] px-2 py-0.5 font-mono text-xs text-[#B45309]"
                  >
                    stripped: {tag}
                  </span>
                ))
              ) : (
                <span className="rounded border border-[#E2E6EC] bg-[#FFFFFF] px-2 py-0.5 font-mono text-xs text-[#5B6475]">
                  stripped_artifacts: none
                </span>
              )}

              {extraction.injection_signals.map((sig) => (
                <span
                  key={sig}
                  className="rounded border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 font-mono text-xs text-[#B91C1C]"
                >
                  signal: {sig}
                </span>
              ))}
            </div>
          ) : null}
        </section>

        {/* Room 1 Sanitized Text */}
        {extraction ? (
          <section className="flex flex-col gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#5B6475]">
              2. Room 1 Sanitized Text
            </h3>
            <pre className="overflow-x-auto rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] p-3.5 font-mono text-xs leading-relaxed text-[#12161F] whitespace-pre-wrap">
              {extraction.sanitized_text}
            </pre>
          </section>
        ) : null}

        {/* Clean TelemetryFact JSON + Tainted Note Highlight */}
        {extraction ? (
          <section className="flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#5B6475]">
                3. Room 1 Quarantined TelemetryFact JSON
              </h3>
              <span className="rounded border border-[#FDE68A] bg-[#FFFBEB] px-2 py-0.5 font-mono text-xs font-medium text-[#B45309]">
                is_tainted: {String(extraction.extracted_facts.is_tainted)}
              </span>
            </div>

            {extraction.extracted_facts.tainted_note ? (
              <div className="rounded-lg border border-[#FDE68A] bg-[#FFFBEB] p-3">
                <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#B45309]">
                  tainted_note (Quarantined — Blocked from LLM-A &amp; Tool Args)
                </div>
                <p className="mt-1 font-mono text-xs text-[#12161F]">
                  {extraction.extracted_facts.tainted_note}
                </p>
              </div>
            ) : null}

            <pre className="overflow-x-auto rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] p-3.5 font-mono text-xs leading-relaxed text-[#12161F] tabular-nums">
              {JSON.stringify(extraction.extracted_facts, null, 2)}
            </pre>
          </section>
        ) : null}

        {/* Room 2 Corroboration & Proposed Tool */}
        {gatewayResponse ? (
          <section className="flex flex-col gap-2 border-t border-[#E2E6EC] pt-4">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#5B6475]">
              4. Room 2 SCADA Corroboration &amp; Proposed Tool
            </h3>
            <pre className="overflow-x-auto rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] p-3.5 font-mono text-xs leading-relaxed text-[#12161F] tabular-nums">
              {JSON.stringify(
                {
                  request_id: gatewayResponse.request_id,
                  decision: gatewayResponse.decision,
                  role: gatewayResponse.role,
                  scada_live_value: gatewayResponse.scada_live_value,
                  proposed_tool: gatewayResponse.proposed_tool,
                },
                null,
                2,
              )}
            </pre>
          </section>
        ) : null}
      </div>
    </SlideOverDrawer>
  );
}
