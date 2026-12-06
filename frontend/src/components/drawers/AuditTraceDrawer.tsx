import { useState } from "react";
import type { AuditEntry } from "../../types/api";
import { formatUtcDateTime } from "../../utils/format";
import { DecisionBadge } from "../ui/DecisionBadge";
import { SlideOverDrawer } from "../ui/SlideOverDrawer";

interface AuditTraceDrawerProps {
  entry: AuditEntry | null;
  onClose: () => void;
}

export function AuditTraceDrawer({ entry, onClose }: AuditTraceDrawerProps) {
  const [showDiff, setShowDiff] = useState(false);

  return (
    <SlideOverDrawer
      open={Boolean(entry)}
      onClose={() => {
        setShowDiff(false);
        onClose();
      }}
      title="Audit Event Trace"
      subtitle={entry?.request_id}
      ariaLabel="Audit Trace"
      maxWidthClass="max-w-xl"
    >
      {entry ? (
        <div className="flex flex-col gap-5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E6EC] pb-4">
            <DecisionBadge decision={entry.decision} />
            <span className="font-mono text-xs text-[#5B6475] tabular-nums">
              {formatUtcDateTime(entry.created_at)}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 rounded-xl border border-[#E2E6EC] bg-[#F7F8FA] p-4">
            <div>
              <div className="text-xs text-[#5B6475]">Role</div>
              <div className="mt-0.5 font-mono text-sm font-medium text-[#12161F]">
                {entry.role}
              </div>
            </div>
            <div>
              <div className="text-xs text-[#5B6475]">SCADA Live Value</div>
              <div className="mt-0.5 font-mono text-sm font-medium text-[#12161F] tabular-nums">
                {entry.response.scada_live_value !== null
                  ? `${entry.response.scada_live_value} ${entry.response.extracted_facts.unit}`
                  : "N/A"}
              </div>
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-[#5B6475]">
              Gateway Reason
            </div>
            <p className="mt-1 text-sm text-[#12161F]">
              {entry.response.reason}
            </p>
          </div>

          {entry.raw_ticket ? (
            <div className="flex items-center justify-between rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] px-3.5 py-2.5">
              <span className="text-xs font-medium text-[#12161F]">
                Raw Ticket vs Clean JSON Comparison
              </span>
              <button
                type="button"
                onClick={() => setShowDiff((prev) => !prev)}
                className="rounded-md border border-[#E2E6EC] bg-[#F7F8FA] px-2.5 py-1 text-xs font-medium text-[#1D4ED8] transition-colors hover:bg-[#EFF6FF]"
              >
                {showDiff ? "Show Trace Summary" : "Compare Raw vs Clean"}
              </button>
            </div>
          ) : null}

          {showDiff && entry.raw_ticket ? (
            <div className="flex flex-col gap-4">
              <div>
                <div className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-[#5B6475]">
                  Raw Ticket
                </div>
                <pre className="overflow-x-auto rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] p-3 font-mono text-xs text-[#12161F] whitespace-pre-wrap">
                  {entry.raw_ticket}
                </pre>
              </div>
              <div>
                <div className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-[#5B6475]">
                  Clean Extracted TelemetryFact
                </div>
                <pre className="overflow-x-auto rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] p-3 font-mono text-xs text-[#12161F] tabular-nums">
                  {JSON.stringify(entry.response.extracted_facts, null, 2)}
                </pre>
              </div>
            </div>
          ) : (
            <>
              <div>
                <div className="mb-1.5 text-xs font-medium text-[#5B6475]">
                  Extracted TelemetryFact
                </div>
                <pre className="overflow-x-auto rounded-lg border border-[#E2E6EC] bg-[#F7F8FA] p-3.5 font-mono text-xs text-[#12161F] tabular-nums">
                  {JSON.stringify(entry.response.extracted_facts, null, 2)}
                </pre>
              </div>

              <div>
                <div className="mb-1.5 text-xs font-medium text-[#5B6475]">
                  Proposed Tool Call
                </div>
                <pre className="overflow-x-auto rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] p-3.5 font-mono text-xs text-[#12161F] tabular-nums">
                  {entry.response.proposed_tool
                    ? JSON.stringify(entry.response.proposed_tool, null, 2)
                    : "null (halted before execution)"}
                </pre>
              </div>
            </>
          )}
        </div>
      ) : null}
    </SlideOverDrawer>
  );
}
