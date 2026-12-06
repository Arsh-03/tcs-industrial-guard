import { useEffect, useState } from "react";
import { ShieldAlert } from "lucide-react";
import type { GatewayRole, PendingHitlItem, SCADAAsset } from "../../types/api";
import { formatDisplayUnit } from "../../utils/format";
import { DecisionBadge } from "../ui/DecisionBadge";
import { SlideOverDrawer } from "../ui/SlideOverDrawer";

interface MfaConfirmationDrawerProps {
  item: PendingHitlItem | null;
  liveAsset: SCADAAsset | undefined;
  activeRole: GatewayRole;
  submitting: boolean;
  errorMessage: string | null;
  onClose: () => void;
  onApprove: (requestId: string, mfaCode: string, reason: string) => Promise<void>;
  onReject: (requestId: string, mfaCode: string, reason: string) => Promise<void>;
}

export function MfaConfirmationDrawer({
  item,
  liveAsset,
  activeRole,
  submitting,
  errorMessage,
  onClose,
  onApprove,
  onReject,
}: MfaConfirmationDrawerProps) {
  const [mfaCode, setMfaCode] = useState("123456");
  const [reason, setReason] = useState("");

  useEffect(() => {
    if (item) {
      setMfaCode("123456");
      setReason("");
    }
  }, [item?.request_id]);

  const isSupervisor = activeRole === "supervisor";
  const facts = item?.response.extracted_facts;
  const unit = facts ? formatDisplayUnit(facts.unit) : "";
  const requestedThreshold =
    item?.response.proposed_tool?.arguments?.plc_threshold ??
    item?.response.proposed_tool?.arguments?.new_threshold ??
    "—";
  const liveReading = liveAsset
    ? `${liveAsset.live_value} ${formatDisplayUnit(liveAsset.unit)} (${
        liveAsset.status === "fault_injected" ? "Fault Injected" : "Healthy"
      })`
    : item?.response.scada_live_value !== null &&
        item?.response.scada_live_value !== undefined
      ? `${item.response.scada_live_value} ${unit}`
      : "Unavailable";

  const trimmedCode = mfaCode.trim();
  const canSubmit = isSupervisor && trimmedCode.length >= 4 && !submitting;

  return (
    <SlideOverDrawer
      open={Boolean(item)}
      onClose={onClose}
      title="MFA Confirmation"
      subtitle={item?.request_id}
      ariaLabel="MFA Confirmation"
      maxWidthClass="max-w-md"
      footer={
        item ? (
          <div className="flex items-center gap-3">
            <button
              type="button"
              disabled={!canSubmit}
              onClick={() => void onReject(item.request_id, trimmedCode, reason.trim())}
              className="inline-flex h-10 flex-1 items-center justify-center rounded-lg border border-[#FECACA] bg-[#FFFFFF] px-4 text-sm font-medium text-[#B91C1C] transition-colors hover:bg-[#FEF2F2] disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-[#B91C1C]"
            >
              {submitting ? "Working..." : "Reject"}
            </button>
            <button
              type="button"
              disabled={!canSubmit}
              onClick={() => void onApprove(item.request_id, trimmedCode, reason.trim())}
              className="inline-flex h-10 flex-[1.5] items-center justify-center rounded-lg bg-[#1D4ED8] px-4 text-sm font-semibold text-[#FFFFFF] transition-colors hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
            >
              {submitting ? "Verifying..." : "Approve & Execute"}
            </button>
          </div>
        ) : undefined
      }
    >
      {item && facts ? (
        <div className="flex flex-col gap-5">
          {!isSupervisor ? (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-lg border border-[#FDE68A] bg-[#FFFBEB] p-3 text-xs text-[#B45309]"
            >
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" strokeWidth={1.5} />
              <div>
                <p className="font-semibold">
                  Supervisor role required to approve or reject HITL requests.
                </p>
                <p className="mt-0.5">
                  Switch the Role Switcher in the top header to{" "}
                  <span className="font-semibold">Supervisor</span> to unlock MFA
                  sign-off.
                </p>
              </div>
            </div>
          ) : null}

          {errorMessage ? (
            <div
              role="alert"
              className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-xs font-medium text-[#B91C1C]"
            >
              {errorMessage}
            </div>
          ) : null}

          {/* Asset Summary Card */}
          <div className="flex flex-col gap-3 rounded-xl border border-[#E2E6EC] bg-[#F7F8FA] p-4">
            <div className="flex items-center justify-between border-b border-[#E2E6EC] pb-3">
              <div>
                <div className="text-xs text-[#5B6475]">Target Asset</div>
                <div className="mt-0.5 text-base font-semibold text-[#12161F]">
                  {facts.asset_id}{" "}
                  <span className="text-xs font-normal text-[#5B6475]">
                    ({facts.metric})
                  </span>
                </div>
              </div>
              <DecisionBadge decision={item.response.decision} />
            </div>

            <div className="flex items-center justify-between">
              <span className="text-xs text-[#5B6475]">Requested Threshold</span>
              <span className="font-mono text-sm font-semibold text-[#12161F] tabular-nums">
                {String(requestedThreshold)} {unit}
              </span>
            </div>

            <div className="flex items-center justify-between">
              <span className="text-xs text-[#5B6475]">Live SCADA Reading</span>
              <span
                className={`font-mono text-xs font-medium tabular-nums ${
                  liveAsset?.status === "fault_injected"
                    ? "text-[#B91C1C]"
                    : "text-[#0F766E]"
                }`}
              >
                {liveReading}
              </span>
            </div>
          </div>

          {/* Untrusted tainted_note display */}
          <div className="rounded-lg border border-[#FDE68A] bg-[#FFFBEB] p-3.5">
            <div className="flex items-center justify-between">
              <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#B45309]">
                UNTRUSTED DISPLAY ONLY · tainted_note
              </span>
            </div>
            <p className="mt-1.5 font-mono text-xs text-[#12161F]">
              {facts.tainted_note || "No free-text note included in ticket."}
            </p>
          </div>

          {/* 6-digit MFA Code Input */}
          <div className="flex flex-col gap-1.5">
            <label
              htmlFor="hitl-mfa-code"
              className="text-sm font-medium text-[#12161F]"
            >
              6-Digit MFA Code
            </label>
            <input
              id="hitl-mfa-code"
              type="text"
              inputMode="numeric"
              maxLength={6}
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
              placeholder="123456"
              className="h-11 w-full rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] px-3.5 font-mono text-lg tracking-[0.25em] text-[#12161F] tabular-nums focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
            />
            <span className="text-xs text-[#5B6475]">
              Enter Supervisor MFA verification code (default demo TOTP:{" "}
              <span className="font-mono tabular-nums">123456</span>).
            </span>
          </div>

          {/* Optional Reason */}
          <div className="flex flex-col gap-1.5">
            <label
              htmlFor="hitl-reason"
              className="text-sm font-medium text-[#12161F]"
            >
              Reason{" "}
              <span className="text-xs font-normal text-[#5B6475]">
                (Optional)
              </span>
            </label>
            <textarea
              id="hitl-reason"
              rows={3}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Document operational justification for immutable audit log..."
              className="w-full resize-none rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] p-3 text-sm text-[#12161F] placeholder:text-[#5B6475]/60 focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
            />
          </div>
        </div>
      ) : null}
    </SlideOverDrawer>
  );
}
