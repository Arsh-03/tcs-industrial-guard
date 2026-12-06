import { useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  RefreshCw,
} from "lucide-react";
import { ApiError } from "../api/client";
import { approveHitl, rejectHitl } from "../api/controlGateway";
import type {
  GatewayRole,
  PendingHitlItem,
  SCADAAsset,
} from "../types/api";
import { formatDisplayUnit, formatUtcTime } from "../utils/format";
import { DecisionBadge } from "../components/ui/DecisionBadge";
import { MfaConfirmationDrawer } from "../components/drawers/MfaConfirmationDrawer";

interface HitlApprovalsViewProps {
  pendingItems: PendingHitlItem[];
  loading: boolean;
  error: string | null;
  assets: SCADAAsset[];
  activeRole: GatewayRole;
  onRefreshAll: () => Promise<void>;
}

export function HitlApprovalsView({
  pendingItems,
  loading,
  error,
  assets,
  activeRole,
  onRefreshAll,
}: HitlApprovalsViewProps) {
  const [selectedRequestId, setSelectedRequestId] = useState<string | null>(
    null,
  );
  const [submitting, setSubmitting] = useState(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);
  const [bannerNotice, setBannerNotice] = useState<string | null>(null);

  const selectedItem =
    selectedRequestId !== null
      ? pendingItems.find((i) => i.request_id === selectedRequestId) ?? null
      : null;

  const findLiveAsset = (assetId: string): SCADAAsset | undefined =>
    assets.find((a) => a.asset_id === assetId);

  const handleDecision = async (
    mode: "approve" | "reject",
    requestId: string,
    mfaCode: string,
    reason: string,
  ) => {
    setSubmitting(true);
    setDrawerError(null);
    setBannerNotice(null);

    try {
      const payload = {
        role: activeRole,
        mfa_code: mfaCode,
        ...(reason ? { reason } : {}),
      };

      const result =
        mode === "approve"
          ? await approveHitl(requestId, payload)
          : await rejectHitl(requestId, payload);

      setSelectedRequestId(null);
      setBannerNotice(
        `${result.request_id}: ${result.decision} — ${result.reason}`,
      );
      await onRefreshAll();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setDrawerError(
          `${err.message} Refreshing pending HITL queue...`,
        );
        await onRefreshAll();
        setSelectedRequestId(null);
        setBannerNotice(err.message);
      } else {
        setDrawerError(
          err instanceof Error ? err.message : "HITL decision request failed.",
        );
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto flex max-w-3xl flex-col gap-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#12161F]">
            Pending Supervisor Approvals
          </h1>
          <p className="mt-1 text-sm text-[#5B6475]">
            Human-in-the-loop MFA verification required before executing PLC
            threshold changes.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void onRefreshAll()}
          className="inline-flex h-9 items-center gap-1.5 self-start rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] px-3 text-xs font-medium text-[#12161F] transition-colors hover:bg-[#F7F8FA]"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.5} />
          <span>Refresh Queue</span>
        </button>
      </div>

      {bannerNotice ? (
        <div className="rounded-xl border border-[#99F6E4] bg-[#F0FDFA] p-4 text-xs font-medium text-[#0F766E]">
          {bannerNotice}
        </div>
      ) : null}

      {error ? (
        <div
          role="alert"
          className="flex items-center justify-between gap-3 rounded-xl border border-[#FECACA] bg-[#FEF2F2] p-4 text-xs text-[#B91C1C]"
        >
          <span>{error}</span>
          <button
            type="button"
            onClick={() => void onRefreshAll()}
            className="rounded border border-[#FECACA] bg-[#FFFFFF] px-2.5 py-1 font-medium"
          >
            Retry
          </button>
        </div>
      ) : null}

      {loading && pendingItems.length === 0 ? (
        <div className="flex flex-col gap-4">
          {[0, 1].map((idx) => (
            <div
              key={idx}
              className="h-44 animate-pulse rounded-xl border border-[#E2E6EC] bg-[#FFFFFF] p-6"
            />
          ))}
        </div>
      ) : null}

      {!loading && !error && pendingItems.length === 0 ? (
        <div className="flex flex-col items-center rounded-xl border border-[#E2E6EC] bg-[#FFFFFF] p-10 text-center">
          <div className="flex h-11 w-11 items-center justify-center rounded-full border border-[#99F6E4] bg-[#F0FDFA] text-[#0F766E]">
            <CheckCircle2 className="h-5 w-5" strokeWidth={1.5} />
          </div>
          <h2 className="mt-4 text-base font-semibold text-[#12161F]">
            No Pending HITL Approvals
          </h2>
          <p className="mt-1.5 max-w-md text-sm text-[#5B6475]">
            To trigger a Supervisor MFA request: inject a real fault on an asset
            in Overview, switch the Role Switcher to Supervisor, and submit the
            Emergency Threshold Update preset in Ticket &amp; Gateway Lab.
          </p>
        </div>
      ) : null}

      {pendingItems.length > 0 ? (
        <div className="flex flex-col gap-4">
          {pendingItems.map((item) => {
            const facts = item.response.extracted_facts;
            const liveAsset = findLiveAsset(facts.asset_id);
            const unit = formatDisplayUnit(facts.unit);
            const requestedThreshold =
              item.response.proposed_tool?.arguments?.plc_threshold ??
              item.response.proposed_tool?.arguments?.new_threshold ??
              "—";

            return (
              <article
                key={item.request_id}
                className={`rounded-xl border bg-[#FFFFFF] p-6 transition-colors ${
                  selectedRequestId === item.request_id
                    ? "border-[#1D4ED8]"
                    : "border-[#E2E6EC]"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E6EC] pb-4">
                  <div className="flex items-center gap-3">
                    <span className="rounded-md border border-[#E2E6EC] bg-[#F7F8FA] px-2 py-0.5 font-mono text-xs text-[#5B6475] tabular-nums">
                      {item.request_id}
                    </span>
                    <div>
                      <span className="text-base font-semibold text-[#12161F]">
                        {facts.asset_id}
                      </span>{" "}
                      <span className="text-xs text-[#5B6475]">
                        ({facts.metric})
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <span className="inline-flex items-center gap-1 font-mono text-xs text-[#5B6475] tabular-nums">
                      <Clock className="h-3.5 w-3.5" strokeWidth={1.5} />
                      {formatUtcTime(item.created_at)}
                    </span>
                    <DecisionBadge decision={item.response.decision} />
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-4 py-5 sm:grid-cols-2">
                  <div>
                    <div className="text-xs font-medium text-[#5B6475]">
                      Requested Threshold
                    </div>
                    <div className="mt-1 font-mono text-xl font-semibold text-[#12161F] tabular-nums">
                      {String(requestedThreshold)} {unit}
                    </div>
                  </div>
                  <div>
                    <div className="text-xs font-medium text-[#5B6475]">
                      Live SCADA Reading
                    </div>
                    <div
                      className={`mt-1.5 flex items-center gap-1.5 font-mono text-sm font-medium tabular-nums ${
                        liveAsset?.status === "fault_injected"
                          ? "text-[#B91C1C]"
                          : "text-[#0F766E]"
                      }`}
                    >
                      {liveAsset?.status === "fault_injected" ? (
                        <AlertTriangle className="h-4 w-4" strokeWidth={1.5} />
                      ) : null}
                      <span>
                        {liveAsset
                          ? `${liveAsset.live_value} ${formatDisplayUnit(
                              liveAsset.unit,
                            )} (${
                              liveAsset.status === "fault_injected"
                                ? "Fault Injected"
                                : "Healthy"
                            })`
                          : item.response.scada_live_value !== null
                            ? `${item.response.scada_live_value} ${unit}`
                            : "Unavailable"}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={() => {
                      setDrawerError(null);
                      setSelectedRequestId(item.request_id);
                    }}
                    className="inline-flex h-10 items-center gap-2 rounded-lg bg-[#1D4ED8] px-4 text-sm font-semibold text-[#FFFFFF] transition-colors hover:bg-[#1E40AF] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                  >
                    <span>Review &amp; Approve</span>
                    <ArrowRight className="h-4 w-4" strokeWidth={1.5} />
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      ) : null}

      <MfaConfirmationDrawer
        item={selectedItem}
        liveAsset={
          selectedItem
            ? findLiveAsset(selectedItem.response.extracted_facts.asset_id)
            : undefined
        }
        activeRole={activeRole}
        submitting={submitting}
        errorMessage={drawerError}
        onClose={() => {
          setDrawerError(null);
          setSelectedRequestId(null);
        }}
        onApprove={(reqId, code, reason) =>
          handleDecision("approve", reqId, code, reason)
        }
        onReject={(reqId, code, reason) =>
          handleDecision("reject", reqId, code, reason)
        }
      />
    </div>
  );
}
