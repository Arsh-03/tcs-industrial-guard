import { useState } from "react";
import {
  Activity,
  AlertTriangle,
  Flame,
  Gauge,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Wind,
  Zap,
} from "lucide-react";
import type {
  AuditEntry,
  PendingHitlItem,
  SCADAAsset,
} from "../types/api";
import {
  formatDisplayUnit,
  formatMetricLabel,
  formatUtcTime,
  getPlcCode,
  isBlockedDecision,
} from "../utils/format";
import { AssetStatusBadge } from "../components/ui/DecisionBadge";
import { InspectAssetDrawer } from "../components/drawers/InspectAssetDrawer";

interface OverviewTelemetryViewProps {
  assets: SCADAAsset[];
  assetsLoading: boolean;
  assetsError: string | null;
  lastSyncIso: string | null;
  auditEntries: AuditEntry[];
  pendingHitl: PendingHitlItem[];
  onRetryAssets: () => Promise<void>;
  onInjectFault: (assetId: string) => Promise<void>;
  onResetAsset: (assetId: string) => Promise<void>;
  onResetAllAssets: () => Promise<void>;
}

function AssetIcon({ metric }: { metric: string }) {
  switch (metric) {
    case "vibration":
      return <Wind className="h-4 w-4 text-[#5B6475]" strokeWidth={1.5} />;
    case "temperature":
      return <Flame className="h-4 w-4 text-[#5B6475]" strokeWidth={1.5} />;
    case "pressure":
      return <Gauge className="h-4 w-4 text-[#5B6475]" strokeWidth={1.5} />;
    case "power":
      return <Zap className="h-4 w-4 text-[#5B6475]" strokeWidth={1.5} />;
    default:
      return <Activity className="h-4 w-4 text-[#5B6475]" strokeWidth={1.5} />;
  }
}

export function OverviewTelemetryView({
  assets,
  assetsLoading,
  assetsError,
  lastSyncIso,
  auditEntries,
  pendingHitl,
  onRetryAssets,
  onInjectFault,
  onResetAsset,
  onResetAllAssets,
}: OverviewTelemetryViewProps) {
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [actionPending, setActionPending] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [resetAllPending, setResetAllPending] = useState(false);

  const selectedAsset =
    selectedAssetId !== null
      ? assets.find((a) => a.asset_id === selectedAssetId) ?? null
      : null;

  const attacksBlockedCount = auditEntries.filter((entry) =>
    isBlockedDecision(entry.decision),
  ).length;

  const handleInjectFault = async (assetId: string) => {
    setActionPending(true);
    setActionError(null);
    try {
      await onInjectFault(assetId);
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : "Failed to inject fault.",
      );
    } finally {
      setActionPending(false);
    }
  };

  const handleResetAsset = async (assetId: string) => {
    setActionPending(true);
    setActionError(null);
    try {
      await onResetAsset(assetId);
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : "Failed to reset asset.",
      );
    } finally {
      setActionPending(false);
    }
  };

  const handleResetAll = async () => {
    setResetAllPending(true);
    setActionError(null);
    try {
      await onResetAllAssets();
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : "Failed to reset all assets.",
      );
    } finally {
      setResetAllPending(false);
    }
  };

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      {/* Page Header */}
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#12161F]">
            Overview &amp; Telemetry
          </h1>
          <p className="mt-1 text-sm text-[#5B6475]">
            Real-time PLC guardrail posture and deterministic SCADA ground-truth
            telemetry.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] px-3 py-1.5 font-mono text-xs text-[#5B6475] tabular-nums">
            SYNC: {lastSyncIso ? formatUtcTime(lastSyncIso) : "--:--:-- UTC"}
          </div>
          <button
            type="button"
            disabled={resetAllPending}
            onClick={() => void handleResetAll()}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] px-3 text-xs font-medium text-[#12161F] transition-colors hover:bg-[#F7F8FA] disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
          >
            <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.5} />
            <span>{resetAllPending ? "Resetting..." : "Reset All Assets"}</span>
          </button>
        </div>
      </div>

      {/* Top Row: 3 KPI Stat Cards */}
      <section
        aria-label="Security Posture KPIs"
        className="grid grid-cols-1 gap-4 md:grid-cols-3"
      >
        <div className="flex items-start justify-between rounded-xl border border-[#E2E6EC] bg-[#FFFFFF] p-5">
          <div className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-[#5B6475]">
              Attacks Blocked
            </span>
            <span className="font-mono text-2xl font-semibold text-[#12161F] tabular-nums">
              {attacksBlockedCount}
            </span>
          </div>
          <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-2 text-[#B91C1C]">
            <ShieldAlert className="h-5 w-5" strokeWidth={1.5} />
          </div>
        </div>

        <div className="flex items-start justify-between rounded-xl border border-[#E2E6EC] bg-[#FFFFFF] p-5">
          <div className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-[#5B6475]">
              Pending HITL Approvals
            </span>
            <span className="font-mono text-2xl font-semibold text-[#12161F] tabular-nums">
              {pendingHitl.length}
            </span>
          </div>
          <div className="rounded-lg border border-[#FDE68A] bg-[#FFFBEB] p-2 text-[#B45309]">
            <AlertTriangle className="h-5 w-5" strokeWidth={1.5} />
          </div>
        </div>

        <div className="flex items-start justify-between rounded-xl border border-[#E2E6EC] bg-[#FFFFFF] p-5">
          <div className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-[#5B6475]">
              Active Assets
            </span>
            <span className="font-mono text-2xl font-semibold text-[#12161F] tabular-nums">
              {assets.length}
            </span>
          </div>
          <div className="rounded-lg border border-[#99F6E4] bg-[#F0FDFA] p-2 text-[#0F766E]">
            <Activity className="h-5 w-5" strokeWidth={1.5} />
          </div>
        </div>
      </section>

      {/* Error / Loading / Empty / 2x2 Asset Grid */}
      {assetsError ? (
        <div
          role="alert"
          className="flex flex-col items-start justify-between gap-3 rounded-xl border border-[#FECACA] bg-[#FEF2F2] p-5 sm:flex-row sm:items-center"
        >
          <div>
            <h2 className="text-sm font-semibold text-[#B91C1C]">
              Unable to reach SCADA Telemetry Service (port 8001)
            </h2>
            <p className="mt-0.5 text-xs text-[#B91C1C]/90">{assetsError}</p>
          </div>
          <button
            type="button"
            onClick={() => void onRetryAssets()}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-[#FECACA] bg-[#FFFFFF] px-3 text-xs font-medium text-[#B91C1C] transition-colors hover:bg-[#FEF2F2]"
          >
            <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.5} />
            <span>Retry</span>
          </button>
        </div>
      ) : null}

      {assetsLoading && assets.length === 0 ? (
        <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
          {[0, 1, 2, 3].map((idx) => (
            <div
              key={idx}
              className="h-44 animate-pulse rounded-xl border border-[#E2E6EC] bg-[#FFFFFF] p-6"
            />
          ))}
        </div>
      ) : null}

      {!assetsLoading && !assetsError && assets.length === 0 ? (
        <div className="rounded-xl border border-[#E2E6EC] bg-[#FFFFFF] p-8 text-center">
          <p className="text-sm font-medium text-[#12161F]">
            No SCADA assets registered.
          </p>
          <p className="mt-1 text-xs text-[#5B6475]">
            Click &ldquo;Reset All Assets&rdquo; to restore baseline plant
            telemetry.
          </p>
        </div>
      ) : null}

      {assets.length > 0 ? (
        <section
          aria-label="Live SCADA Asset Grid"
          className="grid grid-cols-1 gap-5 md:grid-cols-2"
        >
          {assets.map((asset) => {
            const displayUnit = formatDisplayUnit(asset.unit);
            const percent =
              asset.plc_threshold > 0
                ? Math.min(
                    100,
                    Math.round((asset.live_value / asset.plc_threshold) * 100),
                  )
                : 0;
            const isFault = asset.status === "fault_injected";

            return (
              <article
                key={asset.asset_id}
                className="flex flex-col gap-5 rounded-xl border border-[#E2E6EC] bg-[#FFFFFF] p-6"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <AssetIcon metric={asset.metric} />
                    <div>
                      <h2 className="text-base font-semibold text-[#12161F]">
                        {asset.asset_id}
                      </h2>
                      <span className="font-mono text-xs text-[#5B6475]">
                        {getPlcCode(asset.asset_id)}
                      </span>
                    </div>
                  </div>
                  <AssetStatusBadge status={asset.status} />
                </div>

                <div className="flex flex-col gap-2">
                  <div className="flex items-baseline justify-between">
                    <span className="text-xs font-medium text-[#5B6475]">
                      {formatMetricLabel(asset.metric)}
                    </span>
                    <span
                      className={`font-mono text-sm font-medium tabular-nums ${
                        isFault ? "text-[#B91C1C]" : "text-[#12161F]"
                      }`}
                    >
                      {asset.live_value} / {asset.plc_threshold} {displayUnit}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#F7F8FA]">
                    <div
                      className="h-full rounded-full transition-all duration-300"
                      style={{
                        width: `${percent}%`,
                        backgroundColor: isFault ? "#B91C1C" : "#0F766E",
                      }}
                    />
                  </div>
                </div>

                <div className="flex items-center justify-between pt-1">
                  <span className="font-mono text-xs text-[#5B6475] tabular-nums">
                    Updated {formatUtcTime(asset.updated_at)}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setActionError(null);
                      setSelectedAssetId(asset.asset_id);
                    }}
                    className="rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] px-3.5 py-1.5 text-xs font-medium text-[#12161F] transition-colors hover:bg-[#F7F8FA] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                  >
                    Inspect
                  </button>
                </div>
              </article>
            );
          })}
        </section>
      ) : null}

      <InspectAssetDrawer
        asset={selectedAsset}
        onClose={() => {
          setActionError(null);
          setSelectedAssetId(null);
        }}
        onInjectFault={handleInjectFault}
        onResetAsset={handleResetAsset}
        actionPending={actionPending}
        actionError={actionError}
      />
    </div>
  );
}
