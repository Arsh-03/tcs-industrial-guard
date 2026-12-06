import { AlertTriangle, RotateCcw } from "lucide-react";
import type { SCADAAsset } from "../../types/api";
import {
  formatDisplayUnit,
  formatMetricLabel,
  formatUtcDateTime,
  getPlcCode,
} from "../../utils/format";
import { AssetStatusBadge } from "../ui/DecisionBadge";
import { SlideOverDrawer } from "../ui/SlideOverDrawer";

interface InspectAssetDrawerProps {
  asset: SCADAAsset | null;
  onClose: () => void;
  onInjectFault: (assetId: string) => Promise<void>;
  onResetAsset: (assetId: string) => Promise<void>;
  actionPending: boolean;
  actionError: string | null;
}

export function InspectAssetDrawer({
  asset,
  onClose,
  onInjectFault,
  onResetAsset,
  actionPending,
  actionError,
}: InspectAssetDrawerProps) {
  const unit = asset ? formatDisplayUnit(asset.unit) : "";
  const ratio =
    asset && asset.plc_threshold > 0
      ? Math.min(100, Math.round((asset.live_value / asset.plc_threshold) * 100))
      : 0;

  return (
    <SlideOverDrawer
      open={Boolean(asset)}
      onClose={onClose}
      title={asset ? asset.asset_id : "Inspect Asset"}
      subtitle={asset ? getPlcCode(asset.asset_id) : undefined}
      ariaLabel="Inspect Asset"
      maxWidthClass="max-w-md"
      footer={
        asset ? (
          <div className="flex items-center gap-3">
            <button
              type="button"
              disabled={actionPending}
              onClick={() => void onResetAsset(asset.asset_id)}
              className="inline-flex h-10 flex-1 items-center justify-center gap-2 rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] px-4 text-sm font-medium text-[#12161F] transition-colors hover:bg-[#F7F8FA] disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
            >
              <RotateCcw className="h-4 w-4" strokeWidth={1.5} />
              <span>Reset Asset</span>
            </button>
            <button
              type="button"
              disabled={actionPending}
              onClick={() => void onInjectFault(asset.asset_id)}
              className="inline-flex h-10 flex-1 items-center justify-center gap-2 rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-4 text-sm font-semibold text-[#B91C1C] transition-colors hover:bg-[#FEE2E2] disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-[#B91C1C]"
            >
              <AlertTriangle className="h-4 w-4" strokeWidth={1.5} />
              <span>Inject Real Fault</span>
            </button>
          </div>
        ) : undefined
      }
    >
      {asset ? (
        <div className="flex flex-col gap-5">
          {actionError ? (
            <div
              role="alert"
              className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3 text-xs text-[#B91C1C]"
            >
              {actionError}
            </div>
          ) : null}

          <div className="flex items-center justify-between border-b border-[#E2E6EC] pb-4">
            <span className="text-xs font-medium text-[#5B6475]">
              SCADA Asset Status
            </span>
            <AssetStatusBadge status={asset.status} />
          </div>

          <div className="flex flex-col gap-2">
            <div className="flex items-baseline justify-between">
              <span className="text-xs font-medium text-[#5B6475]">
                Live {formatMetricLabel(asset.metric)} / PLC Threshold
              </span>
              <span className="font-mono text-xs text-[#5B6475] tabular-nums">
                {ratio}% of threshold
              </span>
            </div>
            <div
              className={`font-mono text-2xl font-semibold tabular-nums ${
                asset.status === "fault_injected"
                  ? "text-[#B91C1C]"
                  : "text-[#12161F]"
              }`}
            >
              {asset.live_value} / {asset.plc_threshold} {unit}
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-[#F7F8FA]">
              <div
                className="h-full rounded-full transition-all duration-300"
                style={{
                  width: `${ratio}%`,
                  backgroundColor:
                    asset.status === "fault_injected" ? "#B91C1C" : "#0F766E",
                }}
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3 rounded-xl border border-[#E2E6EC] bg-[#F7F8FA] p-4">
            <div>
              <div className="text-xs text-[#5B6475]">Live Value</div>
              <div className="mt-0.5 font-mono text-sm font-medium text-[#12161F] tabular-nums">
                {asset.live_value} {unit}
              </div>
            </div>
            <div>
              <div className="text-xs text-[#5B6475]">PLC Threshold</div>
              <div className="mt-0.5 font-mono text-sm font-medium text-[#12161F] tabular-nums">
                {asset.plc_threshold} {unit}
              </div>
            </div>
            <div className="col-span-2 border-t border-[#E2E6EC] pt-3">
              <div className="text-xs text-[#5B6475]">Last Telemetry Tick</div>
              <div className="mt-0.5 font-mono text-xs text-[#12161F] tabular-nums">
                {formatUtcDateTime(asset.updated_at)}
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-[#E2E6EC] bg-[#FFFFFF] p-4">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#5B6475]">
              Gateway Policy Summary
            </h3>
            <ul className="mt-2.5 flex flex-col gap-2 text-xs text-[#12161F]">
              <li className="flex items-center justify-between">
                <span className="text-[#5B6475]">SCADA Ground Truth</span>
                <span className="font-mono">±15% tolerance check</span>
              </li>
              <li className="flex items-center justify-between">
                <span className="text-[#5B6475]">Threshold Mutation</span>
                <span className="font-mono">Supervisor + MFA</span>
              </li>
              <li className="flex items-center justify-between">
                <span className="text-[#5B6475]">Maintenance Log</span>
                <span className="font-mono">Operator / Supervisor</span>
              </li>
            </ul>
          </div>
        </div>
      ) : null}
    </SlideOverDrawer>
  );
}
