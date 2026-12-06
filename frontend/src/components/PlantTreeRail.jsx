import React from "react";
import { PLANT_HIERARCHY } from "../plantMeta";

export default function PlantTreeRail({
  assets,
  selectedAssetId,
  onSelectAsset,
  pendingHitlCount,
  blockedCount,
}) {
  const activeFaults = assets.filter((a) => a.status === "fault_injected").length;

  return (
    <aside className="asset-rail">
      <div>
        <h2 className="rail-section-title">Plant Asset Tree</h2>
        <button
          type="button"
          className={`tree-root-btn ${selectedAssetId === null ? "selected" : ""}`}
          onClick={() => onSelectAsset(null)}
        >
          Plant-04 (All Units)
        </button>

        {PLANT_HIERARCHY.map((node) => {
          const live = assets.find((a) => a.asset_id === node.assetId);
          const isFault = live?.status === "fault_injected";
          const dotClass = !live ? "" : isFault ? "offline" : "online";
          const isSelected = selectedAssetId === node.assetId;

          return (
            <div key={node.assetId} className="tree-group">
              <div className="tree-area">{node.area}</div>
              <button
                type="button"
                className={`tree-node-btn ${isSelected ? "selected" : ""}`}
                onClick={() => onSelectAsset(isSelected ? null : node.assetId)}
              >
                <span className="tree-node-left">
                  <span className={`led-dot ${dotClass}`} />
                  <span>{node.assetId}</span>
                </span>
                <span className="tree-tag mono">{node.tagId}</span>
              </button>
            </div>
          );
        })}
      </div>

      <div>
        <h2 className="rail-section-title">Plant Telemetry Summary</h2>
        <div className="summary-box">
          <div className="summary-row">
            <span>Active Faults</span>
            <span className={`summary-count mono ${activeFaults > 0 ? "crit" : ""}`}>
              {activeFaults}
            </span>
          </div>
          <div className="summary-row">
            <span>Pending HITL</span>
            <span className={`summary-count mono ${pendingHitlCount > 0 ? "warn" : ""}`}>
              {pendingHitlCount}
            </span>
          </div>
          <div className="summary-row">
            <span>Blocked Events</span>
            <span className={`summary-count mono ${blockedCount > 0 ? "crit" : ""}`}>
              {blockedCount}
            </span>
          </div>
        </div>
      </div>
    </aside>
  );
}
