import React, { useEffect, useState } from "react";
import { scadaApi } from "../api";
import { getTagId } from "../plantMeta";

function formatTime(isoString) {
  if (!isoString) return "--:--:--";
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return isoString;
  return d.toISOString().slice(11, 19) + "Z";
}

function Sparkline({ samples, threshold, isFault }) {
  const values = samples && samples.length > 0 ? samples : [0];
  const minVal = Math.min(...values, 0);
  const maxVal = Math.max(...values, threshold * 1.15, 1);
  const range = maxVal - minVal || 1;

  const width = 180;
  const height = 22;
  const points = values
    .map((v, idx) => {
      const x = values.length === 1 ? width : (idx / (values.length - 1)) * width;
      const y = height - ((v - minVal) / range) * (height - 4) - 2;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");

  const tripY = height - ((threshold - minVal) / range) * (height - 4) - 2;
  const stroke = isFault ? "#ef4444" : "#10b981";

  return (
    <div className="sparkline-box" title="Rolling 20-sample trend">
      <svg viewBox={`0 0 ${width} ${height}`} width="100%" height="100%" preserveAspectRatio="none">
        <line
          x1="0"
          y1={tripY}
          x2={width}
          y2={tripY}
          stroke="#ef4444"
          strokeOpacity="0.4"
          strokeDasharray="3 3"
          strokeWidth="1"
        />
        <polyline fill="none" stroke={stroke} strokeWidth="1.5" points={points} />
      </svg>
    </div>
  );
}

export default function ScadaFloor({
  assets,
  historyByAsset,
  selectedAssetId,
  onSelectAsset,
  error,
  role,
  onRefresh,
}) {
  const [busyAsset, setBusyAsset] = useState(null);
  const [actionError, setActionError] = useState("");
  const canMutate = role !== "viewer";

  useEffect(() => {
    if (!error && assets.length > 0 && actionError) {
      setActionError("");
    }
  }, [error, assets, actionError]);

  async function handleFault(assetId) {
    setBusyAsset(assetId);
    setActionError("");
    try {
      await scadaApi.injectFault(assetId);
      await onRefresh();
    } catch (err) {
      setActionError(err.message);
    } finally {
      setBusyAsset(null);
    }
  }

  async function handleReset(assetId) {
    setBusyAsset(assetId);
    setActionError("");
    try {
      await scadaApi.resetAsset(assetId);
      await onRefresh();
    } catch (err) {
      setActionError(err.message);
    } finally {
      setBusyAsset(null);
    }
  }

  return (
    <section className="panel">
      <div className="panel-header">
        <h2 className="panel-title">ISA-101 Process Faceplates</h2>
        <span className="panel-subtitle">2.0s Live Scan Cycle</span>
      </div>

      <div className="panel-body">
        {(error || actionError) && (
          <div className="notice-box error" style={{ marginBottom: 10 }}>
            SCADA Telemetry Error: {error || actionError}
          </div>
        )}

        {assets.length === 0 ? (
          <div className="empty-state">
            No SCADA telemetry points available on port 8001.
          </div>
        ) : (
          <div className="faceplate-grid">
            {assets.map((asset) => {
              const tagId = getTagId(asset.asset_id);
              const scaleMax = Math.max(asset.plc_threshold * 1.35, asset.live_value * 1.1, 1);
              const fillPct = Math.min(100, Math.max(2, (asset.live_value / scaleMax) * 100));
              const tripPct = Math.min(98, Math.max(5, (asset.plc_threshold / scaleMax) * 100));

              const isFault = asset.status === "fault_injected";
              const isElevated = !isFault && asset.live_value >= asset.plc_threshold * 0.75;
              const fillClass = isFault ? "fault" : isElevated ? "elevated" : "healthy";
              const isSelected = selectedAssetId === asset.asset_id;
              const labelMetric = asset.metric.charAt(0).toUpperCase() + asset.metric.slice(1);

              return (
                <article
                  key={asset.asset_id}
                  className={`faceplate ${isFault ? "fault" : ""} ${isSelected ? "selected" : ""}`}
                  onClick={() => onSelectAsset(asset.asset_id)}
                >
                  <div className="fp-head">
                    <div>
                      <div className="fp-tag mono">{tagId}</div>
                      <div className="fp-name">
                        {asset.asset_id} &middot; {labelMetric}
                      </div>
                    </div>
                    <span className={`badge badge-${asset.status}`}>
                      {isFault ? "Alarm Active" : "Normal"}
                    </span>
                  </div>

                  <div className="fp-metric-row">
                    <div>
                      <span className="fp-value mono">{Number(asset.live_value).toFixed(2)}</span>
                      <span className="fp-unit mono">{asset.unit}</span>
                    </div>
                    <span className="fp-trip mono">
                      Hi-Hi Trip: {Number(asset.plc_threshold).toFixed(1)} {asset.unit}
                    </span>
                  </div>

                  <div className="isa-scale-wrap">
                    <div className="isa-scale-track">
                      <div className={`isa-scale-fill ${fillClass}`} style={{ width: `${fillPct}%` }} />
                      <div
                        className="isa-trip-line"
                        style={{ left: `${tripPct}%` }}
                        title={`PLC Trip: ${asset.plc_threshold} ${asset.unit}`}
                      />
                    </div>
                    <div className="isa-scale-labels mono">
                      <span>0</span>
                      <span>{Math.round(scaleMax)} {asset.unit}</span>
                    </div>
                  </div>

                  <Sparkline
                    samples={historyByAsset[asset.asset_id]}
                    threshold={asset.plc_threshold}
                    isFault={isFault}
                  />

                  <div className="fp-footer" onClick={(e) => e.stopPropagation()}>
                    <span className="panel-subtitle mono">{formatTime(asset.updated_at)}</span>
                    <div className="fp-actions">
                      <button
                        type="button"
                        className="btn btn-danger"
                        disabled={!canMutate || busyAsset === asset.asset_id}
                        onClick={() => handleFault(asset.asset_id)}
                      >
                        Simulate Fault
                      </button>
                      <button
                        type="button"
                        className="btn"
                        disabled={!canMutate || busyAsset === asset.asset_id}
                        onClick={() => handleReset(asset.asset_id)}
                      >
                        Clear / Reset
                      </button>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
