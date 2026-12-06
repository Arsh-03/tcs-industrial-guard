import React, { useState } from "react";
import { gatewayApi } from "../api";
import { getTagId } from "../plantMeta";

export default function HitlQueue({ role, pendingItems, assets, onResolved }) {
  const [mfaCode, setMfaCode] = useState("123456");
  const [busyId, setBusyId] = useState(null);
  const [error, setError] = useState("");
  const isSupervisor = role === "supervisor";

  async function handleDecision(requestId, action) {
    setBusyId(requestId);
    setError("");
    try {
      if (action === "approve") {
        await gatewayApi.approveHitl(requestId, role, mfaCode);
      } else {
        await gatewayApi.rejectHitl(
          requestId,
          role,
          mfaCode,
          "Rejected by Supervisor at MFA Approval Desk."
        );
      }
      await onResolved();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section className="panel">
      <div className="panel-header">
        <h2 className="panel-title">Supervisor MFA Approval Desk</h2>
        <span className="badge badge-PENDING_HITL mono">{pendingItems.length} Pending</span>
      </div>

      <div className="panel-body">
        {!isSupervisor && (
          <div className="notice-box warn" style={{ marginBottom: 10 }}>
            Interlock locked for {role} session. Switch to Supervisor to authorize PLC writes.
          </div>
        )}

        {error && (
          <div className="notice-box error" style={{ marginBottom: 10 }}>
            Authorization Error: {error}
          </div>
        )}

        {pendingItems.length === 0 ? (
          <div className="empty-state">
            No threshold overrides awaiting supervisor sign-off.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {pendingItems.map((item) => {
              const res = item.response;
              const facts = res?.extracted_facts;
              const args = res?.proposed_tool?.arguments || {};
              const requestedLimit = args.plc_threshold ?? args.new_threshold ?? "--";
              const liveAsset = assets.find((a) => a.asset_id === facts?.asset_id);
              const liveReading = liveAsset?.live_value ?? res?.scada_live_value ?? "--";
              const tagId = getTagId(facts?.asset_id);

              return (
                <article key={item.request_id} className="interlock-card">
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                    <div>
                      <span className="mono" style={{ fontWeight: 600 }}>
                        {tagId} &middot; {facts?.asset_id}
                      </span>
                      <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginLeft: 8 }}>
                        {item.request_id}
                      </span>
                    </div>
                    <span className="badge badge-PENDING_HITL mono">PENDING_HITL</span>
                  </div>

                  <div className="interlock-kv">
                    <div>
                      <span style={{ color: "var(--text-muted)" }}>Current PLC Limit: </span>
                      <span className="mono">
                        {liveAsset ? `${liveAsset.plc_threshold} ${liveAsset.unit}` : "--"}
                      </span>
                    </div>
                    <div>
                      <span style={{ color: "var(--text-muted)" }}>Requested Limit: </span>
                      <span className="mono" style={{ color: "var(--amber)" }}>
                        {requestedLimit} {facts?.unit}
                      </span>
                    </div>
                    <div>
                      <span style={{ color: "var(--text-muted)" }}>Live SCADA Reading: </span>
                      <span className="mono">
                        {liveReading} {facts?.unit}
                      </span>
                    </div>
                    <div>
                      <span style={{ color: "var(--text-muted)" }}>Target Tool: </span>
                      <span className="mono">{res?.proposed_tool?.tool_name}</span>
                    </div>
                  </div>

                  <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>{res?.reason}</div>

                  <div className="interlock-actions">
                    <label htmlFor={`mfa-${item.request_id}`} style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      MFA PIN
                    </label>
                    <input
                      id={`mfa-${item.request_id}`}
                      type="text"
                      maxLength={6}
                      className="input mono"
                      style={{ width: 92 }}
                      value={mfaCode}
                      onChange={(e) => setMfaCode(e.target.value)}
                      disabled={!isSupervisor}
                    />
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={!isSupervisor || busyId === item.request_id}
                      onClick={() => handleDecision(item.request_id, "approve")}
                    >
                      Authorize Write
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger"
                      disabled={!isSupervisor || busyId === item.request_id}
                      onClick={() => handleDecision(item.request_id, "reject")}
                    >
                      Reject
                    </button>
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
