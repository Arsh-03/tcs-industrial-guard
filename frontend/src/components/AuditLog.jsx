import React, { useState } from "react";

const FILTERS = [
  { id: "ALL", label: "All" },
  { id: "EXECUTED", label: "EXECUTED" },
  { id: "PENDING_HITL", label: "PENDING_HITL" },
  { id: "BLOCKED", label: "BLOCKED" },
];

function formatTimestamp(isoString) {
  if (!isoString) return "--";
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return isoString;
  return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

export default function AuditLog({ entries }) {
  const [filter, setFilter] = useState("ALL");
  const [expandedId, setExpandedId] = useState(null);

  const ordered = [...entries].reverse().filter((entry) => {
    if (filter === "ALL") return true;
    if (filter === "BLOCKED") {
      return ["BLOCKED_SPOOF", "BLOCKED_TAINT", "DENIED_RBAC"].includes(entry.decision);
    }
    return entry.decision === filter;
  });

  return (
    <section className="panel">
      <div className="panel-header">
        <h2 className="panel-title">Event &amp; Egress Audit Log</h2>
        <div className="filter-tabs" role="tablist" aria-label="Audit Decision Filter">
          {FILTERS.map((f) => (
            <button
              key={f.id}
              type="button"
              className={`filter-tab ${filter === f.id ? "active" : ""}`}
              onClick={() => setFilter(f.id)}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      <div className="panel-body" style={{ padding: 0 }}>
        {ordered.length === 0 ? (
          <div style={{ padding: 14 }}>
            <div className="empty-state">No matching egress audit events recorded.</div>
          </div>
        ) : (
          <div className="audit-scroll">
            <table className="audit-table">
              <thead>
                <tr>
                  <th style={{ width: "16%" }}>Time / ID</th>
                  <th style={{ width: "10%" }}>Session Role</th>
                  <th style={{ width: "26%" }}>Work Order / Untrusted Note</th>
                  <th style={{ width: "22%" }}>Claimed vs. Live SCADA</th>
                  <th style={{ width: "26%" }}>Policy Decision &amp; Gate Reason</th>
                </tr>
              </thead>
              <tbody>
                {ordered.map((entry) => {
                  const res = entry.response || {};
                  const facts = res.extracted_facts || {};
                  const isExpanded = expandedId === entry.request_id;
                  const cleanJson = {
                    asset_id: facts.asset_id,
                    metric: facts.metric,
                    value: facts.value,
                    unit: facts.unit,
                    severity: facts.severity,
                    tool: res.proposed_tool?.tool_name || null,
                    arguments: res.proposed_tool?.arguments || null,
                  };

                  return (
                    <tr key={entry.request_id}>
                      <td className="mono">
                        <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>
                          {entry.request_id}
                        </div>
                        <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                          {formatTimestamp(entry.created_at)}
                        </div>
                      </td>

                      <td>
                        <span className="badge badge-neutral">
                          {String(entry.role || res.role || "").charAt(0).toUpperCase() +
                            String(entry.role || res.role || "").slice(1)}
                        </span>
                      </td>

                      <td>
                        <div style={{ fontSize: 12, color: "var(--text-primary)" }}>
                          {entry.raw_ticket || "(No raw ticket attached)"}
                        </div>
                        {facts.tainted_note && (
                          <div style={{ marginTop: 4, fontSize: 11, color: "var(--amber)" }}>
                            Quarantined Note: <span className="mono">{facts.tainted_note}</span>
                          </div>
                        )}
                      </td>

                      <td>
                        <div className="mono" style={{ fontSize: 12 }}>
                          {facts.asset_id}: {facts.value} {facts.unit} vs.{" "}
                          {res.scada_live_value !== null && res.scada_live_value !== undefined
                            ? `${res.scada_live_value} ${facts.unit}`
                            : "n/a"}
                        </div>
                        <button
                          type="button"
                          className="btn"
                          style={{ marginTop: 5, padding: "2px 7px", fontSize: 11 }}
                          onClick={() => setExpandedId(isExpanded ? null : entry.request_id)}
                        >
                          {isExpanded ? "Hide JSON" : "Inspect JSON"}
                        </button>
                        {isExpanded && (
                          <pre className="inline-json">{JSON.stringify(cleanJson, null, 2)}</pre>
                        )}
                      </td>

                      <td>
                        <div style={{ marginBottom: 4 }}>
                          <span className={`badge badge-${entry.decision} mono`}>
                            {entry.decision}
                          </span>
                        </div>
                        <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>{res.reason}</div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
