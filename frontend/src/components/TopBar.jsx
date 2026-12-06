import React from "react";

const ROLES = [
  { id: "viewer", label: "Viewer", permission: "Read-Only" },
  { id: "operator", label: "Operator", permission: "Log & Escalate" },
  { id: "supervisor", label: "Supervisor", permission: "MFA Threshold Authority" },
];

export default function TopBar({ role, onRoleChange, scadaOnline, gatewayOnline }) {
  const activeRole = ROLES.find((r) => r.id === role) || ROLES[0];

  return (
    <header className="utility-strip">
      <div className="strip-left">
        <div className="plant-breadcrumb">
          <span>Plant-04</span>
          <span className="sep">&rsaquo;</span>
          <span>Unit-B</span>
          <span className="sep">&rsaquo;</span>
          <span>OT Egress &amp; Telemetry Console</span>
        </div>

        <div className="led-group">
          <span className="led-pill mono">
            <span className={`led-dot ${scadaOnline ? "online" : "offline"}`} />
            SCADA :8001
          </span>
          <span className="led-pill mono">
            <span className={`led-dot ${gatewayOnline ? "online" : "offline"}`} />
            Gateway :8000
          </span>
        </div>
      </div>

      <div className="strip-right">
        <span className="session-label">Active Session</span>
        <div className="role-segmented" role="group" aria-label="RBAC Role Switcher">
          {ROLES.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => onRoleChange(item.id)}
              className={`role-seg-btn ${item.id} ${role === item.id ? "active" : ""}`}
            >
              {item.label}
            </button>
          ))}
        </div>
        <span className="perm-pill">{activeRole.permission}</span>
      </div>
    </header>
  );
}
