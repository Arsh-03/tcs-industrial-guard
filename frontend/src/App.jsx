import React, { useCallback, useEffect, useState } from "react";
import { gatewayApi, scadaApi } from "./api";
import TopBar from "./components/TopBar";
import PlantTreeRail from "./components/PlantTreeRail";
import ScadaFloor from "./components/ScadaFloor";
import GatewayConsole from "./components/GatewayConsole";
import HitlQueue from "./components/HitlQueue";
import AuditLog from "./components/AuditLog";

export default function App() {
  const [role, setRole] = useState("supervisor");
  const [selectedAssetId, setSelectedAssetId] = useState(null);
  const [assets, setAssets] = useState([]);
  const [historyByAsset, setHistoryByAsset] = useState({});
  const [scadaOnline, setScadaOnline] = useState(false);
  const [scadaError, setScadaError] = useState("");

  const [gatewayOnline, setGatewayOnline] = useState(false);
  const [pendingHitl, setPendingHitl] = useState([]);
  const [auditEntries, setAuditEntries] = useState([]);

  const fetchScada = useCallback(async () => {
    try {
      const data = await scadaApi.getAssets();
      const list = Array.isArray(data) ? data : [];
      setAssets(list);
      setHistoryByAsset((prev) => {
        const next = { ...prev };
        for (const item of list) {
          const existing = next[item.asset_id] || [];
          next[item.asset_id] = [...existing, Number(item.live_value)].slice(-20);
        }
        return next;
      });
      setScadaOnline(true);
      setScadaError("");
    } catch (err) {
      setScadaOnline(false);
      setScadaError(err.message);
    }
  }, []);

  const fetchGateway = useCallback(async () => {
    try {
      const [pending, audit] = await Promise.all([
        gatewayApi.getPendingHitl(),
        gatewayApi.getAuditLog(),
      ]);
      setPendingHitl(Array.isArray(pending) ? pending : []);
      setAuditEntries(Array.isArray(audit) ? audit : []);
      setGatewayOnline(true);
    } catch {
      setGatewayOnline(false);
    }
  }, []);

  const refreshAll = useCallback(async () => {
    await Promise.all([fetchScada(), fetchGateway()]);
  }, [fetchScada, fetchGateway]);

  useEffect(() => {
    refreshAll();
    const timer = setInterval(refreshAll, 2000);
    return () => clearInterval(timer);
  }, [refreshAll]);

  const blockedCount = auditEntries.filter((e) =>
    ["BLOCKED_SPOOF", "BLOCKED_TAINT", "DENIED_RBAC"].includes(e.decision)
  ).length;

  return (
    <div className="workstation-shell">
      <TopBar
        role={role}
        onRoleChange={setRole}
        scadaOnline={scadaOnline}
        gatewayOnline={gatewayOnline}
      />

      <div className="workstation-body">
        <PlantTreeRail
          assets={assets}
          selectedAssetId={selectedAssetId}
          onSelectAsset={setSelectedAssetId}
          pendingHitlCount={pendingHitl.length}
          blockedCount={blockedCount}
        />

        <main className="main-workspace">
          <ScadaFloor
            assets={assets}
            historyByAsset={historyByAsset}
            selectedAssetId={selectedAssetId}
            onSelectAsset={setSelectedAssetId}
            error={scadaError}
            role={role}
            onRefresh={fetchScada}
          />

          <div className="mid-split">
            <GatewayConsole
              role={role}
              assets={assets}
              selectedAssetId={selectedAssetId}
              onProcessed={refreshAll}
            />
            <HitlQueue
              role={role}
              pendingItems={pendingHitl}
              assets={assets}
              onResolved={refreshAll}
            />
          </div>

          <AuditLog entries={auditEntries} />
        </main>
      </div>
    </div>
  );
}
