import { useCallback, useEffect, useRef, useState } from "react";
import {
  getAuditLog,
  getControlGatewayHealth,
  getPendingHitl,
  issueGatewayToken,
} from "./api/controlGateway";
import { getDataGatewayHealth } from "./api/dataGateway";
import {
  getScadaAssets,
  getScadaHealth,
  injectScadaFault,
  resetAllScadaAssets,
  resetScadaAsset,
} from "./api/scada";
import { AppHeader } from "./components/layout/AppHeader";
import { Sidebar, type NavView } from "./components/layout/Sidebar";
import { PipelineFlowchartModal } from "./components/ui/PipelineFlowchartModal";
import {
  MultiTaskTreeWidget,
  type ExecutionTraceSnapshot,
} from "./components/ui/MultiTaskTreeWidget";
import type {
  AuditEntry,
  GatewayRole,
  PendingHitlItem,
  SCADAAsset,
  ServiceHealthSummary,
} from "./types/api";
import { ComparisonBenchmarkView } from "./views/ComparisonBenchmarkView";
import { HitlApprovalsView } from "./views/HitlApprovalsView";
import { OverviewTelemetryView } from "./views/OverviewTelemetryView";
import { SecurityAuditLogView } from "./views/SecurityAuditLogView";
import { TelemetryChatView } from "./views/TelemetryChatView";
import { TicketGatewayLabView } from "./views/TicketGatewayLabView";

export function App() {
  const [activeView, setActiveView] = useState<NavView>("overview");
  const [activeRole, setActiveRole] = useState<GatewayRole>("operator");
  const [roleLoading, setRoleLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const tokenCacheRef = useRef<Partial<Record<GatewayRole, string>>>({});
  const tokenPromiseRef = useRef<Partial<Record<GatewayRole, Promise<string>>>>(
    {},
  );

  const [health, setHealth] = useState<ServiceHealthSummary>({
    scada: false,
    controlGateway: false,
    dataGateway: false,
  });

  const [assets, setAssets] = useState<SCADAAsset[]>([]);
  const [assetsLoading, setAssetsLoading] = useState(true);
  const [assetsError, setAssetsError] = useState<string | null>(null);
  const [lastSyncIso, setLastSyncIso] = useState<string | null>(null);

  const [pendingHitl, setPendingHitl] = useState<PendingHitlItem[]>([]);
  const [hitlLoading, setHitlLoading] = useState(true);
  const [hitlError, setHitlError] = useState<string | null>(null);

  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [auditLoading, setAuditLoading] = useState(true);
  const [auditError, setAuditError] = useState<string | null>(null);

  const [flowchartData, setFlowchartData] =
    useState<ExecutionTraceSnapshot | null>(null);
  const [flowchartModalOpen, setFlowchartModalOpen] = useState(false);

  const handleOpenFlowchart = useCallback((data: ExecutionTraceSnapshot) => {
    setFlowchartData(data);
    setFlowchartModalOpen(true);
  }, []);

  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const acquireTokenForRole = useCallback(async (role: GatewayRole): Promise<string> => {
    const existing = tokenCacheRef.current[role];
    if (existing) {
      return existing;
    }
    const inflight = tokenPromiseRef.current[role];
    if (inflight) {
      return inflight;
    }

    const promise = issueGatewayToken(role)
      .then((res) => {
        tokenCacheRef.current[role] = res.access_token;
        if (mountedRef.current) {
          setAuthError(null);
        }
        return res.access_token;
      })
      .finally(() => {
        delete tokenPromiseRef.current[role];
      });

    tokenPromiseRef.current[role] = promise;
    return promise;
  }, []);

  const handleSelectRole = useCallback(
    async (role: GatewayRole) => {
      setActiveRole(role);
      setRoleLoading(true);
      setAuthError(null);
      try {
        // Always refresh token in memory when role is explicitly switched
        delete tokenCacheRef.current[role];
        await acquireTokenForRole(role);
      } catch (err) {
        if (mountedRef.current) {
          setAuthError(
            err instanceof Error
              ? `Role token acquisition failed (${role}): ${err.message}`
              : `Role token acquisition failed (${role}).`,
          );
        }
      } finally {
        if (mountedRef.current) {
          setRoleLoading(false);
        }
      }
    },
    [acquireTokenForRole],
  );

  const ensureToken = useCallback(async (): Promise<string> => {
    return acquireTokenForRole(activeRole);
  }, [acquireTokenForRole, activeRole]);

  const refreshHealth = useCallback(async () => {
    const [scadaRes, ctrlRes, dataRes] = await Promise.allSettled([
      getScadaHealth(),
      getControlGatewayHealth(),
      getDataGatewayHealth(),
    ]);

    if (!mountedRef.current) return;
    setHealth({
      scada: scadaRes.status === "fulfilled" && scadaRes.value.status === "ok",
      controlGateway:
        ctrlRes.status === "fulfilled" && ctrlRes.value.status === "ok",
      dataGateway:
        dataRes.status === "fulfilled" && dataRes.value.status === "ok",
    });
  }, []);

  const refreshAssets = useCallback(async () => {
    try {
      const list = await getScadaAssets();
      if (!mountedRef.current) return;
      setAssets(list);
      setAssetsError(null);
      setLastSyncIso(new Date().toISOString());
    } catch (err) {
      if (!mountedRef.current) return;
      setAssetsError(
        err instanceof Error ? err.message : "Failed to fetch SCADA assets.",
      );
    } finally {
      if (mountedRef.current) {
        setAssetsLoading(false);
      }
    }
  }, []);

  const refreshPendingHitl = useCallback(async () => {
    try {
      const list = await getPendingHitl();
      if (!mountedRef.current) return;
      setPendingHitl(list);
      setHitlError(null);
    } catch (err) {
      if (!mountedRef.current) return;
      setHitlError(
        err instanceof Error ? err.message : "Failed to fetch HITL queue.",
      );
    } finally {
      if (mountedRef.current) {
        setHitlLoading(false);
      }
    }
  }, []);

  const refreshAuditLog = useCallback(async () => {
    try {
      const list = await getAuditLog();
      if (!mountedRef.current) return;
      setAuditEntries(list);
      setAuditError(null);
    } catch (err) {
      if (!mountedRef.current) return;
      setAuditError(
        err instanceof Error ? err.message : "Failed to fetch audit log.",
      );
    } finally {
      if (mountedRef.current) {
        setAuditLoading(false);
      }
    }
  }, []);

  const refreshControlState = useCallback(async () => {
    await Promise.all([refreshPendingHitl(), refreshAuditLog(), refreshAssets()]);
  }, [refreshPendingHitl, refreshAuditLog, refreshAssets]);

  // Initial token, data, and health fetch
  useEffect(() => {
    void acquireTokenForRole("operator").catch((err) => {
      if (mountedRef.current) {
        setAuthError(
          err instanceof Error
            ? `Initial operator token fetch failed: ${err.message}`
            : "Initial operator token fetch failed.",
        );
      }
    });
    void refreshHealth();
    void refreshAssets();
    void refreshPendingHitl();
    void refreshAuditLog();
  }, [
    acquireTokenForRole,
    refreshHealth,
    refreshAssets,
    refreshPendingHitl,
    refreshAuditLog,
  ]);

  // 2000ms SCADA telemetry polling with clean unmount cleanup
  useEffect(() => {
    const scadaTimer = window.setInterval(() => {
      void refreshAssets();
    }, 2000);
    return () => {
      window.clearInterval(scadaTimer);
    };
  }, [refreshAssets]);

  // 5000ms health & control-gateway queue polling
  useEffect(() => {
    const ctrlTimer = window.setInterval(() => {
      void refreshHealth();
      void refreshPendingHitl();
      void refreshAuditLog();
    }, 5000);
    return () => {
      window.clearInterval(ctrlTimer);
    };
  }, [refreshHealth, refreshPendingHitl, refreshAuditLog]);

  const handleInjectFault = useCallback(
    async (assetId: string) => {
      const updated = await injectScadaFault(assetId);
      if (!mountedRef.current) return;
      setAssets((prev) =>
        prev.map((item) => (item.asset_id === updated.asset_id ? updated : item)),
      );
      setLastSyncIso(new Date().toISOString());
    },
    [],
  );

  const handleResetAsset = useCallback(async (assetId: string) => {
    const updated = await resetScadaAsset(assetId);
    if (!mountedRef.current) return;
    setAssets((prev) =>
      prev.map((item) => (item.asset_id === updated.asset_id ? updated : item)),
    );
    setLastSyncIso(new Date().toISOString());
  }, []);

  const handleResetAllAssets = useCallback(async () => {
    const updated = await resetAllScadaAssets();
    if (!mountedRef.current) return;
    setAssets(updated);
    setLastSyncIso(new Date().toISOString());
  }, []);

  return (
    <div className="flex min-h-screen flex-col bg-[#F7F8FA] text-[#12161F]">
      <AppHeader
        health={health}
        activeRole={activeRole}
        roleLoading={roleLoading}
        onSelectRole={(role) => void handleSelectRole(role)}
      />

      <div className="flex min-h-0 flex-1 flex-col md:flex-row">
        <Sidebar
          activeView={activeView}
          onSelectView={setActiveView}
          pendingHitlCount={pendingHitl.length}
        />

        <main className="flex-1 overflow-y-auto p-4 sm:p-6 lg:p-8">
          {authError ? (
            <div
              role="alert"
              className="mx-auto mb-5 flex max-w-7xl items-center justify-between gap-3 rounded-xl border border-[#FDE68A] bg-[#FFFBEB] px-4 py-3 text-xs text-[#B45309]"
            >
              <span>{authError}</span>
              <button
                type="button"
                onClick={() => void handleSelectRole(activeRole)}
                className="shrink-0 rounded border border-[#FDE68A] bg-[#FFFFFF] px-2.5 py-1 font-medium text-[#B45309] hover:bg-[#FFFBEB]"
              >
                Retry Token
              </button>
            </div>
          ) : null}

          <div className={activeView === "overview" ? "block" : "hidden"}>
            <OverviewTelemetryView
              assets={assets}
              assetsLoading={assetsLoading}
              assetsError={assetsError}
              lastSyncIso={lastSyncIso}
              auditEntries={auditEntries}
              pendingHitl={pendingHitl}
              onRetryAssets={refreshAssets}
              onInjectFault={handleInjectFault}
              onResetAsset={handleResetAsset}
              onResetAllAssets={handleResetAllAssets}
            />
          </div>

          <div className={activeView === "ticket-lab" ? "block" : "hidden"}>
            <TicketGatewayLabView
              activeRole={activeRole}
              assets={assets}
              ensureToken={ensureToken}
              onEvaluationComplete={refreshControlState}
              onOpenFlowchart={handleOpenFlowchart}
            />
          </div>

          <div className={activeView === "telemetry-chat" ? "block h-full" : "hidden"}>
            <TelemetryChatView
              activeRole={activeRole}
              assets={assets}
              ensureToken={ensureToken}
              onEvaluationComplete={refreshControlState}
              onNavigateToHitl={() => setActiveView("hitl")}
              onOpenFlowchart={handleOpenFlowchart}
            />
          </div>

          <div className={activeView === "hitl" ? "block" : "hidden"}>
            <HitlApprovalsView
              pendingItems={pendingHitl}
              loading={hitlLoading}
              error={hitlError}
              assets={assets}
              activeRole={activeRole}
              onRefreshAll={refreshControlState}
            />
          </div>

          <div className={activeView === "audit" ? "block" : "hidden"}>
            <SecurityAuditLogView
              entries={auditEntries}
              loading={auditLoading}
              error={auditError}
              onRefresh={refreshAuditLog}
            />
          </div>

          <div className={activeView === "compare" ? "block" : "hidden"}>
            <ComparisonBenchmarkView
              activeRole={activeRole}
              ensureToken={ensureToken}
              onEvaluationComplete={refreshControlState}
              onOpenFlowchart={handleOpenFlowchart}
            />
          </div>
        </main>
      </div>

      <MultiTaskTreeWidget
        trace={flowchartData}
        onOpenWhiteboard={() => setFlowchartModalOpen(true)}
      />

      <PipelineFlowchartModal
        open={flowchartModalOpen && flowchartData !== null}
        onClose={() => setFlowchartModalOpen(false)}
        rawTicket={flowchartData?.rawTicket ?? ""}
        userPrompt={flowchartData?.userPrompt ?? ""}
        extraction={flowchartData?.extraction ?? null}
        room1Error={flowchartData?.room1Error ?? null}
        response={flowchartData?.response ?? null}
        orchestration={flowchartData?.orchestration ?? null}
      />
    </div>
  );
}

export default App;
