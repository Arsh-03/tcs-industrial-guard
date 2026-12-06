import { useMemo, useState } from "react";
import { RefreshCw, Search } from "lucide-react";
import type { AuditEntry } from "../types/api";
import { formatUtcTime, isBlockedDecision } from "../utils/format";
import { DecisionBadge } from "../components/ui/DecisionBadge";
import { AuditTraceDrawer } from "../components/drawers/AuditTraceDrawer";

interface SecurityAuditLogViewProps {
  entries: AuditEntry[];
  loading: boolean;
  error: string | null;
  onRefresh: () => Promise<void>;
}

type AuditFilter = "all" | "blocked" | "pending" | "executed";

const FILTER_OPTIONS: Array<{ id: AuditFilter; label: string }> = [
  { id: "all", label: "All" },
  { id: "blocked", label: "Blocked" },
  { id: "pending", label: "Pending HITL" },
  { id: "executed", label: "Executed" },
];

export function SecurityAuditLogView({
  entries,
  loading,
  error,
  onRefresh,
}: SecurityAuditLogViewProps) {
  const [filter, setFilter] = useState<AuditFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedEntry, setSelectedEntry] = useState<AuditEntry | null>(null);

  const filteredEntries = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    // Reverse chronological (newest-first)
    const newestFirst = [...entries].reverse();
    return newestFirst.filter((entry) => {
      if (filter === "blocked" && !isBlockedDecision(entry.decision)) {
        return false;
      }
      if (filter === "pending" && entry.decision !== "PENDING_HITL") {
        return false;
      }
      if (filter === "executed" && entry.decision !== "EXECUTED") {
        return false;
      }

      if (!query) return true;
      const assetId = entry.response.extracted_facts.asset_id.toLowerCase();
      return (
        entry.request_id.toLowerCase().includes(query) ||
        assetId.includes(query) ||
        entry.role.toLowerCase().includes(query) ||
        entry.decision.toLowerCase().includes(query) ||
        entry.response.reason.toLowerCase().includes(query)
      );
    });
  }, [entries, filter, searchQuery]);

  return (
    <div className="mx-auto flex max-w-7xl flex-col gap-6">
      {/* Page Header & Filter Pills */}
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#12161F]">
            Security Audit Log
          </h1>
          <p className="mt-1 text-sm text-[#5B6475]">
            Deterministic guardrail decisions, RBAC denials, and SCADA
            corroboration traces.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            role="tablist"
            aria-label="Audit Decision Filters"
            className="flex flex-wrap items-center gap-1.5"
          >
            {FILTER_OPTIONS.map((opt) => {
              const active = filter === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setFilter(opt.id)}
                  className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors focus:outline-none focus:ring-2 focus:ring-[#1D4ED8] ${
                    active
                      ? "border-[#1D4ED8] bg-[#1D4ED8] text-[#FFFFFF]"
                      : "border-[#E2E6EC] bg-[#FFFFFF] text-[#5B6475] hover:bg-[#F7F8FA] hover:text-[#12161F]"
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={() => void onRefresh()}
            aria-label="Refresh Audit Log"
            className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] px-2.5 text-xs font-medium text-[#12161F] transition-colors hover:bg-[#F7F8FA]"
          >
            <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.5} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Search Bar */}
      <div className="relative max-w-sm">
        <Search
          className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#5B6475]"
          strokeWidth={1.5}
        />
        <input
          type="search"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          placeholder="Search request ID, asset, role, or reason..."
          aria-label="Search Audit Log"
          className="h-9 w-full rounded-lg border border-[#E2E6EC] bg-[#FFFFFF] pl-9 pr-3 text-xs text-[#12161F] placeholder:text-[#5B6475] focus:border-[#1D4ED8] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
        />
      </div>

      {error ? (
        <div
          role="alert"
          className="flex items-center justify-between gap-3 rounded-xl border border-[#FECACA] bg-[#FEF2F2] p-4 text-xs text-[#B91C1C]"
        >
          <span>{error}</span>
          <button
            type="button"
            onClick={() => void onRefresh()}
            className="rounded border border-[#FECACA] bg-[#FFFFFF] px-2.5 py-1 font-medium"
          >
            Retry
          </button>
        </div>
      ) : null}

      {/* Audit Table */}
      <section className="overflow-hidden rounded-xl border border-[#E2E6EC] bg-[#FFFFFF]">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="h-11 border-b border-[#E2E6EC] bg-[#F7F8FA]">
                <th
                  scope="col"
                  className="whitespace-nowrap px-5 text-xs font-medium text-[#5B6475]"
                >
                  Timestamp
                </th>
                <th
                  scope="col"
                  className="whitespace-nowrap px-4 text-xs font-medium text-[#5B6475]"
                >
                  Request ID
                </th>
                <th
                  scope="col"
                  className="whitespace-nowrap px-4 text-xs font-medium text-[#5B6475]"
                >
                  Role
                </th>
                <th
                  scope="col"
                  className="whitespace-nowrap px-4 text-xs font-medium text-[#5B6475]"
                >
                  Asset
                </th>
                <th
                  scope="col"
                  className="whitespace-nowrap px-4 text-xs font-medium text-[#5B6475]"
                >
                  Decision
                </th>
                <th
                  scope="col"
                  className="px-5 text-xs font-medium text-[#5B6475]"
                >
                  Reason
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E6EC]">
              {loading && entries.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="px-5 py-8 text-center text-xs text-[#5B6475]"
                  >
                    Loading audit log...
                  </td>
                </tr>
              ) : filteredEntries.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="px-5 py-10 text-center text-sm text-[#5B6475]"
                  >
                    No audit entries match the current filter.
                  </td>
                </tr>
              ) : (
                filteredEntries.map((entry, idx) => (
                  <tr
                    key={`${entry.request_id}-${entry.created_at}-${idx}`}
                    tabIndex={0}
                    onClick={() => setSelectedEntry(entry)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setSelectedEntry(entry);
                      }
                    }}
                    className="h-[52px] cursor-pointer transition-colors hover:bg-[#F7F8FA] focus:bg-[#EFF6FF] focus:outline-none"
                  >
                    <td className="whitespace-nowrap px-5 font-mono text-xs text-[#5B6475] tabular-nums">
                      {formatUtcTime(entry.created_at)}
                    </td>
                    <td className="whitespace-nowrap px-4 font-mono text-xs font-medium text-[#12161F] tabular-nums">
                      {entry.request_id}
                    </td>
                    <td className="whitespace-nowrap px-4 text-xs text-[#12161F]">
                      {entry.role}
                    </td>
                    <td className="whitespace-nowrap px-4 font-mono text-xs text-[#12161F]">
                      {entry.response.extracted_facts.asset_id}
                    </td>
                    <td className="whitespace-nowrap px-4">
                      <DecisionBadge decision={entry.decision} />
                    </td>
                    <td className="max-w-md truncate px-5 text-xs text-[#12161F]">
                      {entry.response.reason}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <AuditTraceDrawer
        entry={selectedEntry}
        onClose={() => setSelectedEntry(null)}
      />
    </div>
  );
}
