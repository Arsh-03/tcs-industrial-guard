import {
  Activity,
  BarChart3,
  FileText,
  MessageSquare,
  ShieldAlert,
  Terminal,
} from "lucide-react";

export type NavView =
  | "overview"
  | "ticket-lab"
  | "telemetry-chat"
  | "hitl"
  | "audit"
  | "compare";

interface SidebarProps {
  activeView: NavView;
  onSelectView: (view: NavView) => void;
  pendingHitlCount: number;
}

const NAV_ITEMS: Array<{
  id: NavView;
  label: string;
  shortLabel: string;
  icon: typeof Activity;
}> = [
  {
    id: "overview",
    label: "Overview & Telemetry",
    shortLabel: "Overview",
    icon: Activity,
  },
  {
    id: "ticket-lab",
    label: "Ticket & Gateway Lab",
    shortLabel: "Ticket Lab",
    icon: Terminal,
  },
  {
    id: "telemetry-chat",
    label: "Telemetry Chat",
    shortLabel: "Chat",
    icon: MessageSquare,
  },
  {
    id: "hitl",
    label: "HITL Approvals",
    shortLabel: "HITL",
    icon: ShieldAlert,
  },
  {
    id: "audit",
    label: "Security Audit Log",
    shortLabel: "Audit Log",
    icon: FileText,
  },
  {
    id: "compare",
    label: "Compare & Benchmarks",
    shortLabel: "Compare",
    icon: BarChart3,
  },
];

export function Sidebar({
  activeView,
  onSelectView,
  pendingHitlCount,
}: SidebarProps) {
  return (
    <>
      {/* Desktop Slim Left Sidebar (w-56) */}
      <aside className="hidden w-56 shrink-0 flex-col border-r border-[#E2E6EC] bg-[#FFFFFF] px-2.5 py-4 md:flex">
        <div className="mb-3 border-b border-[#E2E6EC] px-2.5 pb-3">
          <p className="text-xs font-medium uppercase tracking-wider text-[#5B6475]">
            Dual-Gateway Console
          </p>
        </div>

        <nav aria-label="Primary Navigation" className="flex flex-1 flex-col gap-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => onSelectView(item.id)}
                className={`flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left text-sm transition-colors focus:outline-none focus:ring-2 focus:ring-[#1D4ED8] ${
                  active
                    ? "border-l-2 border-[#1D4ED8] bg-[#EFF6FF] font-semibold text-[#1D4ED8]"
                    : "border-l-2 border-transparent font-medium text-[#5B6475] hover:bg-[#F7F8FA] hover:text-[#12161F]"
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="h-4 w-4 shrink-0" strokeWidth={1.5} />
                  <span>{item.label}</span>
                </span>
                {item.id === "hitl" && pendingHitlCount > 0 ? (
                  <span className="inline-flex min-w-[20px] items-center justify-center rounded border border-[#FDE68A] bg-[#FFFBEB] px-1.5 py-0.5 font-mono text-xs font-medium text-[#B45309] tabular-nums">
                    {pendingHitlCount}
                  </span>
                ) : null}
              </button>
            );
          })}
        </nav>

        <div className="mt-auto border-t border-[#E2E6EC] px-2.5 pt-3">
          <div className="flex items-center justify-between font-mono text-xs text-[#5B6475]">
            <span>PORTS</span>
            <span className="text-[#12161F] tabular-nums">8000·8001·8002</span>
          </div>
        </div>
      </aside>

      {/* Mobile Responsive Navigation Bar (<768px) */}
      <nav
        aria-label="Mobile Navigation"
        className="flex w-full shrink-0 items-center gap-1 overflow-x-auto border-b border-[#E2E6EC] bg-[#FFFFFF] px-3 py-2 md:hidden"
      >
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              aria-current={active ? "page" : undefined}
              onClick={() => onSelectView(item.id)}
              className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                active
                  ? "border-[#1D4ED8] bg-[#EFF6FF] text-[#1D4ED8]"
                  : "border-[#E2E6EC] bg-[#FFFFFF] text-[#5B6475]"
              }`}
            >
              <Icon className="h-3.5 w-3.5" strokeWidth={1.5} />
              <span>{item.shortLabel}</span>
              {item.id === "hitl" && pendingHitlCount > 0 ? (
                <span className="rounded bg-[#FFFBEB] px-1 font-mono text-[11px] text-[#B45309] tabular-nums">
                  {pendingHitlCount}
                </span>
              ) : null}
            </button>
          );
        })}
      </nav>
    </>
  );
}
