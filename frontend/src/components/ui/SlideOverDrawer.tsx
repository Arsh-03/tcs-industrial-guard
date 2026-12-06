import { useEffect, type ReactNode } from "react";
import { X } from "lucide-react";

interface SlideOverDrawerProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  ariaLabel: string;
  maxWidthClass?: "max-w-md" | "max-w-lg" | "max-w-xl" | "max-w-2xl";
  footer?: ReactNode;
  children: ReactNode;
}

export function SlideOverDrawer({
  open,
  onClose,
  title,
  subtitle,
  ariaLabel,
  maxWidthClass = "max-w-md",
  footer,
  children,
}: SlideOverDrawerProps) {
  useEffect(() => {
    if (!open) return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onClose();
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [open, onClose]);

  if (!open) {
    return null;
  }

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      {/* Backdrop */}
      <div
        aria-hidden="true"
        className="fixed inset-0 bg-[#12161F]/25 transition-opacity"
        onClick={onClose}
      />

      {/* Drawer Panel */}
      <div
        role="dialog"
        aria-modal="true"
        aria-label={ariaLabel}
        className={`relative z-10 flex h-full w-full ${maxWidthClass} flex-col border-l border-[#E2E6EC] bg-[#FFFFFF] text-[#12161F]`}
      >
        <div className="flex h-14 shrink-0 items-center justify-between border-b border-[#E2E6EC] px-6">
          <div className="flex min-w-0 items-center gap-2.5">
            <h2 className="truncate text-base font-semibold text-[#12161F]">
              {title}
            </h2>
            {subtitle ? (
              <span className="shrink-0 rounded border border-[#E2E6EC] bg-[#F7F8FA] px-2 py-0.5 font-mono text-xs text-[#5B6475] tabular-nums">
                {subtitle}
              </span>
            ) : null}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={`Close ${ariaLabel}`}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-[#5B6475] transition-colors hover:bg-[#F7F8FA] hover:text-[#12161F] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
          >
            <X className="h-4 w-4" strokeWidth={1.5} />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6">{children}</div>

        {footer ? (
          <div className="shrink-0 border-t border-[#E2E6EC] bg-[#FFFFFF] px-6 py-4">
            {footer}
          </div>
        ) : null}
      </div>
    </div>
  );
}
