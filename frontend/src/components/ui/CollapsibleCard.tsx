import { useState, type ReactNode } from "react";
import { ChevronRight } from "lucide-react";

type CollapsibleCardProps = {
  summary: ReactNode;
  aside?: ReactNode;
  children: ReactNode;
  defaultOpen?: boolean;
  className?: string;
  summaryClassName?: string;
  contentClassName?: string;
};

export function CollapsibleCard({
  summary,
  aside,
  children,
  defaultOpen = false,
  className = "",
  summaryClassName = "",
  contentClassName = "px-3 py-3",
}: CollapsibleCardProps) {
  const [open, setOpen] = useState(defaultOpen);

  return (
    <details
      open={open}
      onToggle={(event) => setOpen(event.currentTarget.open)}
      className={`group rounded border border-gray-200 bg-white ${className}`.trim()}
    >
      <summary
        className={
          "flex cursor-pointer list-none items-center justify-between gap-3 px-3 py-2 " +
          `transition hover:bg-gray-50 marker:hidden ${summaryClassName}`
        }
      >
        <div className="flex min-w-0 flex-1 items-center gap-2">
          <ChevronRight
            className={`h-3 w-3 shrink-0 text-gray-400 transition ${open ? "rotate-90" : ""}`}
            aria-hidden="true"
          />
          {summary}
        </div>
        {aside && <div className="shrink-0">{aside}</div>}
      </summary>
      <div className={`border-t border-gray-200 ${contentClassName}`}>{children}</div>
    </details>
  );
}
