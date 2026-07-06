import type { ReactNode } from "react";

type DialogShellProps = {
  title: string;
  subtitle?: string;
  widthClass?: string;
  onClose: () => void;
  children: ReactNode;
};

export function DialogShell({
  title,
  subtitle,
  widthClass = "max-w-md",
  onClose,
  children,
}: DialogShellProps) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/30 p-4">
      <div className={`w-full ${widthClass} rounded bg-white p-4 shadow-xl`}>
        <div className="mb-4 flex items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold">{title}</h2>
            {subtitle && <p className="text-sm text-gray-500">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded px-2 py-1 text-sm text-gray-500 hover:bg-gray-100"
          >
            Close
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}
