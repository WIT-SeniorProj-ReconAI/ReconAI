import type { ReactNode } from "react";
import { createPortal } from "react-dom";
import { Button } from "./Button";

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
  return createPortal(
    <div className="fixed inset-0 z-[100] overflow-y-auto bg-gray-950/50">
      <div className="flex min-h-dvh items-center justify-center p-4">
        <div className={`w-full ${widthClass} rounded bg-white p-4 shadow-xl`}>
          <div className="mb-4 flex items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold">{title}</h2>
              {subtitle && <p className="text-sm text-gray-500">{subtitle}</p>}
            </div>
            <Button variant="ghost" onClick={onClose}>
              Close
            </Button>
          </div>
          {children}
        </div>
      </div>
    </div>,
    document.body,
  );
}
