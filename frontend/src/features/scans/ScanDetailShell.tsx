import { AnimatePresence, motion } from "motion/react";
import { X } from "lucide-react";
import type { ReactNode } from "react";

export type DetailTab = "analysis" | "results";

type ScanDetailShellProps = {
  selectedScan: string | null;
  detailTab: DetailTab;
  onTabChange: (tab: DetailTab) => void;
  onClose: () => void;
  children: ReactNode;
};

export function ScanDetailShell({
  selectedScan,
  detailTab,
  onTabChange,
  onClose,
  children,
}: ScanDetailShellProps) {
  return (
    <AnimatePresence>
      {selectedScan && (
        <motion.main
          key="scan-detail"
          initial={{ opacity: 0, x: 24, scale: 0.985 }}
          animate={{ opacity: 1, x: 0, scale: 1 }}
          exit={{ opacity: 0, x: 24, scale: 0.985 }}
          transition={{ duration: 0.28, ease: [0.22, 1, 0.36, 1] }}
          className="min-w-0 flex-1 overflow-hidden"
        >
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-200 pb-2">
              <div className="min-w-0">
                <h2 className="text-xl font-semibold">
                  Scan{" "}
                  <span className="font-mono text-sm text-gray-400">
                    {selectedScan.slice(0, 8)}
                  </span>
                </h2>
              </div>
              <div className="flex flex-wrap items-center gap-1 text-sm">
                <button
                  type="button"
                  onClick={() => onTabChange("analysis")}
                  className={`rounded px-3 py-1.5 ${
                    detailTab === "analysis"
                      ? "bg-gray-900 text-white"
                      : "text-gray-600 hover:bg-gray-100"
                  }`}
                >
                  AI Analysis
                </button>
                <button
                  type="button"
                  onClick={() => onTabChange("results")}
                  className={`rounded px-3 py-1.5 ${
                    detailTab === "results"
                      ? "bg-gray-900 text-white"
                      : "text-gray-600 hover:bg-gray-100"
                  }`}
                >
                  Module Results
                </button>
                <button
                  type="button"
                  onClick={onClose}
                  aria-label="Close scan"
                  title="Close scan"
                  className="ml-1 inline-flex h-8 w-8 items-center justify-center rounded text-lg leading-none text-gray-500 hover:bg-gray-100 hover:text-gray-800"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>
            </div>

            {children}
          </div>
        </motion.main>
      )}
    </AnimatePresence>
  );
}
