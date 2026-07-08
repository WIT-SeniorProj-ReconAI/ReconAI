import { AnimatePresence, motion } from "motion/react";
import { X } from "lucide-react";
import type { ReactNode } from "react";
import { Button } from "../../components/ui/Button";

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
                <Button
                  onClick={() => onTabChange("analysis")}
                  variant={detailTab === "analysis" ? "selected" : "ghost"}
                >
                  AI Analysis
                </Button>
                <Button
                  onClick={() => onTabChange("results")}
                  variant={detailTab === "results" ? "selected" : "ghost"}
                >
                  Module Results
                </Button>
                <Button
                  onClick={onClose}
                  aria-label="Close scan"
                  title="Close scan"
                  variant="ghost"
                  size="icon"
                  className="ml-1"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                </Button>
              </div>
            </div>

            {children}
          </div>
        </motion.main>
      )}
    </AnimatePresence>
  );
}
