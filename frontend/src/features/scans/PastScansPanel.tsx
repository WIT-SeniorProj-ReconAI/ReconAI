import type { Scan } from "../../api/recon";
import { Badge, STATUS_COLORS } from "../../components/ui/Badge";
import { Paginator } from "../../components/ui/Paginator";
import { formatScanDate } from "../../lib/dates";
import { SCANS_PER_PAGE } from "./useScanDashboard";

function ScanProgress({ scan }: { scan: Scan }) {
  if (scan.status !== "running" && scan.status !== "queued") return null;
  const total = scan.modules_total ?? 0;
  const done = scan.modules_done;
  const pct = total > 0 ? Math.round((done / total) * 100) : 0;
  return (
    <div className="mt-1">
      <div className="h-1.5 w-full overflow-hidden rounded bg-gray-200">
        <div
          className={`h-full bg-blue-500 transition-all duration-500 ${
            total === 0 ? "w-1/3 animate-pulse" : ""
          }`}
          style={total > 0 ? { width: `${pct}%` } : undefined}
        />
      </div>
      <p className="mt-0.5 text-[11px] text-gray-400">
        {total > 0 ? `${done}/${total} modules` : "starting..."}
      </p>
    </div>
  );
}

type PastScansPanelProps = {
  scans: Scan[];
  pagedScans: Scan[];
  selectedScan: string | null;
  scanPage: number;
  scanPageCount: number;
  onOpenScan: (scanId: string) => void;
  onPageChange: (page: number) => void;
};

export function PastScansPanel({
  scans,
  pagedScans,
  selectedScan,
  scanPage,
  scanPageCount,
  onOpenScan,
  onPageChange,
}: PastScansPanelProps) {
  return (
    <section className="rounded border border-gray-200 bg-white">
      <div className="border-b border-gray-200 px-3 py-2">
        <h2 className="text-base font-semibold">Past scans</h2>
      </div>
      <ul className="divide-y">
        {scans.length === 0 && (
          <li className="px-3 py-2 text-sm text-gray-400">No scans yet.</li>
        )}
        {pagedScans.map((s) => (
          <li
            key={s.id}
            onClick={() => {
              onOpenScan(s.id);
            }}
            className={`cursor-pointer px-3 py-2 hover:bg-gray-50 ${
              selectedScan === s.id ? "bg-gray-100" : ""
            }`}
          >
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <p className="truncate font-mono text-sm" title={s.host}>
                  {s.host}
                </p>
                <p className="mt-0.5 text-xs text-gray-400">{formatScanDate(s.queued_at)}</p>
              </div>
              <div className="flex shrink-0 items-center gap-2 self-center">
                <Badge text={s.status} colors={STATUS_COLORS} />
              </div>
            </div>
            <ScanProgress scan={s} />
          </li>
        ))}
      </ul>
      {scans.length > SCANS_PER_PAGE && (
        <div className="flex items-center justify-center border-t border-gray-200 px-3 py-2">
          <Paginator page={scanPage} pageCount={scanPageCount} onPageChange={onPageChange} />
        </div>
      )}
    </section>
  );
}
