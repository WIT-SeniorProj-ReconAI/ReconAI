import { useCallback, useEffect, useRef, useState } from "react";
import {
  createScan,
  createTarget,
  getScanResults,
  listScans,
  listTargets,
  type Scan,
  type ScanResult,
  type Target,
  type User,
} from "../../api/recon";

const FRONTEND_AUTH_PROOF = "Authorization confirmed in ReconAI frontend";
export const SCANS_PER_PAGE = 8;

type UseScanDashboardArgs = {
  user: User | null;
  selectedScan: string | null;
  onAuthExpired: () => void;
  onError: (message: string) => void;
};

export function useScanDashboard({
  user,
  selectedScan,
  onAuthExpired,
  onError,
}: UseScanDashboardArgs) {
  const [targets, setTargets] = useState<Target[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [scanPage, setScanPage] = useState(1);
  const [results, setResults] = useState<ScanResult[]>([]);
  const pagedSelectionRef = useRef<string | null>(null);

  const refresh = useCallback(async (): Promise<Scan[]> => {
    if (!user) return [];
    try {
      const [t, s] = await Promise.all([listTargets(), listScans()]);
      setTargets(t);
      setScans(s);
      return s;
    } catch (e) {
      const status = (e as { response?: { status?: number } }).response?.status;
      if (status === 401) {
        onAuthExpired();
        onError("Please sign in to continue.");
      } else {
        onError("Cannot reach the API at http://localhost:8000 - is the backend running?");
      }
      return [];
    }
  }, [onAuthExpired, onError, user]);

  useEffect(() => {
    if (!user) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      const s = await refresh();
      if (!active) return;
      const busy = s.some(
        (x) =>
          x.status === "queued" || x.status === "running" || x.analysis_status === "running",
      );
      timer = setTimeout(tick, busy ? 1500 : 4000);
    };
    tick();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [refresh, user]);

  useEffect(() => {
    const totalPages = Math.max(1, Math.ceil(scans.length / SCANS_PER_PAGE));
    setScanPage((page) => Math.min(page, totalPages));
  }, [scans.length]);

  useEffect(() => {
    if (!selectedScan) {
      pagedSelectionRef.current = null;
      return;
    }
    if (pagedSelectionRef.current === selectedScan) return;
    const index = scans.findIndex((scan) => scan.id === selectedScan);
    if (index === -1) return;
    setScanPage(Math.floor(index / SCANS_PER_PAGE) + 1);
    pagedSelectionRef.current = selectedScan;
  }, [scans, selectedScan]);

  useEffect(() => {
    if (!selectedScan) return;
    setResults([]);
    let active = true;
    const load = () =>
      getScanResults(selectedScan)
        .then((r) => active && setResults(r))
        .catch(() => undefined);
    load();
    const id = setInterval(load, 2000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, [selectedScan]);

  async function addTarget(host: string) {
    await createTarget(host.trim(), FRONTEND_AUTH_PROOF);
    refresh();
  }

  async function queueScan(targetId: string) {
    const scan = await createScan(targetId);
    refresh();
    return scan;
  }

  const scanPageCount = Math.max(1, Math.ceil(scans.length / SCANS_PER_PAGE));
  const scanPageStart = (scanPage - 1) * SCANS_PER_PAGE;
  const pagedScans = scans.slice(scanPageStart, scanPageStart + SCANS_PER_PAGE);

  return {
    targets,
    scans,
    scanPage,
    scanPageCount,
    pagedScans,
    results,
    setTargets,
    setScans,
    setResults,
    setScanPage,
    refresh,
    addTarget,
    queueScan,
  };
}
