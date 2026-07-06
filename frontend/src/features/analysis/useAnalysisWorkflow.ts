import { useCallback, useEffect, useRef, useState } from "react";
import {
  getAnalysis,
  listModels,
  streamAnalysis,
  type AnalyzeResponse,
  type ModelOption,
  type Scan,
  type User,
} from "../../api/recon";

type UseAnalysisWorkflowArgs = {
  user: User;
  selectedScan: string | null;
  scans: Scan[];
  refresh: () => Promise<Scan[]>;
};

export function useAnalysisWorkflow({
  user,
  selectedScan,
  scans,
  refresh,
}: UseAnalysisWorkflowArgs) {
  const [models, setModels] = useState<ModelOption[]>([]);
  const [model, setModel] = useState("");
  const [lookupCves, setLookupCves] = useState(true);
  const [analysis, setAnalysis] = useState<AnalyzeResponse | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [streamText, setStreamText] = useState("");
  const [streamStatus, setStreamStatus] = useState<string | null>(null);

  const streamAbortRef = useRef<(() => void) | null>(null);
  const autoStartedRef = useRef<string | null>(null);
  const analysisCacheRef = useRef<Map<string, AnalyzeResponse>>(new Map());
  const analysisLoadingRef = useRef<Set<string>>(new Set());
  const selectedScanRef = useRef<string | null>(null);
  const streamBoxRef = useRef<HTMLPreElement>(null);

  useEffect(() => {
    listModels()
      .then((m) => {
        setModels(m);
        if (m.length) {
          const savedDefault = m.find((option) => option.id === user.default_model_id)?.id;
          const globalDefault = m.find((option) => option.is_default)?.id;
          setModel(savedDefault || globalDefault || m[0].id);
        }
      })
      .catch(() => undefined);
  }, [user]);

  useEffect(() => {
    selectedScanRef.current = selectedScan;
    streamAbortRef.current?.();
    streamAbortRef.current = null;
    setAnalysis(selectedScan ? analysisCacheRef.current.get(selectedScan) ?? null : null);
    setStreamText("");
    setStreamStatus(null);
    setAnalyzing(false);
  }, [selectedScan]);

  const startStream = useCallback(
    (scanId: string, opts: { force?: boolean } = {}) => {
      if (!model) return;
      streamAbortRef.current?.();
      setAnalysis(null);
      setStreamText("");
      setStreamStatus("Connecting...");
      setAnalyzing(true);
      streamAbortRef.current = streamAnalysis(
        scanId,
        model,
        lookupCves,
        {
          onToken: (t) => setStreamText((s) => s + t),
          onStatus: (m) => setStreamStatus(m),
          onDone: (resp) => {
            setAnalysis(resp);
            setAnalyzing(false);
            setStreamStatus(null);
            streamAbortRef.current = null;
            analysisCacheRef.current.set(scanId, resp);
            refresh();
          },
          onError: (m) => {
            setAnalyzing(false);
            setStreamStatus(null);
            streamAbortRef.current = null;
            setAnalysis({
              model,
              latency_ms: 0,
              usage: null,
              cost_usd: null,
              report: null,
              cve_checks: [],
              cve_queries: [],
              error: m,
              raw: null,
            });
          },
        },
        opts,
      );
    },
    [lookupCves, model, refresh],
  );

  useEffect(() => {
    if (!selectedScan) return;
    const sel = scans.find((s) => s.id === selectedScan);
    if (!sel) return;

    if (sel.analysis_status === "done") {
      const cached = analysisCacheRef.current.get(selectedScan);
      if (cached) {
        setAnalysis(cached);
      } else if (!analysisLoadingRef.current.has(selectedScan)) {
        analysisLoadingRef.current.add(selectedScan);
        getAnalysis(selectedScan)
          .then((st) => {
            if (!st.analysis) return;
            analysisCacheRef.current.set(selectedScan, st.analysis);
            if (selectedScanRef.current === selectedScan) setAnalysis(st.analysis);
          })
          .catch(() => undefined)
          .finally(() => analysisLoadingRef.current.delete(selectedScan));
      }
      return;
    }
    if (
      sel.status === "completed" &&
      sel.analysis_status === "none" &&
      model &&
      autoStartedRef.current !== selectedScan
    ) {
      autoStartedRef.current = selectedScan;
      startStream(selectedScan);
    }
  }, [model, scans, selectedScan, startStream]);

  useEffect(
    () => () => {
      streamAbortRef.current?.();
    },
    [],
  );

  useEffect(() => {
    const el = streamBoxRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [streamText, streamStatus]);

  const selectedScanRow = selectedScan ? scans.find((s) => s.id === selectedScan) : null;
  const analysisRunningElsewhere = selectedScanRow?.analysis_status === "running" && !analyzing;
  const analysisLocked = Boolean(
    selectedScanRow &&
      (selectedScanRow.status !== "completed" || selectedScanRow.analysis_status === "running"),
  );
  const analysisLockMessage =
    selectedScanRow?.status === "failed"
      ? "AI analysis is unavailable because this scan failed."
      : selectedScanRow?.status === "queued" || selectedScanRow?.status === "running"
        ? "AI analysis will be available when this scan completes."
        : analysisRunningElsewhere
          ? "AI analysis is running. You can leave this page; the report will be saved when it finishes."
          : null;
  const analysisButtonLabel = analysisRunningElsewhere
    ? "Generating..."
    : analyzing
      ? "Generating..."
      : analysis
        ? "Re-run (live)"
        : "Run AI analysis";
  const cveById = new Map(
    (analysis?.cve_checks ?? []).map((c) => [c.id.toUpperCase(), c] as const),
  );
  const verifiedCount = (analysis?.cve_checks ?? []).filter((c) => c.verified === true).length;

  function rerun() {
    if (!selectedScan || analysisLocked) return;
    autoStartedRef.current = selectedScan;
    analysisCacheRef.current.delete(selectedScan);
    analysisLoadingRef.current.delete(selectedScan);
    startStream(selectedScan, { force: true });
  }

  return {
    models,
    model,
    lookupCves,
    analysis,
    analyzing,
    streamText,
    streamStatus,
    streamBoxRef,
    cveById,
    verifiedCount,
    analysisLocked,
    analysisLockMessage,
    analysisButtonLabel,
    setModel,
    setLookupCves,
    rerun,
  };
}
