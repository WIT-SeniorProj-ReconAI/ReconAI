import { useCallback, useEffect, useState } from "react";
import {
  analyzeScan,
  createScan,
  createTarget,
  getScanResults,
  listModels,
  listScans,
  listTargets,
  type AnalyzeResponse,
  type CveCheck,
  type ModelOption,
  type Scan,
  type ScanResult,
  type Target,
} from "./api/recon";

// Deliberately a single-file, dependency-light UI: register a target, queue a
// scan, read raw per-module results, and run an AI analysis (with live CVE
// lookup + NVD validation) over them. A starting point to extend.

const STATUS_COLORS: Record<string, string> = {
  queued: "bg-gray-200 text-gray-700",
  running: "bg-blue-200 text-blue-800",
  completed: "bg-green-200 text-green-800",
  failed: "bg-red-200 text-red-800",
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-red-200 text-red-800",
  medium: "bg-amber-200 text-amber-900",
  low: "bg-blue-200 text-blue-800",
  info: "bg-gray-200 text-gray-700",
};

function Badge({ text, colors }: { text: string; colors: Record<string, string> }) {
  const cls = colors[text.toLowerCase()] ?? "bg-gray-200 text-gray-700";
  return <span className={`rounded px-2 py-0.5 text-xs font-medium ${cls}`}>{text}</span>;
}

function CveBadge({ cve, check }: { cve: string; check: CveCheck | undefined }) {
  const v = check?.verified;
  const cls =
    v === true
      ? "border-green-300 bg-green-100 text-green-800"
      : v === false
        ? "border-red-300 bg-red-100 text-red-800"
        : "border-gray-300 bg-gray-100 text-gray-600";
  const mark = v === true ? "✓ NVD" : v === false ? "✗ not in NVD" : "?";
  return (
    <a
      href={check?.url ?? `https://nvd.nist.gov/vuln/detail/${cve}`}
      target="_blank"
      rel="noreferrer"
      title={check?.summary ?? ""}
      className={`rounded border px-1.5 py-0.5 font-mono text-xs ${cls}`}
    >
      {cve} {mark}
    </a>
  );
}

export default function App() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [selectedScan, setSelectedScan] = useState<string | null>(null);
  const [results, setResults] = useState<ScanResult[]>([]);
  const [host, setHost] = useState("");
  const [authProof, setAuthProof] = useState("");
  const [error, setError] = useState<string | null>(null);

  const [models, setModels] = useState<ModelOption[]>([]);
  const [model, setModel] = useState("");
  const [lookupCves, setLookupCves] = useState(true);
  const [analysis, setAnalysis] = useState<AnalyzeResponse | null>(null);
  const [analyzing, setAnalyzing] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const [t, s] = await Promise.all([listTargets(), listScans()]);
      setTargets(t);
      setScans(s);
    } catch {
      setError("Cannot reach the API at http://localhost:8000 — is the backend running?");
    }
  }, []);

  useEffect(() => {
    refresh();
    const id = setInterval(refresh, 4000);
    return () => clearInterval(id);
  }, [refresh]);

  useEffect(() => {
    listModels()
      .then((m) => {
        setModels(m);
        if (m.length) setModel((cur) => cur || m[0].id);
      })
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!selectedScan) return;
    setAnalysis(null);
    let active = true;
    const load = () =>
      getScanResults(selectedScan)
        .then((r) => active && setResults(r))
        .catch(() => undefined);
    load();
    const id = setInterval(load, 4000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, [selectedScan]);

  async function onAddTarget(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await createTarget(host.trim(), authProof.trim());
      setHost("");
      setAuthProof("");
      refresh();
    } catch {
      setError("Failed to register target.");
    }
  }

  async function onQueueScan(targetId: string) {
    setError(null);
    try {
      const scan = await createScan(targetId);
      setSelectedScan(scan.id);
      refresh();
    } catch {
      setError("Failed to queue scan.");
    }
  }

  async function onAnalyze() {
    if (!selectedScan || !model) return;
    setAnalyzing(true);
    setAnalysis(null);
    try {
      setAnalysis(await analyzeScan(selectedScan, model, lookupCves));
    } catch (e) {
      const detail =
        (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setAnalysis({
        model,
        latency_ms: 0,
        usage: null,
        report: null,
        cve_checks: [],
        cve_queries: [],
        error: detail ?? "Analysis request failed.",
        raw: null,
      });
    } finally {
      setAnalyzing(false);
    }
  }

  const cveById = new Map(
    (analysis?.cve_checks ?? []).map((c) => [c.id.toUpperCase(), c] as const),
  );
  const verifiedCount = (analysis?.cve_checks ?? []).filter((c) => c.verified === true).length;

  return (
    <div className="mx-auto max-w-4xl space-y-8 p-6">
      <header>
        <h1 className="text-3xl font-bold">ReconAI</h1>
        <p className="text-sm text-gray-500">
          Queue scans, inspect raw module output, and run an AI analysis with CVE lookup.
        </p>
      </header>

      {error && (
        <div className="rounded border border-red-300 bg-red-50 px-4 py-2 text-sm text-red-700">
          {error}
        </div>
      )}

      {/* Targets */}
      <section className="space-y-3">
        <h2 className="text-xl font-semibold">Targets</h2>
        <form onSubmit={onAddTarget} className="flex flex-wrap items-end gap-2">
          <label className="flex flex-col text-sm">
            <span className="text-gray-600">Host (IP or domain)</span>
            <input
              className="rounded border px-2 py-1"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="scanme.nmap.org"
              required
            />
          </label>
          <label className="flex flex-col text-sm">
            <span className="text-gray-600">Authorization proof</span>
            <input
              className="rounded border px-2 py-1"
              value={authProof}
              onChange={(e) => setAuthProof(e.target.value)}
              placeholder="e.g. ticket #123 / lab VM"
              required
            />
          </label>
          <button className="rounded bg-gray-800 px-3 py-1.5 text-sm text-white hover:bg-gray-700">
            Add target
          </button>
        </form>

        <ul className="divide-y rounded border">
          {targets.length === 0 && (
            <li className="px-3 py-2 text-sm text-gray-400">No targets yet.</li>
          )}
          {targets.map((t) => (
            <li key={t.id} className="flex items-center justify-between px-3 py-2">
              <span className="font-mono text-sm">{t.host}</span>
              <button
                onClick={() => onQueueScan(t.id)}
                className="rounded bg-blue-600 px-3 py-1 text-sm text-white hover:bg-blue-500"
              >
                Scan
              </button>
            </li>
          ))}
        </ul>
      </section>

      {/* Scans */}
      <section className="space-y-3">
        <h2 className="text-xl font-semibold">Scans</h2>
        <ul className="divide-y rounded border">
          {scans.length === 0 && (
            <li className="px-3 py-2 text-sm text-gray-400">No scans yet.</li>
          )}
          {scans.map((s) => (
            <li
              key={s.id}
              onClick={() => setSelectedScan(s.id)}
              className={`flex cursor-pointer items-center justify-between px-3 py-2 hover:bg-gray-50 ${
                selectedScan === s.id ? "bg-gray-100" : ""
              }`}
            >
              <span className="font-mono text-sm">{s.host}</span>
              <div className="flex items-center gap-3">
                <span className="font-mono text-xs text-gray-400">{s.id.slice(0, 8)}</span>
                <Badge text={s.status} colors={STATUS_COLORS} />
              </div>
            </li>
          ))}
        </ul>
      </section>

      {/* Selected scan: AI analysis + raw results */}
      {selectedScan && (
        <section className="space-y-4">
          <h2 className="text-xl font-semibold">
            Scan <span className="font-mono text-sm text-gray-400">{selectedScan.slice(0, 8)}</span>
          </h2>

          <div className="rounded border p-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold">AI analysis</span>
              <select
                value={model}
                onChange={(e) => setModel(e.target.value)}
                className="rounded border px-2 py-1 text-sm"
              >
                {models.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.label}
                  </option>
                ))}
              </select>
              <label className="flex items-center gap-1 text-sm text-gray-600">
                <input
                  type="checkbox"
                  checked={lookupCves}
                  onChange={(e) => setLookupCves(e.target.checked)}
                />
                Look up CVEs (NVD)
              </label>
              <button
                onClick={onAnalyze}
                disabled={analyzing || !model}
                className="rounded bg-indigo-600 px-3 py-1 text-sm text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                {analyzing ? "Analyzing…" : "Run AI analysis"}
              </button>
              {analysis && !analysis.error && (
                <span className="text-xs text-gray-400">
                  {analysis.model} · {analysis.latency_ms} ms
                </span>
              )}
            </div>

            {analyzing && <p className="mt-3 text-sm text-gray-500">Asking the model…</p>}

            {analysis?.error && (
              <div className="mt-3 rounded border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">
                {analysis.error}
              </div>
            )}

            {analysis?.report && (
              <div className="mt-3 space-y-4">
                <div className="flex items-start gap-2">
                  {analysis.report.overall_risk && (
                    <Badge text={analysis.report.overall_risk} colors={SEVERITY_COLORS} />
                  )}
                  <p className="text-sm text-gray-700">{analysis.report.summary}</p>
                </div>

                {(analysis.cve_queries.length > 0 || analysis.cve_checks.length > 0) && (
                  <p className="text-xs text-gray-500">
                    {analysis.cve_queries.length > 0 && (
                      <>Searched NVD for: {analysis.cve_queries.join(", ")}. </>
                    )}
                    {analysis.cve_checks.length > 0 && (
                      <>
                        CVEs cited: {verifiedCount}/{analysis.cve_checks.length} verified against NVD.
                      </>
                    )}
                  </p>
                )}

                {analysis.report.findings.map((f, i) => (
                  <div key={i} className="rounded border-l-4 border-gray-200 bg-gray-50 p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge text={f.severity} colors={SEVERITY_COLORS} />
                      <span className="font-semibold">{f.title}</span>
                      {f.affected && (
                        <span className="font-mono text-xs text-gray-500">{f.affected}</span>
                      )}
                    </div>
                    {f.explanation && <p className="mt-2 text-sm text-gray-700">{f.explanation}</p>}
                    {f.remediation && (
                      <p className="mt-1 text-sm">
                        <span className="font-semibold text-gray-600">Fix: </span>
                        {f.remediation}
                      </p>
                    )}
                    {f.cves.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1">
                        {f.cves.map((cve) => (
                          <CveBadge key={cve} cve={cve} check={cveById.get(cve.toUpperCase())} />
                        ))}
                      </div>
                    )}
                    {f.evidence && (
                      <p className="mt-1 text-xs text-gray-500">
                        <span className="font-semibold">Evidence: </span>
                        {f.evidence}
                      </p>
                    )}
                  </div>
                ))}

                {analysis.report.attack_chains.length > 0 && (
                  <div>
                    <h3 className="text-sm font-semibold">Attack chains</h3>
                    <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-gray-700">
                      {analysis.report.attack_chains.map((c, i) => (
                        <li key={i}>{c}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Raw results */}
          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-gray-600">Raw module output</h3>
            {results.length === 0 ? (
              <p className="text-sm text-gray-400">
                No results yet — the worker may still be running (or not started).
              </p>
            ) : (
              results.map((r) => (
                <details key={r.id} className="rounded border">
                  <summary className="cursor-pointer bg-gray-50 px-3 py-2 font-mono text-sm">
                    {r.module}
                  </summary>
                  <pre className="overflow-x-auto px-3 py-2 text-xs">
                    {JSON.stringify(r.raw_output, null, 2)}
                  </pre>
                </details>
              ))
            )}
          </div>
        </section>
      )}
    </div>
  );
}
