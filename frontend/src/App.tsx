import { useCallback, useEffect, useState } from "react";
import {
  createScan,
  createTarget,
  getScanResults,
  listScans,
  listTargets,
  type Scan,
  type ScanResult,
  type Target,
} from "./api/recon";

// Deliberately a single-file, dependency-light UI: register a target, queue a
// scan, and read back raw per-module results. A starting point to extend.

const STATUS_COLORS: Record<string, string> = {
  queued: "bg-gray-200 text-gray-700",
  running: "bg-blue-200 text-blue-800",
  completed: "bg-green-200 text-green-800",
  failed: "bg-red-200 text-red-800",
};

function StatusBadge({ status }: { status: string }) {
  const cls = STATUS_COLORS[status] ?? "bg-gray-200 text-gray-700";
  return (
    <span className={`rounded px-2 py-0.5 text-xs font-medium ${cls}`}>{status}</span>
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

  const refresh = useCallback(async () => {
    try {
      const [t, s] = await Promise.all([listTargets(), listScans()]);
      setTargets(t);
      setScans(s);
    } catch {
      setError("Cannot reach the API at http://localhost:8000 — is the backend running?");
    }
  }, []);

  // Initial load + poll scans so statuses update as the worker runs them.
  useEffect(() => {
    refresh();
    const id = setInterval(refresh, 4000);
    return () => clearInterval(id);
  }, [refresh]);

  // Poll the selected scan's results.
  useEffect(() => {
    if (!selectedScan) return;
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

  return (
    <div className="mx-auto max-w-4xl space-y-8 p-6">
      <header>
        <h1 className="text-3xl font-bold">ReconAI</h1>
        <p className="text-sm text-gray-500">Queue scans and inspect raw module output.</p>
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
                <StatusBadge status={s.status} />
              </div>
            </li>
          ))}
        </ul>
      </section>

      {/* Results */}
      {selectedScan && (
        <section className="space-y-3">
          <h2 className="text-xl font-semibold">
            Raw results <span className="font-mono text-sm text-gray-400">{selectedScan.slice(0, 8)}</span>
          </h2>
          {results.length === 0 ? (
            <p className="text-sm text-gray-400">
              No results yet — the worker may still be running (or not started).
            </p>
          ) : (
            results.map((r) => (
              <details key={r.id} className="rounded border" open>
                <summary className="cursor-pointer bg-gray-50 px-3 py-2 font-mono text-sm">
                  {r.module}
                </summary>
                <pre className="overflow-x-auto px-3 py-2 text-xs">
                  {JSON.stringify(r.raw_output, null, 2)}
                </pre>
              </details>
            ))
          )}
        </section>
      )}
    </div>
  );
}
