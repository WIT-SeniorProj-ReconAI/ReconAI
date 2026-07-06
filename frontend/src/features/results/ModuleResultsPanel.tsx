import type { ScanResult } from "../../api/recon";
import { ModuleResultCard } from "./ModuleResultCard";

export function ModuleResultsPanel({ results }: { results: ScanResult[] }) {
  return (
    <section className="space-y-4">
      <div className="space-y-2">
        <h3 className="text-sm font-semibold text-gray-600">Module results</h3>
        {results.length === 0 ? (
          <p className="text-sm text-gray-400">
            No results yet - the worker may still be running (or not started).
          </p>
        ) : (
          <div className="space-y-3">
            {results.map((r) => (
              <ModuleResultCard key={r.id} result={r} />
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
