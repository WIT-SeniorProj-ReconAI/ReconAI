import type { ScanResult } from "../../api/recon";
import { scanFindings } from "../../lib/moduleFindings";
import { ModuleResultCard } from "./ModuleResultCard";

export function ModuleResultsPanel({ results }: { results: ScanResult[] }) {
  const findingCount = results.reduce((sum, result) => sum + scanFindings(result).length, 0);

  return (
    <section className="rounded border border-gray-200 bg-white p-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="text-sm font-semibold text-gray-700">Module results</h3>
        <div className="flex flex-wrap items-center gap-2 text-xs text-gray-500">
          <span className="rounded border border-gray-200 bg-gray-50 px-2 py-0.5">
            {results.length} {results.length === 1 ? "module" : "modules"}
          </span>
          <span className="rounded border border-gray-200 bg-gray-50 px-2 py-0.5">
            {findingCount} {findingCount === 1 ? "finding" : "findings"}
          </span>
        </div>
      </div>

      <div className="mt-3">
        {results.length === 0 ? (
          <p className="rounded border border-dashed border-gray-200 bg-gray-50 px-3 py-6 text-center text-sm text-gray-400">
            No module results yet.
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
