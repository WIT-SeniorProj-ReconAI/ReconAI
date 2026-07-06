import type { RefObject } from "react";
import type { AnalyzeResponse, CveCheck, ModelOption } from "../../api/recon";
import { reportPdfUrl } from "../../api/recon";
import { Badge, SEVERITY_COLORS } from "../../components/ui/Badge";
import { Markdown } from "../../components/ui/Markdown";
import { ThinkingIcon } from "../../components/ui/ThinkingIcon";
import { groupModelsByLab } from "../../lib/models";
import { AnalysisFindingCard } from "./AnalysisFindingCard";
import { AttackChainCard } from "./AttackChainCard";

type AnalysisPanelProps = {
  selectedScan: string;
  models: ModelOption[];
  model: string;
  lookupCves: boolean;
  analysis: AnalyzeResponse | null;
  analyzing: boolean;
  streamText: string;
  streamStatus: string | null;
  streamBoxRef: RefObject<HTMLPreElement>;
  cveById: Map<string, CveCheck>;
  verifiedCount: number;
  analysisLocked: boolean;
  analysisLockMessage: string | null;
  analysisButtonLabel: string;
  onModelChange: (model: string) => void;
  onLookupCvesChange: (lookup: boolean) => void;
  onRerun: () => void;
};

export function AnalysisPanel({
  selectedScan,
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
  onModelChange,
  onLookupCvesChange,
  onRerun,
}: AnalysisPanelProps) {
  return (
    <section className="space-y-4">
      <div className="rounded border p-3">
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={model}
            onChange={(e) => onModelChange(e.target.value)}
            disabled={analysisLocked}
            className="rounded border px-2 py-1 text-sm"
          >
            {groupModelsByLab(models).map((group) => (
              <optgroup key={group.lab} label={group.lab}>
                {group.options.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.label}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
          <label className="flex items-center gap-1 text-sm text-gray-600">
            <input
              type="checkbox"
              checked={lookupCves}
              disabled={analysisLocked}
              onChange={(e) => onLookupCvesChange(e.target.checked)}
            />
            Look up CVEs (NVD)
          </label>
          <button
            onClick={onRerun}
            disabled={analysisLocked || analyzing || !model}
            className="rounded bg-blue-600 px-3 py-1 text-sm text-white hover:bg-blue-500 disabled:opacity-50"
          >
            {analysisButtonLabel}
          </button>
          {analysis?.report && !analysis.error && (
            <a
              href={reportPdfUrl(selectedScan)}
              className="rounded border border-gray-300 px-3 py-1 text-sm text-gray-700 hover:bg-gray-50"
            >
              Download PDF
            </a>
          )}
          {analysis && !analysis.error && (
            <span className="text-xs text-gray-400">
              {analysis.model} - {analysis.latency_ms} ms
              {typeof analysis.usage?.total_tokens === "number" &&
                ` - ${analysis.usage.total_tokens} tok`}
              {typeof analysis.cost_usd === "number" && ` - $${analysis.cost_usd.toFixed(4)}`}
            </span>
          )}
        </div>

        {analysisLockMessage && (
          <p className="mt-4 text-center text-sm text-gray-500">{analysisLockMessage}</p>
        )}

        {analyzing && (
          <div className="mt-3">
            {streamStatus && (
              <p className="mb-1 flex items-center gap-1.5 text-xs text-indigo-500">
                <ThinkingIcon />
                {streamStatus}
              </p>
            )}
            <pre
              ref={streamBoxRef}
              className="max-h-64 overflow-auto whitespace-pre-wrap rounded bg-gray-900 p-3 font-mono text-xs leading-relaxed text-green-300"
            >
              {streamText}
              <span className="animate-pulse">|</span>
            </pre>
          </div>
        )}

        {analysis?.error && (
          <div className="mt-3 rounded border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">
            {analysis.error}
          </div>
        )}

        {!analysisLocked && !analyzing && !analysis && (
          <p className="mt-5 text-center text-sm text-gray-500">
            Not analyzed yet. Run AI analysis to generate a report for this scan.
          </p>
        )}

        {analysis?.report && (
          <div className="mt-3 space-y-4 transition-all duration-200 ease-out">
            <div className="flex items-start gap-2">
              {analysis.report.overall_risk && (
                <Badge text={analysis.report.overall_risk} colors={SEVERITY_COLORS} />
              )}
              <Markdown className="text-sm text-gray-700">{analysis.report.summary}</Markdown>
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

            <div className="space-y-2">
              {analysis.report.findings.map((f, i) => (
                <AnalysisFindingCard key={i} finding={f} cveById={cveById} />
              ))}
            </div>

            {analysis.report.attack_chains.length > 0 && (
              <div>
                <h3 className="text-sm font-semibold">Attack chains</h3>
                <div className="mt-2 space-y-2">
                  {analysis.report.attack_chains.map((chain, i) => (
                    <AttackChainCard key={i} chain={chain} index={i} />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
