import { ChevronRight } from "lucide-react";
import { Badge, SEVERITY_COLORS } from "../../components/ui/Badge";
import { CveBadge } from "../../components/ui/CveBadge";
import { Markdown } from "../../components/ui/Markdown";
import type { AnalysisFinding, CveCheck } from "../../api/recon";

type AnalysisFindingCardProps = {
  finding: AnalysisFinding;
  cveById: Map<string, CveCheck>;
};

export function AnalysisFindingCard({ finding, cveById }: AnalysisFindingCardProps) {
  return (
    <details className="group rounded border border-gray-200 bg-gray-50">
      <summary className="flex cursor-pointer list-none items-center gap-3 px-3 py-2 marker:hidden hover:bg-gray-100">
        <ChevronRight
          className="h-3 w-3 shrink-0 text-gray-400 transition group-open:rotate-90"
          aria-hidden="true"
        />
        <Badge text={finding.severity} colors={SEVERITY_COLORS} />
        <div className="min-w-0 flex-1">
          <p className="truncate font-semibold">{finding.title}</p>
          {finding.affected && (
            <p className="mt-0.5 truncate font-mono text-xs text-gray-500">
              {finding.affected}
            </p>
          )}
        </div>
      </summary>
      <div className="border-t border-gray-200 px-3 py-3">
        {finding.explanation && (
          <Markdown className="text-sm text-gray-700">{finding.explanation}</Markdown>
        )}
        {finding.remediation && (
          <div className="mt-2 text-sm">
            <span className="font-semibold text-gray-600">Fix</span>
            <Markdown className="text-gray-700">{finding.remediation}</Markdown>
          </div>
        )}
        {finding.cves.length > 0 && (
          <div className="mt-2 flex flex-wrap gap-1">
            {finding.cves.map((cve) => (
              <CveBadge key={cve} cve={cve} check={cveById.get(cve.toUpperCase())} />
            ))}
          </div>
        )}
        {finding.evidence && (
          <p className="mt-2 text-xs text-gray-500">
            <span className="font-semibold">Evidence: </span>
            {finding.evidence}
          </p>
        )}
      </div>
    </details>
  );
}
