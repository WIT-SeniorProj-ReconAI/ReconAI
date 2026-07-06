import { ExternalLink } from "lucide-react";
import type { CveCheck } from "../../api/recon";

export function CveBadge({ cve, check }: { cve: string; check: CveCheck | undefined }) {
  return (
    <span className="inline-flex items-center gap-1">
      <a
        href={check?.url ?? `https://nvd.nist.gov/vuln/detail/${cve}`}
        target="_blank"
        rel="noreferrer"
        title={check?.summary ?? ""}
        className="inline-flex h-5 items-center gap-1 rounded-full bg-emerald-100 px-2 align-middle font-mono text-xs font-medium leading-none text-emerald-800 hover:bg-emerald-200"
      >
        <span className="translate-y-px">{cve}</span>
        <ExternalLink className="h-3 w-3 shrink-0 text-emerald-700" aria-hidden="true" />
      </a>
      {check?.in_kev && (
        <span
          title="In the CISA KEV catalog; actively exploited in the wild"
          className="rounded-full bg-red-100 px-1.5 py-0.5 text-[10px] font-semibold text-red-700"
        >
          KEV
        </span>
      )}
    </span>
  );
}
