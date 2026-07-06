import { ChevronRight } from "lucide-react";
import { Markdown } from "../../components/ui/Markdown";
import type { AnalysisAttackChain } from "../../api/recon";

type AttackChainCardProps = {
  chain: AnalysisAttackChain;
  index: number;
};

export function AttackChainCard({ chain, index }: AttackChainCardProps) {
  return (
    <details className="group rounded border border-gray-200 bg-gray-50">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-3 py-2 marker:hidden hover:bg-gray-100">
        <div className="flex min-w-0 items-center gap-2">
          <ChevronRight
            className="h-3 w-3 shrink-0 text-gray-400 transition group-open:rotate-90"
            aria-hidden="true"
          />
          <span className="truncate font-semibold">
            {chain.title || `Attack chain ${index + 1}`}
          </span>
        </div>
      </summary>
      <div className="border-t border-gray-200 px-3 py-3 text-sm text-gray-700">
        <Markdown>{chain.narrative}</Markdown>
      </div>
    </details>
  );
}
