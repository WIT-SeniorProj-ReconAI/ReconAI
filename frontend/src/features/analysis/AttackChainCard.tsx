import { CollapsibleCard } from "../../components/ui/CollapsibleCard";
import { Markdown } from "../../components/ui/Markdown";
import type { AnalysisAttackChain } from "../../api/recon";

type AttackChainCardProps = {
  chain: AnalysisAttackChain;
  index: number;
};

export function AttackChainCard({ chain, index }: AttackChainCardProps) {
  return (
    <CollapsibleCard
      className="bg-gray-50"
      contentClassName="px-3 py-3 text-sm text-gray-700"
      summary={
        <span className="truncate font-semibold">
          {chain.title || `Attack chain ${index + 1}`}
        </span>
      }
    >
      <Markdown>{chain.narrative}</Markdown>
    </CollapsibleCard>
  );
}
