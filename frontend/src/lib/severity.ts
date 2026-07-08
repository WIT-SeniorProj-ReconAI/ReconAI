export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;

const SEVERITY_RANK: Record<string, number> = Object.fromEntries(
  SEVERITY_ORDER.map((severity, index) => [severity, index]),
);

export function severityRank(severity: string | null | undefined): number {
  return SEVERITY_RANK[String(severity ?? "info").toLowerCase()] ?? SEVERITY_ORDER.length;
}

export function sortBySeverity<T extends { severity?: string | null }>(items: T[]): T[] {
  return items
    .map((item, index) => ({ item, index }))
    .sort(
      (a, b) =>
        severityRank(a.item.severity) - severityRank(b.item.severity) || a.index - b.index,
    )
    .map(({ item }) => item);
}
