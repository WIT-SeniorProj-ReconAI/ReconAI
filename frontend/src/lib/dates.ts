export function formatScanDate(value: string | null): string {
  if (!value) return "Queued date unavailable";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Queued date unavailable";
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(date);
}
