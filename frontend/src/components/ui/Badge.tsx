export const STATUS_COLORS: Record<string, string> = {
  queued: "bg-gray-200 text-gray-700",
  running: "bg-blue-200 text-blue-800",
  completed: "bg-green-200 text-green-800",
  failed: "bg-red-200 text-red-800",
};

export const SEVERITY_COLORS: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-red-200 text-red-800",
  medium: "bg-amber-200 text-amber-900",
  low: "bg-blue-200 text-blue-800",
  info: "bg-gray-200 text-gray-700",
};

export function Badge({ text, colors }: { text: string; colors: Record<string, string> }) {
  const cls = colors[text.toLowerCase()] ?? "bg-gray-200 text-gray-700";
  return <span className={`rounded px-2 py-0.5 text-xs font-medium ${cls}`}>{text}</span>;
}
