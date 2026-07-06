import { useState, type FormEvent } from "react";
import type { Target } from "../../api/recon";
import { DialogShell } from "../../components/ui/DialogShell";

type TargetsPanelProps = {
  targets: Target[];
  onAddTarget: (host: string) => Promise<void>;
  onQueueScan: (targetId: string) => Promise<void>;
  onError: (message: string) => void;
  onClearError: () => void;
};

export function TargetsPanel({
  targets,
  onAddTarget,
  onQueueScan,
  onError,
  onClearError,
}: TargetsPanelProps) {
  const [host, setHost] = useState("");
  const [addTargetOpen, setAddTargetOpen] = useState(false);

  async function submitTarget(e: FormEvent) {
    e.preventDefault();
    onClearError();
    try {
      await onAddTarget(host);
      setHost("");
      setAddTargetOpen(false);
    } catch {
      onError("Failed to register target.");
    }
  }

  async function queueScan(targetId: string) {
    onClearError();
    try {
      await onQueueScan(targetId);
    } catch {
      onError("Failed to queue scan.");
    }
  }

  return (
    <>
      {addTargetOpen && (
        <DialogShell title="Add target" onClose={() => setAddTargetOpen(false)}>
          <form onSubmit={submitTarget} className="space-y-3">
            <label className="flex flex-col text-sm">
              <span className="text-gray-600">Host (IP or domain)</span>
              <input
                className="rounded border px-2 py-1"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="scanme.nmap.org"
                required
              />
            </label>
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setAddTargetOpen(false)}
                className="rounded border border-gray-300 px-3 py-1.5 text-sm text-gray-700 hover:bg-gray-50"
              >
                Cancel
              </button>
              <button className="rounded bg-gray-800 px-3 py-1.5 text-sm text-white hover:bg-gray-700">
                Add target
              </button>
            </div>
          </form>
        </DialogShell>
      )}

      <section className="rounded border border-gray-200 bg-white">
        <div className="flex items-center justify-between gap-3 border-b border-gray-200 px-3 py-2">
          <h2 className="text-base font-semibold">Targets</h2>
          <button
            type="button"
            onClick={() => setAddTargetOpen(true)}
            className="rounded bg-gray-800 px-3 py-1.5 text-sm text-white hover:bg-gray-700"
          >
            Add target
          </button>
        </div>

        <ul className="divide-y">
          {targets.length === 0 && (
            <li className="px-3 py-2 text-sm text-gray-400">No targets yet.</li>
          )}
          {targets.map((t) => (
            <li key={t.id} className="flex items-center justify-between gap-3 px-3 py-2">
              <span className="min-w-0 truncate font-mono text-sm" title={t.host}>
                {t.host}
              </span>
              <button
                onClick={() => queueScan(t.id)}
                className="shrink-0 rounded bg-blue-600 px-3 py-1 text-sm text-white hover:bg-blue-500"
              >
                Scan
              </button>
            </li>
          ))}
        </ul>
      </section>
    </>
  );
}
