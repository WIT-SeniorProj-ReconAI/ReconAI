import type { ScanResult } from "../api/recon";

export type Finding = {
  module?: string;
  target?: { host?: string; port?: number | null; protocol?: string | null };
  service?: { name?: string | null; version?: string | null; banner?: string | null };
  evidence?: Record<string, unknown>;
};

export function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

export function asStringList(value: unknown): string[] {
  return Array.isArray(value) ? value.map((item) => String(item)) : [];
}

export function scanFindings(result: ScanResult): Finding[] {
  const payload = asRecord(result.raw_output);
  return Array.isArray(payload.findings) ? (payload.findings as Finding[]) : [];
}

export function targetLabel(finding: Finding): string {
  const target = finding.target ?? {};
  const base = target.host ?? "target";
  return target.port ? `${base}:${target.port}/${target.protocol ?? "tcp"}` : base;
}
