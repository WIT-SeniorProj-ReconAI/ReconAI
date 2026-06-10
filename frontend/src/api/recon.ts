// Typed wrappers around the ReconAI API. Extend as the API grows.
import { api } from "./client";

export type Target = {
  id: string;
  host: string;
  auth_proof: string;
  is_active: boolean;
};

export type Scan = {
  id: string;
  target_id: string;
  host: string;
  status: string;
  started_at: string | null;
  completed_at: string | null;
};

export type ScanResult = {
  id: string;
  module: string;
  raw_output: unknown;
};

export const listTargets = () =>
  api.get<Target[]>("/api/targets").then((r) => r.data);

export const createTarget = (host: string, authProof: string) =>
  api
    .post<Target>("/api/targets", { host, auth_proof: authProof })
    .then((r) => r.data);

export const listScans = () => api.get<Scan[]>("/api/scans").then((r) => r.data);

export const createScan = (targetId: string) =>
  api.post<Scan>("/api/scans", { target_id: targetId }).then((r) => r.data);

export const getScanResults = (scanId: string) =>
  api.get<ScanResult[]>(`/api/scans/${scanId}/results`).then((r) => r.data);

// ---- AI analysis ----

export type ModelOption = { id: string; label: string };

export type AnalysisFinding = {
  title: string;
  severity: string;
  affected: string | null;
  explanation: string;
  remediation: string;
  evidence: string | null;
  cves: string[];
};

export type AnalysisReport = {
  summary: string;
  overall_risk: string | null;
  findings: AnalysisFinding[];
  attack_chains: string[];
};

export type CveCheck = {
  id: string;
  verified: boolean | null; // true = in NVD, false = not found, null = lookup failed
  severity: string | null;
  summary: string | null;
  url: string | null;
};

export type AnalyzeResponse = {
  model: string;
  latency_ms: number;
  usage: Record<string, unknown> | null;
  report: AnalysisReport | null;
  cve_checks: CveCheck[];
  cve_queries: string[];
  error: string | null;
  raw: string | null;
};

export const listModels = () =>
  api.get<ModelOption[]>("/api/models").then((r) => r.data);

export const analyzeScan = (scanId: string, model: string, lookupCves: boolean) =>
  api
    .post<AnalyzeResponse>(`/api/scans/${scanId}/analyze`, {
      model,
      lookup_cves: lookupCves,
    })
    .then((r) => r.data);
