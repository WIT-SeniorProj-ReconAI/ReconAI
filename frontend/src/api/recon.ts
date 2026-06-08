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
