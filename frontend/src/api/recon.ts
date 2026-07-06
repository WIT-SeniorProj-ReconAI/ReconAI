// Typed wrappers around the ReconAI API. Extend as the API grows.
import { api, baseURL } from "./client";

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
  queued_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  modules_total: number | null;
  modules_done: number;
  analysis_status: string; // none | running | done | failed
};

export type User = {
  id: string;
  email: string;
  default_model_id: string | null;
};

export type AuthResponse = {
  user: User;
  access_token: string;
  token_type: "bearer";
};

export const register = (email: string, password: string) =>
  api.post<AuthResponse>("/api/auth/register", { email, password }).then((r) => r.data);

export const login = (email: string, password: string) =>
  api.post<AuthResponse>("/api/auth/login", { email, password }).then((r) => r.data);

export const getMe = () => api.get<User>("/api/auth/me").then((r) => r.data);

export const logout = () => api.post<void>("/api/auth/logout").then((r) => r.data);

export const updatePreferences = (defaultModelId: string | null) =>
  api
    .patch<User>("/api/auth/me/preferences", { default_model_id: defaultModelId })
    .then((r) => r.data);

export const changePassword = (currentPassword: string, newPassword: string) =>
  api
    .post<void>("/api/auth/me/password", {
      current_password: currentPassword,
      new_password: newPassword,
    })
    .then((r) => r.data);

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

export type ModelOption = { id: string; label: string; lab: string; is_default: boolean };

export type AnalysisFinding = {
  title: string;
  severity: string;
  affected: string | null;
  explanation: string;
  remediation: string;
  evidence: string | null;
  cves: string[];
};

export type AnalysisAttackChain = {
  title: string;
  narrative: string;
};

export type AnalysisReport = {
  summary: string;
  overall_risk: string | null;
  findings: AnalysisFinding[];
  attack_chains: AnalysisAttackChain[];
};

export type CveCheck = {
  id: string;
  verified: boolean | null; // true = in NVD, false = not found, null = lookup failed
  severity: string | null;
  summary: string | null;
  url: string | null;
  in_kev: boolean; // in CISA KEV catalog = actively exploited
};

export type AnalyzeResponse = {
  model: string;
  latency_ms: number;
  usage: Record<string, unknown> | null;
  cost_usd: number | null;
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

// The persisted analysis (if any) + the scan's analysis lifecycle state.
export type AnalysisState = {
  analysis_status: string; // none | running | done | failed
  analysis: AnalyzeResponse | null;
};

export const getAnalysis = (scanId: string) =>
  api.get<AnalysisState>(`/api/scans/${scanId}/analysis`).then((r) => r.data);

export const reportPdfUrl = (scanId: string) => `${baseURL}/api/scans/${scanId}/report.pdf`;

// ---- Live streaming analysis (SSE over fetch) ----

export type StreamHandlers = {
  onToken: (text: string) => void;
  onStatus: (message: string) => void;
  onDone: (response: AnalyzeResponse) => void;
  onError: (message: string) => void;
};

/**
 * Open the streaming-analysis SSE endpoint and dispatch events to handlers.
 * Returns an abort function. Uses fetch (not EventSource) so we can read the
 * text/event-stream body incrementally and parse SSE frames ourselves.
 */
export function streamAnalysis(
  scanId: string,
  model: string,
  lookupCves: boolean,
  handlers: StreamHandlers,
  opts: { force?: boolean } = {},
): () => void {
  const ctrl = new AbortController();
  const params = new URLSearchParams({ model, lookup_cves: String(lookupCves) });
  if (opts.force) params.set("force", "true");
  const url = `${baseURL}/api/scans/${scanId}/analyze/stream?${params.toString()}`;

  (async () => {
    try {
      const resp = await fetch(url, { signal: ctrl.signal, credentials: "include" });
      if (!resp.ok || !resp.body) {
        let detail = `analysis failed (${resp.status})`;
        try {
          detail = (await resp.json())?.detail ?? detail;
        } catch {
          // non-JSON body; keep the default detail
        }
        handlers.onError(detail);
        return;
      }
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let sep: number;
        // SSE frames are separated by a blank line.
        while ((sep = buffer.indexOf("\n\n")) !== -1) {
          const frame = buffer.slice(0, sep);
          buffer = buffer.slice(sep + 2);
          const dataLine = frame.split("\n").find((l) => l.startsWith("data:"));
          if (!dataLine) continue;
          const payload = dataLine.slice(5).trim();
          if (!payload) continue;
          let ev: { type: string; [k: string]: unknown };
          try {
            ev = JSON.parse(payload);
          } catch {
            continue;
          }
          if (ev.type === "token") handlers.onToken(ev.text as string);
          else if (ev.type === "status") handlers.onStatus(ev.message as string);
          else if (ev.type === "done") handlers.onDone(ev.response as AnalyzeResponse);
          else if (ev.type === "error") handlers.onError(ev.error as string);
        }
      }
    } catch (e) {
      if ((e as Error).name !== "AbortError") handlers.onError("stream connection lost");
    }
  })();

  return () => ctrl.abort();
}
