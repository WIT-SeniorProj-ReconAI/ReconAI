import { useCallback, useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  createScan,
  createTarget,
  getMe,
  getAnalysis,
  getScanResults,
  listModels,
  listScans,
  listTargets,
  login as loginUser,
  logout as logoutUser,
  reportHtmlUrl,
  reportPdfUrl,
  register as registerUser,
  streamAnalysis,
  type AnalyzeResponse,
  type CveCheck,
  type ModelOption,
  type Scan,
  type ScanResult,
  type Target,
  type User,
} from "./api/recon";

// Deliberately a single-file, dependency-light UI: register a target, queue a
// scan, read raw per-module results, and run an AI analysis (with live CVE
// lookup + NVD validation) over them. A starting point to extend.

const STATUS_COLORS: Record<string, string> = {
  queued: "bg-gray-200 text-gray-700",
  running: "bg-blue-200 text-blue-800",
  completed: "bg-green-200 text-green-800",
  failed: "bg-red-200 text-red-800",
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-red-200 text-red-800",
  medium: "bg-amber-200 text-amber-900",
  low: "bg-blue-200 text-blue-800",
  info: "bg-gray-200 text-gray-700",
};

function Badge({ text, colors }: { text: string; colors: Record<string, string> }) {
  const cls = colors[text.toLowerCase()] ?? "bg-gray-200 text-gray-700";
  return <span className={`rounded px-2 py-0.5 text-xs font-medium ${cls}`}>{text}</span>;
}

// A small spinning sunburst shown while the model is working (gathering info,
// searching CVEs, generating). Opacity ramps around the ring for a comet trail.
function ThinkingIcon({ className = "" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      className={`h-4 w-4 shrink-0 animate-spin [animation-duration:2.5s] ${className}`}
      aria-hidden="true"
    >
      {Array.from({ length: 8 }).map((_, i) => (
        <rect
          key={i}
          x="11.1"
          y="2.5"
          width="1.8"
          height="5.5"
          rx="0.9"
          fill="currentColor"
          opacity={(i + 1) / 8}
          transform={`rotate(${i * 45} 12 12)`}
        />
      ))}
    </svg>
  );
}

// Module-completion progress for a running scan. Indeterminate until the worker
// has recorded modules_total, then a determinate done/total bar.
function ScanProgress({ scan }: { scan: Scan }) {
  if (scan.status !== "running" && scan.status !== "queued") return null;
  const total = scan.modules_total ?? 0;
  const done = scan.modules_done;
  const pct = total > 0 ? Math.round((done / total) * 100) : 0;
  return (
    <div className="mt-1">
      <div className="h-1.5 w-full overflow-hidden rounded bg-gray-200">
        <div
          className={`h-full bg-blue-500 transition-all duration-500 ${
            total === 0 ? "w-1/3 animate-pulse" : ""
          }`}
          style={total > 0 ? { width: `${pct}%` } : undefined}
        />
      </div>
      <p className="mt-0.5 text-[11px] text-gray-400">
        {total > 0 ? `${done}/${total} modules` : "starting…"}
      </p>
    </div>
  );
}

// Renders the model's Markdown (bold, italics, inline code, lists, links) as rich text.
// react-markdown escapes raw HTML and sanitizes URLs by default, so model output is safe.
function Markdown({ children, className = "" }: { children: string; className?: string }) {
  return (
    <div className={`break-words ${className}`}>
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          a: (props) => (
            <a {...props} target="_blank" rel="noreferrer" className="text-indigo-600 underline" />
          ),
          code: (props) => (
            <code {...props} className="rounded bg-gray-200 px-1 py-0.5 font-mono text-[0.85em]" />
          ),
          ul: (props) => <ul {...props} className="my-1 list-disc space-y-0.5 pl-5" />,
          ol: (props) => <ol {...props} className="my-1 list-decimal space-y-0.5 pl-5" />,
          p: (props) => <p {...props} className="mb-1 last:mb-0" />,
          strong: (props) => <strong {...props} className="font-semibold" />,
        }}
      >
        {children}
      </ReactMarkdown>
    </div>
  );
}

function CveBadge({ cve, check }: { cve: string; check: CveCheck | undefined }) {
  const v = check?.verified;
  const cls =
    v === true
      ? "border-green-300 bg-green-100 text-green-800"
      : v === false
        ? "border-red-300 bg-red-100 text-red-800"
        : "border-gray-300 bg-gray-100 text-gray-600";
  const mark = v === true ? "✓ NVD" : v === false ? "✗ not in NVD" : "?";
  return (
    <span className="inline-flex items-center gap-1">
      <a
        href={check?.url ?? `https://nvd.nist.gov/vuln/detail/${cve}`}
        target="_blank"
        rel="noreferrer"
        title={check?.summary ?? ""}
        className={`rounded border px-1.5 py-0.5 font-mono text-xs ${cls}`}
      >
        {cve} {mark}
      </a>
      {check?.in_kev && (
        <span
          title="In the CISA KEV catalog — actively exploited in the wild"
          className="rounded border border-red-400 bg-red-600 px-1.5 py-0.5 text-xs font-semibold text-white"
        >
          ⚡ KEV
        </span>
      )}
    </span>
  );
}

type Finding = {
  module?: string;
  target?: { host?: string; port?: number | null; protocol?: string | null };
  service?: { name?: string | null; version?: string | null; banner?: string | null };
  evidence?: Record<string, unknown>;
};

const MODULE_LABELS: Record<string, string> = {
  port_scan: "Ports and services",
  web_fingerprint: "Web fingerprinting",
  web_vuln: "Web vulnerabilities",
  tls: "TLS",
  dns: "DNS",
  subdomain: "Subdomains",
  email_security: "Email security",
  ssh: "SSH",
  smb: "SMB",
};

const RESULT_ROW = "rounded border border-gray-200 bg-gray-50 px-2 py-1.5 text-xs";
const MUTED_MONO = "break-words font-mono text-gray-600";

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function asStringList(value: unknown): string[] {
  return Array.isArray(value) ? value.map((item) => String(item)) : [];
}

function scanFindings(result: ScanResult): Finding[] {
  const payload = asRecord(result.raw_output);
  return Array.isArray(payload.findings) ? (payload.findings as Finding[]) : [];
}

function targetLabel(finding: Finding): string {
  const target = finding.target ?? {};
  const base = target.host ?? "target";
  return target.port ? `${base}:${target.port}/${target.protocol ?? "tcp"}` : base;
}

function JsonDetails({ value }: { value: unknown }) {
  return (
    <details className="mt-3 rounded border border-gray-200">
      <summary className="cursor-pointer bg-gray-50 px-3 py-2 font-mono text-xs text-gray-600">
        Raw JSON
      </summary>
      <pre className="max-h-80 overflow-auto px-3 py-2 text-xs">
        {JSON.stringify(value, null, 2)}
      </pre>
    </details>
  );
}

function EmptyStructuredState() {
  return <p className="text-sm text-gray-400">No normalized findings emitted by this module.</p>;
}

function ModuleResultCard({ result }: { result: ScanResult }) {
  const findings = scanFindings(result);
  const title = MODULE_LABELS[result.module] ?? result.module;

  return (
    <details className="group rounded border border-gray-200 bg-white">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-3 py-2 transition hover:border-gray-300 hover:bg-gray-50 marker:hidden">
        <div className="flex min-w-0 items-center gap-2">
          <span className="shrink-0 text-[11px] text-gray-400 transition group-open:rotate-90">▶</span>
          <h4 className="truncate text-sm font-semibold text-gray-700">{title}</h4>
        </div>
        <span className="shrink-0 text-xs text-gray-400">
          {findings.length} {findings.length === 1 ? "finding" : "findings"}
        </span>
      </summary>
      <div className="border-t border-gray-200 p-3">
        {renderModuleSummary(result.module, findings)}
        <JsonDetails value={result.raw_output} />
      </div>
    </details>
  );
}

function renderModuleSummary(module: string, findings: Finding[]) {
  if (findings.length === 0) return <EmptyStructuredState />;

  if (module === "port_scan") {
    return (
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-gray-500">
            <tr>
              <th className="py-1 pr-3">Port</th>
              <th className="py-1 pr-3">Service</th>
              <th className="py-1 pr-3">Version</th>
              <th className="py-1">State</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-100">
            {findings.map((f, i) => (
              <tr key={i}>
                <td className="py-1 pr-3 font-mono">
                  {f.target?.port}/{f.target?.protocol ?? "tcp"}
                </td>
                <td className="py-1 pr-3">{f.service?.name ?? "unknown"}</td>
                <td className="py-1 pr-3">{f.service?.version ?? "-"}</td>
                <td className="py-1">{String(f.evidence?.state ?? "open")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  if (module === "web_fingerprint") {
    return (
      <div className="space-y-2">
        {findings.map((f, i) => {
          const plugins = asRecord(f.evidence?.plugins);
          return (
            <div key={i} className={RESULT_ROW}>
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono">{String(f.evidence?.url ?? targetLabel(f))}</span>
                {f.evidence?.http_status ? <span>HTTP {String(f.evidence.http_status)}</span> : null}
              </div>
              {Object.keys(plugins).length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1">
                  {Object.entries(plugins).map(([name, values]) => (
                    <span key={name} className="rounded border border-gray-200 bg-white px-1.5 py-0.5 text-gray-600">
                      {name}
                      {asStringList(values).length > 0 && `: ${asStringList(values).join(", ")}`}
                    </span>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    );
  }

  if (module === "web_vuln") {
    return (
      <div className="max-h-72 overflow-auto rounded border border-gray-200">
        {findings.map((f, i) => (
          <div
            key={i}
            className="grid gap-1 border-b border-gray-100 px-2 py-1.5 text-xs last:border-b-0 sm:grid-cols-[1fr_auto]"
          >
            <div className="min-w-0">
              <p className="truncate font-medium text-gray-800" title={String(f.evidence?.message ?? "Web finding")}>
                {String(f.evidence?.message ?? "Web finding")}
              </p>
              <p className="truncate font-mono text-[11px] text-gray-500" title={String(f.evidence?.url ?? targetLabel(f))}>
                {String(f.evidence?.url ?? targetLabel(f))}
              </p>
            </div>
            <p className="flex flex-wrap items-center gap-1 text-[11px] text-gray-500 sm:justify-end">
              {[f.evidence?.id && `id ${f.evidence.id}`, f.evidence?.method, f.evidence?.osvdb && `OSVDB ${f.evidence.osvdb}`]
                .filter(Boolean)
                .map((item) => (
                  <span key={String(item)} className="rounded bg-gray-100 px-1.5 py-0.5">
                    {String(item)}
                  </span>
                ))}
            </p>
          </div>
        ))}
      </div>
    );
  }

  if (module === "tls") {
    return (
      <div className="space-y-2 text-xs">
        {findings.map((f, i) => {
          const cert = asRecord(f.evidence?.certificate);
          return (
            <div key={i} className={RESULT_ROW}>
              <p className="font-mono">{targetLabel(f)}</p>
              <p className="mt-1">
                Supported: {asStringList(f.evidence?.supported_protocols).join(", ") || "none"}
              </p>
              <p className="mt-1 text-red-700">
                Deprecated: {asStringList(f.evidence?.deprecated_protocols).join(", ") || "none"}
              </p>
              {Object.keys(cert).length > 0 && (
                <p className="mt-1 text-gray-500">Certificate: {String(cert.subject ?? "unknown")}</p>
              )}
            </div>
          );
        })}
      </div>
    );
  }

  if (module === "dns") {
    const records = asRecord(findings[0]?.evidence?.records);
    return (
      <div className="grid gap-2 text-xs sm:grid-cols-2">
        {Object.entries(records).map(([type, values]) => (
          <div key={type} className={RESULT_ROW}>
            <p className="font-semibold">{type}</p>
            <p className={`mt-1 ${MUTED_MONO}`}>
              {asStringList(values).join(", ")}
            </p>
          </div>
        ))}
      </div>
    );
  }

  if (module === "subdomain") {
    const names = asStringList(findings[0]?.evidence?.subdomains);
    return (
      <div className="text-xs">
        <p className="text-gray-500">{names.length} subdomains found</p>
        <div className="mt-2 flex max-h-40 flex-wrap gap-1 overflow-auto">
          {names.slice(0, 80).map((name) => (
            <span key={name} className="rounded border border-gray-200 bg-gray-50 px-1.5 py-0.5 font-mono">
              {name}
            </span>
          ))}
        </div>
      </div>
    );
  }

  if (module === "email_security") {
    const evidence = findings[0]?.evidence ?? {};
    return (
      <div className="space-y-2 text-xs">
        <div className="grid gap-2 sm:grid-cols-3">
          <div className={RESULT_ROW}>
            <p className="font-semibold">SPF</p>
            <p className={MUTED_MONO}>{String(evidence.spf ?? "missing")}</p>
          </div>
          <div className={RESULT_ROW}>
            <p className="font-semibold">DMARC</p>
            <p className={MUTED_MONO}>
              {String(evidence.dmarc_policy ?? "missing")}
            </p>
          </div>
          <div className={RESULT_ROW}>
            <p className="font-semibold">DKIM selectors</p>
            <p className={MUTED_MONO}>
              {asStringList(evidence.dkim_selectors).join(", ") || "none"}
            </p>
          </div>
        </div>
        {asStringList(evidence.issues).length > 0 && (
          <ul className="space-y-1 text-gray-600">
            {asStringList(evidence.issues).map((issue) => (
              <li key={issue} className="rounded border border-gray-200 bg-white px-2 py-1">
                {issue}
              </li>
            ))}
          </ul>
        )}
      </div>
    );
  }

  if (module === "ssh") {
    return (
      <div className="space-y-2 text-xs">
        {findings.map((f, i) => (
          <div key={i} className={RESULT_ROW}>
            <p className="font-mono">{targetLabel(f)}</p>
            <p className="mt-1">Version: {String(f.evidence?.version ?? f.service?.version ?? "unknown")}</p>
            <p className="mt-1 text-red-700">
              Weak algorithms: {asStringList(f.evidence?.weak_algorithms).join(", ") || "none detected"}
            </p>
          </div>
        ))}
      </div>
    );
  }

  if (module === "smb") {
    return (
      <div className="space-y-2 text-xs">
        {findings.map((f, i) => (
          <div key={i} className={RESULT_ROW}>
            <p className="font-mono">{targetLabel(f)}</p>
            <p>SMBv1 enabled: {String(Boolean(f.evidence?.smbv1_enabled))}</p>
            <p>Signing disabled: {String(Boolean(f.evidence?.signing_disabled))}</p>
            <p>Signing not required: {String(Boolean(f.evidence?.signing_not_required))}</p>
          </div>
        ))}
      </div>
    );
  }

  return (
    <div className="space-y-2">
      {findings.map((f, i) => (
        <div key={i} className={RESULT_ROW}>
          <p className="font-mono">{targetLabel(f)}</p>
          <pre className="mt-1 overflow-auto text-[11px]">
            {JSON.stringify(f.evidence ?? {}, null, 2)}
          </pre>
        </div>
      ))}
    </div>
  );
}

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [bootstrapped, setBootstrapped] = useState(false);
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [authLoading, setAuthLoading] = useState(false);
  const [targets, setTargets] = useState<Target[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [selectedScan, setSelectedScan] = useState<string | null>(null);
  const [results, setResults] = useState<ScanResult[]>([]);
  const [host, setHost] = useState("");
  const [authProof, setAuthProof] = useState("");
  const [error, setError] = useState<string | null>(null);

  const [models, setModels] = useState<ModelOption[]>([]);
  const [model, setModel] = useState("");
  const [lookupCves, setLookupCves] = useState(true);
  const [analysis, setAnalysis] = useState<AnalyzeResponse | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [streamText, setStreamText] = useState("");
  const [streamStatus, setStreamStatus] = useState<string | null>(null);

  // Stream lifecycle bookkeeping (refs so the polling effect doesn't re-fire actions).
  const streamAbortRef = useRef<(() => void) | null>(null);
  const autoStartedRef = useRef<string | null>(null); // scan we auto-started a stream for
  const analysisCacheRef = useRef<Map<string, AnalyzeResponse>>(new Map());
  const analysisLoadingRef = useRef<Set<string>>(new Set());
  const selectedScanRef = useRef<string | null>(null);
  const streamBoxRef = useRef<HTMLPreElement>(null); // live-output panel, kept scrolled to bottom

  useEffect(() => {
    getMe()
      .then((u) => setUser(u))
      .catch(() => setUser(null))
      .finally(() => setBootstrapped(true));
  }, []);

  const refresh = useCallback(async (): Promise<Scan[]> => {
    if (!user) return [];
    try {
      const [t, s] = await Promise.all([listTargets(), listScans()]);
      setTargets(t);
      setScans(s);
      return s;
    } catch (e) {
      const status = (e as { response?: { status?: number } }).response?.status;
      if (status === 401) {
        setUser(null);
        setError("Please sign in to continue.");
      } else {
        setError("Cannot reach the API at http://localhost:8000 — is the backend running?");
      }
      return [];
    }
  }, [user]);

  // Poll fast while any scan is mid-flight (so the progress bar / results feel
  // live), and back off when everything's idle.
  useEffect(() => {
    if (!user) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      const s = await refresh();
      if (!active) return;
      const busy = s.some(
        (x) =>
          x.status === "queued" || x.status === "running" || x.analysis_status === "running",
      );
      timer = setTimeout(tick, busy ? 1500 : 4000);
    };
    tick();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [refresh, user]);

  useEffect(() => {
    if (!user) return;
    listModels()
      .then((m) => {
        setModels(m);
        if (m.length) setModel((cur) => cur || m[0].id);
      })
      .catch(() => undefined);
  }, [user]);

  useEffect(() => {
    if (!selectedScan) return;
    selectedScanRef.current = selectedScan;
    // Switching scans: drop any in-flight analysis stream and reset its UI.
    streamAbortRef.current?.();
    streamAbortRef.current = null;
    setAnalysis(analysisCacheRef.current.get(selectedScan) ?? null);
    setStreamText("");
    setStreamStatus(null);
    setAnalyzing(false);
    setResults([]);
    let active = true;
    const load = () =>
      getScanResults(selectedScan)
        .then((r) => active && setResults(r))
        .catch(() => undefined);
    load();
    const id = setInterval(load, 2000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, [selectedScan]);

  async function onAddTarget(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await createTarget(host.trim(), authProof.trim());
      setHost("");
      setAuthProof("");
      refresh();
    } catch {
      setError("Failed to register target.");
    }
  }

  async function onQueueScan(targetId: string) {
    setError(null);
    try {
      const scan = await createScan(targetId);
      setSelectedScan(scan.id);
      refresh();
    } catch {
      setError("Failed to queue scan.");
    }
  }

  const startStream = useCallback(
    (scanId: string, opts: { force?: boolean } = {}) => {
      if (!model) return;
      streamAbortRef.current?.();
      setAnalysis(null);
      setStreamText("");
      setStreamStatus("Connecting…");
      setAnalyzing(true);
      streamAbortRef.current = streamAnalysis(
        scanId,
        model,
        lookupCves,
        {
          onToken: (t) => setStreamText((s) => s + t),
          onStatus: (m) => setStreamStatus(m),
          onDone: (resp) => {
            setAnalysis(resp);
            setAnalyzing(false);
            setStreamStatus(null);
            streamAbortRef.current = null;
            analysisCacheRef.current.set(scanId, resp);
            refresh();
          },
          onError: (m) => {
            setAnalyzing(false);
            setStreamStatus(null);
            streamAbortRef.current = null;
            setAnalysis({
              model,
              latency_ms: 0,
              usage: null,
              cost_usd: null,
              report: null,
              cve_checks: [],
              cve_queries: [],
              error: m,
              raw: null,
            });
          },
        },
        opts,
      );
    },
    [model, lookupCves, refresh],
  );

  // Auto-trigger analysis when a scan finishes, and load persisted reports.
  // Guarded by refs so the polling loop only acts once per scan/state.
  useEffect(() => {
    if (!selectedScan) return;
    const sel = scans.find((s) => s.id === selectedScan);
    if (!sel) return;

    if (sel.analysis_status === "done") {
      const cached = analysisCacheRef.current.get(selectedScan);
      if (cached) {
        setAnalysis(cached);
      } else if (!analysisLoadingRef.current.has(selectedScan)) {
        analysisLoadingRef.current.add(selectedScan);
        getAnalysis(selectedScan)
          .then((st) => {
            if (!st.analysis) return;
            analysisCacheRef.current.set(selectedScan, st.analysis);
            if (selectedScanRef.current === selectedScan) setAnalysis(st.analysis);
          })
          .catch(() => undefined)
          .finally(() => analysisLoadingRef.current.delete(selectedScan));
      }
      return;
    }
    if (
      sel.status === "completed" &&
      sel.analysis_status === "none" &&
      model &&
      autoStartedRef.current !== selectedScan
    ) {
      autoStartedRef.current = selectedScan;
      startStream(selectedScan);
    }
  }, [selectedScan, scans, model, startStream]);

  // Abort a live stream if the component unmounts.
  useEffect(() => () => streamAbortRef.current?.(), []);

  // Autoscroll the live output to the newest tokens as they stream in.
  useEffect(() => {
    const el = streamBoxRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [streamText, streamStatus]);

  function onRerun() {
    if (!selectedScan) return;
    autoStartedRef.current = selectedScan;
    analysisCacheRef.current.delete(selectedScan);
    analysisLoadingRef.current.delete(selectedScan);
    startStream(selectedScan, { force: true });
  }

  const cveById = new Map(
    (analysis?.cve_checks ?? []).map((c) => [c.id.toUpperCase(), c] as const),
  );
  const verifiedCount = (analysis?.cve_checks ?? []).filter((c) => c.verified === true).length;

  async function onAuthSubmit(e: React.FormEvent) {
    e.preventDefault();
    setAuthLoading(true);
    setError(null);
    try {
      const response =
        authMode === "login"
          ? await loginUser(email.trim(), password)
          : await registerUser(email.trim(), password);
      setUser(response.user);
      setPassword("");
    } catch (err) {
      const status = (err as { response?: { status?: number } }).response?.status;
      if (status === 409) setError("That email is already registered.");
      else if (status === 401) setError("Invalid email or password.");
      else setError("Authentication failed.");
    } finally {
      setAuthLoading(false);
    }
  }

  async function onLogout() {
    streamAbortRef.current?.();
    await logoutUser().catch(() => undefined);
    setUser(null);
    setTargets([]);
    setScans([]);
    setSelectedScan(null);
    setResults([]);
    setAnalysis(null);
    analysisCacheRef.current.clear();
    analysisLoadingRef.current.clear();
    selectedScanRef.current = null;
    setError(null);
  }

  if (!bootstrapped) {
    return <div className="mx-auto max-w-4xl p-6 text-sm text-gray-500">Loading...</div>;
  }

  if (!user) {
    return (
      <div className="mx-auto flex min-h-screen max-w-md flex-col justify-center p-6">
        <header className="mb-6">
          <h1 className="text-3xl font-bold">ReconAI</h1>
          <p className="text-sm text-gray-500">Sign in to manage authorized targets and scans.</p>
        </header>

        {error && (
          <div className="mb-4 rounded border border-red-300 bg-red-50 px-4 py-2 text-sm text-red-700">
            {error}
          </div>
        )}

        <form onSubmit={onAuthSubmit} className="space-y-4 rounded border p-4">
          <div className="flex rounded bg-gray-100 p-1 text-sm">
            <button
              type="button"
              onClick={() => setAuthMode("login")}
              className={`flex-1 rounded px-3 py-1.5 ${
                authMode === "login" ? "bg-white shadow-sm" : "text-gray-500"
              }`}
            >
              Login
            </button>
            <button
              type="button"
              onClick={() => setAuthMode("register")}
              className={`flex-1 rounded px-3 py-1.5 ${
                authMode === "register" ? "bg-white shadow-sm" : "text-gray-500"
              }`}
            >
              Register
            </button>
          </div>
          <label className="flex flex-col text-sm">
            <span className="text-gray-600">Email</span>
            <input
              className="rounded border px-2 py-1"
              type="email"
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
          </label>
          <label className="flex flex-col text-sm">
            <span className="text-gray-600">Password</span>
            <input
              className="rounded border px-2 py-1"
              type="password"
              minLength={8}
              autoComplete={authMode === "login" ? "current-password" : "new-password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </label>
          <button
            disabled={authLoading}
            className="w-full rounded bg-gray-800 px-3 py-2 text-sm text-white hover:bg-gray-700 disabled:opacity-50"
          >
            {authLoading ? "Working..." : authMode === "login" ? "Login" : "Create account"}
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-4xl space-y-8 p-6">
      <header>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h1 className="text-3xl font-bold">ReconAI</h1>
            <p className="text-sm text-gray-500">
              Queue scans, inspect module output, and run an AI analysis with CVE lookup.
            </p>
          </div>
          <div className="flex items-center gap-2 text-sm">
            <span className="text-gray-500">{user.email}</span>
            <button
              onClick={onLogout}
              className="rounded border border-gray-300 px-2 py-1 text-gray-700 hover:bg-gray-50"
            >
              Logout
            </button>
          </div>
        </div>
      </header>

      {error && (
        <div className="rounded border border-red-300 bg-red-50 px-4 py-2 text-sm text-red-700">
          {error}
        </div>
      )}

      {/* Targets */}
      <section className="space-y-3">
        <h2 className="text-xl font-semibold">Targets</h2>
        <form onSubmit={onAddTarget} className="flex flex-wrap items-end gap-2">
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
          <label className="flex flex-col text-sm">
            <span className="text-gray-600">Authorization proof</span>
            <input
              className="rounded border px-2 py-1"
              value={authProof}
              onChange={(e) => setAuthProof(e.target.value)}
              placeholder="e.g. ticket #123 / lab VM"
              required
            />
          </label>
          <button className="rounded bg-gray-800 px-3 py-1.5 text-sm text-white hover:bg-gray-700">
            Add target
          </button>
        </form>

        <ul className="divide-y rounded border">
          {targets.length === 0 && (
            <li className="px-3 py-2 text-sm text-gray-400">No targets yet.</li>
          )}
          {targets.map((t) => (
            <li key={t.id} className="flex items-center justify-between px-3 py-2">
              <span className="font-mono text-sm">{t.host}</span>
              <button
                onClick={() => onQueueScan(t.id)}
                className="rounded bg-blue-600 px-3 py-1 text-sm text-white hover:bg-blue-500"
              >
                Scan
              </button>
            </li>
          ))}
        </ul>
      </section>

      {/* Scans */}
      <section className="space-y-3">
        <h2 className="text-xl font-semibold">Scans</h2>
        <ul className="divide-y rounded border">
          {scans.length === 0 && (
            <li className="px-3 py-2 text-sm text-gray-400">No scans yet.</li>
          )}
          {scans.map((s) => (
            <li
              key={s.id}
              onClick={() => setSelectedScan(s.id)}
              className={`cursor-pointer px-3 py-2 hover:bg-gray-50 ${
                selectedScan === s.id ? "bg-gray-100" : ""
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-sm">{s.host}</span>
                <div className="flex items-center gap-3">
                  {s.analysis_status === "done" && (
                    <span title="AI analysis ready" className="text-xs text-indigo-500">
                      ✦ AI
                    </span>
                  )}
                  <span className="font-mono text-xs text-gray-400">{s.id.slice(0, 8)}</span>
                  <Badge text={s.status} colors={STATUS_COLORS} />
                </div>
              </div>
              <ScanProgress scan={s} />
            </li>
          ))}
        </ul>
      </section>

      {/* Selected scan: AI analysis + raw results */}
      {selectedScan && (
        <section className="space-y-4">
          <h2 className="text-xl font-semibold">
            Scan <span className="font-mono text-sm text-gray-400">{selectedScan.slice(0, 8)}</span>
          </h2>

          <div className="rounded border p-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="flex items-center gap-1.5 text-sm font-semibold">
                {analyzing && <ThinkingIcon className="text-indigo-500" />}
                AI analysis
              </span>
              <select
                value={model}
                onChange={(e) => setModel(e.target.value)}
                className="rounded border px-2 py-1 text-sm"
              >
                {models.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.label}
                  </option>
                ))}
              </select>
              <label className="flex items-center gap-1 text-sm text-gray-600">
                <input
                  type="checkbox"
                  checked={lookupCves}
                  onChange={(e) => setLookupCves(e.target.checked)}
                />
                Look up CVEs (NVD)
              </label>
              <button
                onClick={onRerun}
                disabled={analyzing || !model}
                className="rounded bg-indigo-600 px-3 py-1 text-sm text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                {analyzing ? "Generating…" : analysis ? "Re-run (live)" : "Run AI analysis"}
              </button>
              {analysis && !analysis.error && (
                <span className="text-xs text-gray-400">
                  {analysis.model} · {analysis.latency_ms} ms
                  {typeof analysis.usage?.total_tokens === "number" &&
                    ` · ${analysis.usage.total_tokens} tok`}
                  {typeof analysis.cost_usd === "number" &&
                    ` · $${analysis.cost_usd.toFixed(4)}`}
                </span>
              )}
              {analysis?.report && selectedScan && !analysis.error && (
                <span className="flex flex-wrap items-center gap-2 text-xs">
                  <a
                    href={reportHtmlUrl(selectedScan)}
                    target="_blank"
                    rel="noreferrer"
                    className="rounded border border-gray-300 px-2 py-1 text-gray-700 hover:bg-gray-50"
                  >
                    Open report page
                  </a>
                  <a
                    href={reportPdfUrl(selectedScan)}
                    className="rounded border border-gray-300 px-2 py-1 text-gray-700 hover:bg-gray-50"
                  >
                    Download PDF
                  </a>
                </span>
              )}
            </div>

            {analyzing && (
              <div className="mt-3">
                {streamStatus && (
                  <p className="mb-1 flex items-center gap-1.5 text-xs text-indigo-500">
                    <ThinkingIcon />
                    {streamStatus}
                  </p>
                )}
                <pre
                  ref={streamBoxRef}
                  className="max-h-64 overflow-auto whitespace-pre-wrap rounded bg-gray-900 p-3 font-mono text-xs leading-relaxed text-green-300"
                >
                  {streamText}
                  <span className="animate-pulse">▋</span>
                </pre>
              </div>
            )}

            {analysis?.error && (
              <div className="mt-3 rounded border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">
                {analysis.error}
              </div>
            )}

            {analysis?.report && (
              <div className="mt-3 space-y-4">
                <div className="flex items-start gap-2">
                  {analysis.report.overall_risk && (
                    <Badge text={analysis.report.overall_risk} colors={SEVERITY_COLORS} />
                  )}
                  <Markdown className="text-sm text-gray-700">{analysis.report.summary}</Markdown>
                </div>

                {(analysis.cve_queries.length > 0 || analysis.cve_checks.length > 0) && (
                  <p className="text-xs text-gray-500">
                    {analysis.cve_queries.length > 0 && (
                      <>Searched NVD for: {analysis.cve_queries.join(", ")}. </>
                    )}
                    {analysis.cve_checks.length > 0 && (
                      <>
                        CVEs cited: {verifiedCount}/{analysis.cve_checks.length} verified against NVD.
                      </>
                    )}
                  </p>
                )}

                {analysis.report.findings.map((f, i) => (
                  <div key={i} className="rounded border-l-4 border-gray-200 bg-gray-50 p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge text={f.severity} colors={SEVERITY_COLORS} />
                      <span className="font-semibold">{f.title}</span>
                      {f.affected && (
                        <span className="font-mono text-xs text-gray-500">{f.affected}</span>
                      )}
                    </div>
                    {f.explanation && (
                      <Markdown className="mt-2 text-sm text-gray-700">{f.explanation}</Markdown>
                    )}
                    {f.remediation && (
                      <div className="mt-1 text-sm">
                        <span className="font-semibold text-gray-600">Fix</span>
                        <Markdown className="text-gray-700">{f.remediation}</Markdown>
                      </div>
                    )}
                    {f.cves.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1">
                        {f.cves.map((cve) => (
                          <CveBadge key={cve} cve={cve} check={cveById.get(cve.toUpperCase())} />
                        ))}
                      </div>
                    )}
                    {f.evidence && (
                      <p className="mt-1 text-xs text-gray-500">
                        <span className="font-semibold">Evidence: </span>
                        {f.evidence}
                      </p>
                    )}
                  </div>
                ))}

                {analysis.report.attack_chains.length > 0 && (
                  <div>
                    <h3 className="text-sm font-semibold">Attack chains</h3>
                    {/* Each chain is its own block — no outer bullet list, so the model's
                        own Markdown (numbered steps, etc.) renders without double markers. */}
                    <div className="mt-1 space-y-2">
                      {analysis.report.attack_chains.map((c, i) => (
                        <div
                          key={i}
                          className="border-l-2 border-gray-200 pl-3 text-sm text-gray-700"
                        >
                          <Markdown>{c}</Markdown>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Module results */}
          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-gray-600">Module results</h3>
            {results.length === 0 ? (
              <p className="text-sm text-gray-400">
                No results yet — the worker may still be running (or not started).
              </p>
            ) : (
              <div className="space-y-3">
                {results.map((r) => (
                  <ModuleResultCard key={r.id} result={r} />
                ))}
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
