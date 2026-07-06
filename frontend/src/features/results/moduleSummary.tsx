import {
  asRecord,
  asStringList,
  targetLabel,
  type Finding,
} from "../../lib/moduleFindings";

const RESULT_ROW = "rounded border border-gray-200 bg-gray-50 px-2 py-1.5 text-xs";
const MUTED_MONO = "break-words font-mono text-gray-600";

function EmptyStructuredState() {
  return <p className="text-sm text-gray-400">No normalized findings emitted by this module.</p>;
}

export function renderModuleSummary(module: string, findings: Finding[]) {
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
            <p className={`mt-1 ${MUTED_MONO}`}>{asStringList(values).join(", ")}</p>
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
            <p className={MUTED_MONO}>{String(evidence.dmarc_policy ?? "missing")}</p>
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
