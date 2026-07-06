import type { ScanResult } from "../../api/recon";
import { scanFindings } from "../../lib/moduleFindings";
import { renderModuleSummary } from "./moduleSummary";
import { ChevronRight } from "lucide-react";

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

export function ModuleResultCard({ result }: { result: ScanResult }) {
  const findings = scanFindings(result);
  const title = MODULE_LABELS[result.module] ?? result.module;

  return (
    <details className="group rounded border border-gray-200 bg-white">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-3 py-2 transition hover:border-gray-300 hover:bg-gray-50 marker:hidden">
        <div className="flex min-w-0 items-center gap-2">
          <ChevronRight
            className="h-3 w-3 shrink-0 text-gray-400 transition group-open:rotate-90"
            aria-hidden="true"
          />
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
