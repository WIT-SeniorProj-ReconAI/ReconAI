import type { ScanResult } from "../../api/recon";
import { CollapsibleCard } from "../../components/ui/CollapsibleCard";
import { scanFindings } from "../../lib/moduleFindings";
import { renderModuleSummary } from "./moduleSummary";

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
    <CollapsibleCard
      className="mt-3"
      contentClassName="px-3 py-2"
      summary={<span className="font-mono text-xs text-gray-600">Raw JSON</span>}
    >
      <pre className="max-h-80 overflow-auto px-3 py-2 text-xs">
        {JSON.stringify(value, null, 2)}
      </pre>
    </CollapsibleCard>
  );
}

export function ModuleResultCard({ result }: { result: ScanResult }) {
  const findings = scanFindings(result);
  const title = MODULE_LABELS[result.module] ?? result.module;

  return (
    <CollapsibleCard
      contentClassName="p-3"
      summary={<h4 className="truncate text-sm font-semibold text-gray-700">{title}</h4>}
      aside={
        <span className="text-xs text-gray-400">
          {findings.length} {findings.length === 1 ? "finding" : "findings"}
        </span>
      }
    >
      {renderModuleSummary(result.module, findings)}
      <JsonDetails value={result.raw_output} />
    </CollapsibleCard>
  );
}
