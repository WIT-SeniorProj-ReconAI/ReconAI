import {
  ChevronRight,
  Database,
  Globe2,
  LockKeyhole,
  Mail,
  Network,
  ScanLine,
  Server,
  ShieldAlert,
  Terminal,
  type LucideIcon,
} from "lucide-react";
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

const MODULE_ICONS: Record<string, LucideIcon> = {
  port_scan: ScanLine,
  web_fingerprint: Globe2,
  web_vuln: ShieldAlert,
  tls: LockKeyhole,
  dns: Database,
  subdomain: Network,
  email_security: Mail,
  ssh: Terminal,
  smb: Server,
};

function JsonDetails({ value }: { value: unknown }) {
  return (
    <details className="group mt-3 border-t border-gray-200 pt-2">
      <summary className="flex cursor-pointer list-none items-center gap-2 text-xs font-medium text-gray-500 marker:hidden hover:text-gray-700">
        <ChevronRight
          className="h-3 w-3 shrink-0 text-gray-400 transition group-open:rotate-90"
          aria-hidden="true"
        />
        <span className="font-mono">Raw JSON</span>
      </summary>
      <pre className="mt-2 max-h-80 overflow-auto rounded border border-gray-200 bg-gray-50 px-3 py-2 text-xs leading-relaxed text-gray-600">
        {JSON.stringify(value, null, 2)}
      </pre>
    </details>
  );
}

export function ModuleResultCard({ result }: { result: ScanResult }) {
  const findings = scanFindings(result);
  const title = MODULE_LABELS[result.module] ?? result.module;
  const Icon = MODULE_ICONS[result.module] ?? Server;

  return (
    <CollapsibleCard
      className="bg-gray-50"
      contentClassName="p-3"
      summary={
        <>
          <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded border border-gray-200 bg-white text-gray-500">
            <Icon className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
          <div className="min-w-0 flex-1">
            <h4 className="truncate text-sm font-semibold text-gray-800">{title}</h4>
            <p className="mt-0.5 truncate font-mono text-xs text-gray-500">{result.module}</p>
          </div>
        </>
      }
      aside={
        <span className="rounded border border-gray-200 bg-white px-2 py-0.5 text-xs text-gray-500">
          {findings.length} {findings.length === 1 ? "finding" : "findings"}
        </span>
      }
    >
      {renderModuleSummary(result.module, findings)}
      <JsonDetails value={result.raw_output} />
    </CollapsibleCard>
  );
}
