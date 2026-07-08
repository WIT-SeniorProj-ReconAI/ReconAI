import type { ReactNode } from "react";
import {
  asRecord,
  asStringList,
  targetLabel,
  type Finding,
} from "../../lib/moduleFindings";

type Field = {
  label: string;
  value: ReactNode;
  mono?: boolean;
};

const RESULT_ROW = "rounded border border-gray-200 bg-white px-3 py-2 text-xs";
const DETAIL_LABEL = "w-28 shrink-0 text-[11px] font-medium uppercase text-gray-400";
const DETAIL_VALUE = "min-w-0 flex-1 break-words text-gray-700";
const MONO_VALUE = `${DETAIL_VALUE} font-mono text-gray-600`;
const CHIP =
  "rounded border border-gray-200 bg-gray-50 px-1.5 py-0.5 text-[11px] text-gray-600";

function EmptyStructuredState() {
  return (
    <p className="rounded border border-dashed border-gray-200 bg-white px-3 py-4 text-center text-sm text-gray-400">
      No normalized findings emitted by this module.
    </p>
  );
}

function TagList({ items, limit = 80 }: { items: string[]; limit?: number }) {
  if (items.length === 0) return <span className="text-gray-400">none</span>;
  return (
    <span className="flex max-h-40 flex-wrap gap-1 overflow-auto">
      {items.slice(0, limit).map((item) => (
        <span key={item} className={CHIP}>
          {item}
        </span>
      ))}
      {items.length > limit && <span className={CHIP}>+{items.length - limit} more</span>}
    </span>
  );
}

function DetailList({ fields }: { fields: Field[] }) {
  return (
    <dl className="divide-y divide-gray-100 rounded border border-gray-100 bg-gray-50">
      {fields.map((field) => (
        <div key={field.label} className="flex flex-col gap-1 px-2 py-1.5 sm:flex-row">
          <dt className={DETAIL_LABEL}>{field.label}</dt>
          <dd className={field.mono ? MONO_VALUE : DETAIL_VALUE}>{field.value}</dd>
        </div>
      ))}
    </dl>
  );
}

function ResultItem({
  title,
  subtitle,
  meta = [],
  children,
}: {
  title: string;
  subtitle?: string;
  meta?: string[];
  children?: ReactNode;
}) {
  return (
    <div className={RESULT_ROW}>
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <p className="truncate font-medium text-gray-800" title={title}>
            {title}
          </p>
          {subtitle && (
            <p className="mt-0.5 truncate font-mono text-[11px] text-gray-500" title={subtitle}>
              {subtitle}
            </p>
          )}
        </div>
        {meta.length > 0 && (
          <div className="flex shrink-0 flex-wrap gap-1 sm:justify-end">
            {meta.map((item) => (
              <span key={item} className={CHIP}>
                {item}
              </span>
            ))}
          </div>
        )}
      </div>
      {children && <div className="mt-2">{children}</div>}
    </div>
  );
}

function LightJson({ value }: { value: unknown }) {
  return (
    <pre className="mt-1 max-h-56 overflow-auto rounded border border-gray-200 bg-gray-50 p-2 text-[11px] leading-relaxed text-gray-600">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

export function renderModuleSummary(module: string, findings: Finding[]) {
  if (findings.length === 0) return <EmptyStructuredState />;

  if (module === "port_scan") {
    return (
      <div className="space-y-2">
        {findings.map((f, i) => (
          <ResultItem
            key={i}
            title={`${f.target?.port ?? "unknown"}/${f.target?.protocol ?? "tcp"}`}
            subtitle={targetLabel(f)}
            meta={[String(f.evidence?.state ?? "open")]}
          >
            <DetailList
              fields={[
                { label: "Service", value: f.service?.name ?? "unknown" },
                { label: "Version", value: f.service?.version ?? "-", mono: true },
                { label: "Banner", value: f.service?.banner ?? "-", mono: true },
                { label: "Reason", value: String(f.evidence?.reason ?? "-") },
              ]}
            />
          </ResultItem>
        ))}
      </div>
    );
  }

  if (module === "web_fingerprint") {
    return (
      <div className="space-y-2">
        {findings.map((f, i) => {
          const plugins = asRecord(f.evidence?.plugins);
          const pluginTags = Object.entries(plugins).map(([name, values]) => {
            const detected = asStringList(values);
            return detected.length > 0 ? `${name}: ${detected.join(", ")}` : name;
          });
          return (
            <ResultItem
              key={i}
              title="Web fingerprint"
              subtitle={String(f.evidence?.url ?? targetLabel(f))}
              meta={f.evidence?.http_status ? [`HTTP ${String(f.evidence.http_status)}`] : []}
            >
              <DetailList
                fields={[{ label: "Technologies", value: <TagList items={pluginTags} /> }]}
              />
            </ResultItem>
          );
        })}
      </div>
    );
  }

  if (module === "web_vuln") {
    return (
      <div className="max-h-72 space-y-2 overflow-auto">
        {findings.map((f, i) => (
          <ResultItem
            key={i}
            title={String(f.evidence?.message ?? "Web finding")}
            subtitle={String(f.evidence?.url ?? targetLabel(f))}
            meta={[
              f.evidence?.id && `id ${f.evidence.id}`,
              f.evidence?.method && String(f.evidence.method),
              f.evidence?.osvdb && `OSVDB ${f.evidence.osvdb}`,
            ].filter(Boolean) as string[]}
          />
        ))}
      </div>
    );
  }

  if (module === "tls") {
    return (
      <div className="space-y-2">
        {findings.map((f, i) => {
          const cert = asRecord(f.evidence?.certificate);
          return (
            <ResultItem key={i} title="TLS service" subtitle={targetLabel(f)}>
              <DetailList
                fields={[
                  {
                    label: "Supported",
                    value: <TagList items={asStringList(f.evidence?.supported_protocols)} />,
                  },
                  {
                    label: "Deprecated",
                    value: <TagList items={asStringList(f.evidence?.deprecated_protocols)} />,
                  },
                  { label: "Certificate", value: String(cert.subject ?? "unknown"), mono: true },
                ]}
              />
            </ResultItem>
          );
        })}
      </div>
    );
  }

  if (module === "dns") {
    const records = asRecord(findings[0]?.evidence?.records);
    return (
      <div className="space-y-2">
        {Object.entries(records).map(([type, values]) => (
          <ResultItem key={type} title={`${type} records`}>
            <DetailList
              fields={[{ label: "Values", value: <TagList items={asStringList(values)} /> }]}
            />
          </ResultItem>
        ))}
      </div>
    );
  }

  if (module === "subdomain") {
    const names = asStringList(findings[0]?.evidence?.subdomains);
    return (
      <ResultItem title="Discovered subdomains" meta={[`${names.length} found`]}>
        <DetailList fields={[{ label: "Names", value: <TagList items={names} /> }]} />
      </ResultItem>
    );
  }

  if (module === "email_security") {
    const evidence = findings[0]?.evidence ?? {};
    const issues = asStringList(evidence.issues);
    return (
      <ResultItem title="Email security records" meta={issues.length > 0 ? [`${issues.length} issues`] : []}>
        <div className="space-y-2">
          <DetailList
            fields={[
              { label: "SPF", value: String(evidence.spf ?? "missing"), mono: true },
              { label: "DMARC", value: String(evidence.dmarc_policy ?? "missing"), mono: true },
              {
                label: "DKIM selectors",
                value: <TagList items={asStringList(evidence.dkim_selectors)} />,
              },
            ]}
          />
          {issues.length > 0 && (
            <DetailList fields={[{ label: "Issues", value: <TagList items={issues} /> }]} />
          )}
        </div>
      </ResultItem>
    );
  }

  if (module === "ssh") {
    return (
      <div className="space-y-2">
        {findings.map((f, i) => (
          <ResultItem key={i} title="SSH service" subtitle={targetLabel(f)}>
            <DetailList
              fields={[
                {
                  label: "Version",
                  value: String(f.evidence?.version ?? f.service?.version ?? "unknown"),
                  mono: true,
                },
                {
                  label: "Weak algorithms",
                  value: <TagList items={asStringList(f.evidence?.weak_algorithms)} />,
                },
              ]}
            />
          </ResultItem>
        ))}
      </div>
    );
  }

  if (module === "smb") {
    return (
      <div className="space-y-2">
        {findings.map((f, i) => (
          <ResultItem key={i} title="SMB service" subtitle={targetLabel(f)}>
            <DetailList
              fields={[
                { label: "SMBv1 enabled", value: String(Boolean(f.evidence?.smbv1_enabled)) },
                { label: "Signing disabled", value: String(Boolean(f.evidence?.signing_disabled)) },
                {
                  label: "Signing not required",
                  value: String(Boolean(f.evidence?.signing_not_required)),
                },
              ]}
            />
          </ResultItem>
        ))}
      </div>
    );
  }

  return (
    <div className="space-y-2">
      {findings.map((f, i) => (
        <ResultItem key={i} title="Module finding" subtitle={targetLabel(f)}>
          <LightJson value={f.evidence ?? {}} />
        </ResultItem>
      ))}
    </div>
  );
}
