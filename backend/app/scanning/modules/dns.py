"""DNS enumeration via dnspython (design doc §2).

For domain targets, looks up the common record types and emits one finding
summarizing what resolved. The record-building is split from the live lookup so
it can be unit-tested against a recorded record map without touching the network.
"""

from __future__ import annotations

import dns.asyncresolver
import dns.exception
import dns.resolver

from app.scanning.base import ScanModule
from app.scanning.context import ScanContext
from app.scanning.schema import ModuleResult, NormalizedFinding, TargetRef

#: Record types we look up for a domain target.
RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")

# Resolver exceptions that simply mean "no such record" — not real errors.
_EMPTY = (
    dns.resolver.NoAnswer,
    dns.resolver.NXDOMAIN,
    dns.resolver.NoNameservers,
    dns.exception.Timeout,
)


def build_findings(host: str, records: dict[str, list[str]]) -> ModuleResult:
    """Build a DNS finding from a ``{record_type: [values]}`` map. Pure; testable."""
    present = {rtype: values for rtype, values in records.items() if values}
    findings: list[NormalizedFinding] = []
    if present:
        findings.append(
            NormalizedFinding(
                module=DnsModule.name,
                target=TargetRef(host=host),
                evidence={"records": present},
            )
        )
    return ModuleResult(raw_output={"records": records}, findings=findings)


async def _resolve_all(host: str) -> dict[str, list[str]]:
    resolver = dns.asyncresolver.Resolver()
    records: dict[str, list[str]] = {}
    for rtype in RECORD_TYPES:
        try:
            answer = await resolver.resolve(host, rtype)
            records[rtype] = sorted(rdata.to_text() for rdata in answer)
        except _EMPTY:
            records[rtype] = []
    return records


class DnsModule(ScanModule):
    name = "dns"

    def applies_to(self, ctx: ScanContext) -> bool:
        return ctx.is_domain  # PTR/forward lookups are only meaningful for domains

    async def run(self, ctx: ScanContext) -> ModuleResult:
        records = await _resolve_all(ctx.host)
        return build_findings(ctx.host, records)
