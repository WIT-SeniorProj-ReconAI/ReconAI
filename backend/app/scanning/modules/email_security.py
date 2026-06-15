"""Email anti-spoofing posture: SPF, DMARC, and DKIM (DNS TXT records).

For domain targets, checks whether the domain publishes the DNS records that stop
attackers spoofing mail from it: SPF (``v=spf1`` on the apex), DMARC
(``v=DMARC1`` on ``_dmarc.<domain>``, including how strict its policy is), and
DKIM (``v=DKIM1`` on ``<selector>._domainkey.<domain>`` for a handful of common
selectors). Pure ``dnspython`` — no external tool. The live lookup is split from
``build_findings`` so the posture logic is unit-testable without the network.
"""

from __future__ import annotations

import dns.asyncresolver
import dns.exception
import dns.resolver

from app.scanning.base import ScanModule
from app.scanning.context import ScanContext
from app.scanning.schema import ModuleResult, NormalizedFinding, TargetRef

# DKIM keys live at <selector>._domainkey.<domain>; the selector isn't
# discoverable from DNS, so we probe the selectors common providers use.
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail")

# Resolver exceptions that simply mean "no such record" — not real errors.
_EMPTY = (
    dns.resolver.NoAnswer,
    dns.resolver.NXDOMAIN,
    dns.resolver.NoNameservers,
    dns.exception.Timeout,
)


def _dmarc_policy(dmarc: str | None) -> str | None:
    """Extract the ``p=`` policy (none|quarantine|reject) from a DMARC record."""
    if not dmarc:
        return None
    for tag in dmarc.split(";"):
        tag = tag.strip()
        if tag.lower().startswith("p="):
            return tag[2:].strip().lower() or None
    return None


def build_findings(host: str, records: dict) -> ModuleResult:
    """Summarize email-spoofing posture into one finding. Pure; testable.

    ``records`` shape: ``{"spf": str|None, "dmarc": str|None, "dkim": {selector: txt}}``.
    """
    spf = records.get("spf")
    dmarc = records.get("dmarc")
    dkim = records.get("dkim") or {}
    policy = _dmarc_policy(dmarc)

    issues: list[str] = []
    if not spf:
        issues.append("No SPF record (v=spf1); the domain can be spoofed in mail From headers.")
    if not dmarc:
        issues.append("No DMARC record; no published policy for handling spoofed mail.")
    elif policy in (None, "none"):
        issues.append(
            f"DMARC policy is '{policy or 'unset'}' (monitor-only); spoofed mail is not rejected."
        )
    if not dkim:
        issues.append("No DKIM record found for common selectors; messages may be unsigned.")

    evidence = {
        "spf": spf,
        "dmarc": dmarc,
        "dmarc_policy": policy,
        "dkim_selectors": sorted(dkim.keys()),
        "issues": issues,
    }
    finding = NormalizedFinding(
        module=EmailSecurityModule.name,
        target=TargetRef(host=host),
        evidence=evidence,
    )
    return ModuleResult(raw_output={"records": {**records}}, findings=[finding])


def _txt_strings(answer) -> list[str]:  # noqa: ANN001 — dnspython Answer
    """Decode TXT rdata into full strings (dnspython splits long TXT into chunks)."""
    out: list[str] = []
    for rdata in answer:
        out.append(b"".join(rdata.strings).decode(errors="replace"))
    return out


async def _resolve(host: str) -> dict:
    """Look up SPF/DMARC/DKIM for ``host``. Missing records resolve to None/{}."""
    resolver = dns.asyncresolver.Resolver()

    async def txt(name: str) -> list[str]:
        try:
            return _txt_strings(await resolver.resolve(name, "TXT"))
        except _EMPTY:
            return []

    spf = next((r for r in await txt(host) if r.lower().startswith("v=spf1")), None)
    dmarc = next(
        (r for r in await txt(f"_dmarc.{host}") if r.lower().startswith("v=dmarc1")), None
    )

    dkim: dict[str, str] = {}
    for selector in DKIM_SELECTORS:
        for record in await txt(f"{selector}._domainkey.{host}"):
            low = record.lower()
            if "v=dkim1" in low or "k=" in low or "p=" in low:
                dkim[selector] = record
                break

    return {"spf": spf, "dmarc": dmarc, "dkim": dkim}


class EmailSecurityModule(ScanModule):
    name = "email_security"

    def applies_to(self, ctx: ScanContext) -> bool:
        return ctx.is_domain  # SPF/DMARC/DKIM are domain-level records

    async def run(self, ctx: ScanContext) -> ModuleResult:
        records = await _resolve(ctx.host)
        return build_findings(ctx.host, records)
