"""Passive subdomain enumeration via certificate transparency (crt.sh).

For domain targets, queries crt.sh's JSON API for certificates issued under the
domain and extracts the unique subdomain names seen in them — a passive source
that touches no infrastructure of the target itself. The crt.sh lookup is split
from the pure ``build_findings`` so the parsing can be unit-tested against a
recorded response without network access.
"""

from __future__ import annotations

import logging

import httpx

from app.scanning.base import ScanModule
from app.scanning.context import ScanContext
from app.scanning.schema import ModuleResult, NormalizedFinding, TargetRef

logger = logging.getLogger("reconai.scanning.subdomain")

CRT_SH_TIMEOUT = 30.0
# crt.sh can return tens of thousands of rows for a large domain; cap what we keep.
MAX_SUBDOMAINS = 500


def _names_from_crtsh(rows: list[dict], host: str) -> list[str]:
    """Extract unique, normalized subdomain names from crt.sh JSON rows.

    Each row's ``name_value`` may hold several newline-separated names and
    wildcard (``*.``) entries; we flatten, strip wildcards, lowercase, drop
    anything not under ``host``, and dedupe in first-seen order.
    """
    suffix = host.lower().lstrip(".")
    seen: set[str] = set()
    names: list[str] = []
    for row in rows:
        raw = str(row.get("name_value", ""))
        for piece in raw.splitlines():
            name = piece.strip().lower().lstrip("*.")
            if not name or name in seen:
                continue
            if name == suffix or name.endswith("." + suffix):
                seen.add(name)
                names.append(name)
    return sorted(names)[:MAX_SUBDOMAINS]


def build_findings(host: str, names: list[str]) -> ModuleResult:
    """Build a subdomain finding from discovered names. Pure; testable."""
    findings: list[NormalizedFinding] = []
    if names:
        findings.append(
            NormalizedFinding(
                module=SubdomainModule.name,
                target=TargetRef(host=host),
                evidence={"count": len(names), "subdomains": names, "source": "crt.sh"},
            )
        )
    return ModuleResult(raw_output={"subdomains": names, "source": "crt.sh"}, findings=findings)


async def _query_crtsh(host: str) -> list[str]:
    """Fetch subdomains for ``host`` from crt.sh. Network/parse errors → empty list."""
    url = "https://crt.sh/"
    params = {"q": f"%.{host}", "output": "json"}
    try:
        async with httpx.AsyncClient(timeout=CRT_SH_TIMEOUT) as client:
            resp = await client.get(url, params=params)
            resp.raise_for_status()
            rows = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("crt.sh lookup for %s failed: %s", host, exc)
        return []
    if not isinstance(rows, list):
        return []
    return _names_from_crtsh(rows, host)


class SubdomainModule(ScanModule):
    name = "subdomain"

    def applies_to(self, ctx: ScanContext) -> bool:
        return ctx.is_domain  # crt.sh enumerates by domain, not by IP

    async def run(self, ctx: ScanContext) -> ModuleResult:
        names = await _query_crtsh(ctx.host)
        return build_findings(ctx.host, names)
