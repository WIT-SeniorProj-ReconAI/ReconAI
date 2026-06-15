"""CISA Known Exploited Vulnerabilities (KEV) catalog (design doc §4, board #11).

A CVE being in the KEV catalog means it's *actively exploited in the wild* — the
strongest signal for prioritizing a finding. We fetch the free CISA feed once and
cache the id set in-process (refreshed periodically); failures are soft (an empty
set just means nothing gets the KEV flag, never a crash).
"""

from __future__ import annotations

import asyncio
import time

import httpx

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_TTL_SECONDS = 6 * 3600

_ids: set[str] = set()
_fetched_at = 0.0
_lock = asyncio.Lock()


async def kev_ids() -> set[str]:
    """The set of CVE ids in the CISA KEV catalog (cached, refreshed every few hours)."""
    global _ids, _fetched_at
    if _ids and time.time() - _fetched_at < _TTL_SECONDS:
        return _ids
    async with _lock:
        if _ids and time.time() - _fetched_at < _TTL_SECONDS:
            return _ids
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.get(KEV_URL)
                resp.raise_for_status()
                data = resp.json()
            ids = {
                str(v["cveID"]).upper()
                for v in (data.get("vulnerabilities") or [])
                if v.get("cveID")
            }
            if ids:
                _ids = ids
                _fetched_at = time.time()
        except (httpx.HTTPError, ValueError):
            pass  # keep prior set (possibly empty) — fail soft
    return _ids


async def is_in_kev(cve_id: str) -> bool:
    """Whether ``cve_id`` is in the CISA KEV catalog (actively exploited)."""
    return cve_id.strip().upper() in await kev_ids()
