"""NVD (National Vulnerability Database) client for the CVE-lookup PoC.

Two jobs (design doc §4):
- ``search_cves`` — the tool the model calls to find real CVEs for a detected
  service/version.
- ``verify_cve`` — the validation guard: confirm a CVE the model cited actually
  exists in the NVD, so fabricated identifiers are caught.

Anonymous NVD access is rate-limited (5 req / 30s); set ``NVD_API_KEY`` for
headroom. Lookups are cached per process and fail soft (a failed lookup never
marks a CVE as fabricated — it's reported as "unknown").
"""

from __future__ import annotations

from typing import Any

import httpx
from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert

from app.analysis.kev import is_in_kev
from app.core.config import settings
from app.core.db import SessionLocal
from app.models.cve_cache import CVECache

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

_search_cache: dict[str, list[dict[str, Any]]] = {}
_verify_cache: dict[str, tuple[bool | None, dict[str, Any] | None]] = {}


async def _cache_get(cve_id: str) -> dict[str, Any] | None:
    """Read a previously-verified CVE's metadata from the ``cve_cache`` table."""
    try:
        async with SessionLocal() as session:
            row = await session.get(CVECache, cve_id)
            return dict(row.nvd_payload) if row is not None else None
    except Exception:  # noqa: BLE001 — cache is an optimization; never block on it
        return None


async def _cache_put(cve_id: str, payload: dict[str, Any], in_kev: bool) -> None:
    """Upsert a verified CVE's metadata + KEV flag into the ``cve_cache`` table."""
    try:
        async with SessionLocal() as session, session.begin():
            await session.execute(
                insert(CVECache)
                .values(cve_id=cve_id, nvd_payload=payload, in_kev=in_kev)
                .on_conflict_do_update(
                    index_elements=[CVECache.cve_id],
                    set_={"nvd_payload": payload, "in_kev": in_kev, "fetched_at": func.now()},
                )
            )
    except Exception:  # noqa: BLE001 — caching is best-effort
        return


def _headers() -> dict[str, str]:
    return {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}


def _simplify(vuln: Any) -> dict[str, Any]:
    """Reduce one NVD vulnerability object to the fields we care about."""
    cve = (vuln or {}).get("cve") or {}
    cve_id = cve.get("id")

    summary = ""
    for desc in cve.get("descriptions") or []:
        if desc.get("lang") == "en":
            summary = desc.get("value") or ""
            break

    score = None
    severity = None
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            cvss = entries[0].get("cvssData") or {}
            score = cvss.get("baseScore")
            severity = entries[0].get("baseSeverity") or cvss.get("baseSeverity")
            break

    return {
        "id": cve_id,
        "summary": summary[:300],
        "cvss_score": score,
        "cvss_severity": severity,
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id else None,
    }


async def search_cves(query: str, limit: int = 5) -> list[dict[str, Any]]:
    """Keyword-search the NVD (e.g. ``"OpenSSH 7.4"``). Returns [] on any failure."""
    query = query.strip()
    if not query:
        return []
    if query in _search_cache:
        return _search_cache[query][:limit]

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(
                NVD_URL,
                params={"keywordSearch": query, "resultsPerPage": limit},
                headers=_headers(),
            )
        data = resp.json() if resp.status_code == 200 else {}
    except (httpx.HTTPError, ValueError):
        return []

    results = [_simplify(v) for v in (data.get("vulnerabilities") or [])][:limit]
    for r in results:  # flag actively-exploited CVEs so the model can prioritize them
        if r.get("id"):
            r["in_kev"] = await is_in_kev(r["id"])
    _search_cache[query] = results
    return results


async def verify_cve(cve_id: str) -> tuple[bool | None, dict[str, Any] | None]:
    """Validate a CVE id against the NVD.

    Returns ``(verified, data)``: ``True`` if it exists, ``False`` if the NVD has
    no such id (a likely fabrication), ``None`` if the lookup itself failed (don't
    penalize the model for our rate limit / network).
    """
    cve_id = cve_id.strip().upper()
    if not cve_id:
        return None, None
    if cve_id in _verify_cache:
        return _verify_cache[cve_id]

    # Persistent cache (board #16): a previously-verified CVE skips the NVD call
    # entirely — important under NVD's tight anonymous rate limit.
    cached = await _cache_get(cve_id)
    if cached is not None:
        result: tuple[bool | None, dict[str, Any] | None] = (True, cached)
        _verify_cache[cve_id] = result
        return result

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(NVD_URL, params={"cveId": cve_id}, headers=_headers())
    except httpx.HTTPError:
        return None, None

    if resp.status_code == 404:
        result = (False, None)
    elif resp.status_code != 200:
        result = (None, None)  # rate-limited / transient — unknown, not fabricated
    else:
        try:
            vulns = resp.json().get("vulnerabilities") or []
        except ValueError:
            return None, None
        if vulns:
            data = _simplify(vulns[0])
            data["in_kev"] = await is_in_kev(cve_id)
            await _cache_put(cve_id, data, bool(data["in_kev"]))
            result = (True, data)
        else:
            result = (False, None)

    _verify_cache[cve_id] = result
    return result
