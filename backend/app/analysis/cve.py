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

from app.core.config import settings

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

_search_cache: dict[str, list[dict[str, Any]]] = {}
_verify_cache: dict[str, tuple[bool | None, dict[str, Any] | None]] = {}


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

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(NVD_URL, params={"cveId": cve_id}, headers=_headers())
    except httpx.HTTPError:
        return None, None

    if resp.status_code == 404:
        result: tuple[bool | None, dict[str, Any] | None] = (False, None)
    elif resp.status_code != 200:
        result = (None, None)  # rate-limited / transient — unknown, not fabricated
    else:
        try:
            vulns = resp.json().get("vulnerabilities") or []
        except ValueError:
            return None, None
        result = (True, _simplify(vulns[0])) if vulns else (False, None)

    _verify_cache[cve_id] = result
    return result
