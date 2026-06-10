"""Orchestration for the analysis PoC: scan findings → model → structured report.

When CVE lookup is on, the model gets a `search_cves` tool (see ``agent``). Either
way, every CVE the model cites is validated against the NVD afterward, so a
fabricated identifier is caught even if it came from the model's memory (§4).
"""

from __future__ import annotations

import json
import re
import time
import uuid
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.analysis.agent import analyze_with_cve_lookup
from app.analysis.cve import verify_cve
from app.analysis.openrouter import complete
from app.analysis.prompt import build_system_prompt, build_user_prompt
from app.analysis.schema import AnalysisReport, AnalyzeResponse, CveCheck
from app.models.scan import Scan

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_MAX_CVE_CHECKS = 15


def _parse_report(content: str) -> tuple[AnalysisReport | None, str | None]:
    """Parse the model's text into an AnalysisReport, tolerating stray prose."""
    text = content.strip()
    data: Any = None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end > start:
            try:
                data = json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                data = None
    if data is None:
        return None, "model did not return valid JSON"
    try:
        return AnalysisReport.model_validate(data), None
    except ValidationError as exc:
        return None, f"response did not match the expected schema: {exc}"


def _cited_cves(report: AnalysisReport) -> list[str]:
    """Unique, well-formed CVE ids the report cites, in first-seen order."""
    seen: list[str] = []
    known: set[str] = set()
    for finding in report.findings:
        for raw in finding.cves:
            match = _CVE_RE.search(raw)
            if match:
                cve_id = match.group(0).upper()
                if cve_id not in known:
                    known.add(cve_id)
                    seen.append(cve_id)
    return seen


async def _validate_cves(report: AnalysisReport) -> list[CveCheck]:
    checks: list[CveCheck] = []
    for cve_id in _cited_cves(report)[:_MAX_CVE_CHECKS]:
        verified, data = await verify_cve(cve_id)
        data = data or {}
        checks.append(
            CveCheck(
                id=cve_id,
                verified=verified,
                severity=data.get("cvss_severity"),
                summary=data.get("summary"),
                url=data.get("url") or f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            )
        )
    return checks


async def analyze_scan(
    session: AsyncSession, scan_id: uuid.UUID, model: str, lookup_cves: bool = True
) -> AnalyzeResponse | None:
    """Run the analysis for one scan. Returns ``None`` if the scan doesn't exist."""
    result = await session.execute(
        select(Scan)
        .where(Scan.id == scan_id)
        .options(selectinload(Scan.target), selectinload(Scan.results))
    )
    scan = result.scalar_one_or_none()
    if scan is None:
        return None

    findings: list[Any] = []
    for row in scan.results:
        findings.extend((row.raw_output or {}).get("findings") or [])

    system_prompt = build_system_prompt(with_tools=lookup_cves)
    user_prompt = build_user_prompt(scan.target.host, findings)

    queries: list[str] = []
    start = time.perf_counter()
    try:
        if lookup_cves:
            content, usage, queries = await analyze_with_cve_lookup(
                model, system_prompt, user_prompt
            )
        else:
            content, usage = await complete(model, system_prompt, user_prompt)
    except Exception as exc:  # noqa: BLE001 — surface any model/transport error to the UI
        latency_ms = int((time.perf_counter() - start) * 1000)
        return AnalyzeResponse(
            model=model, latency_ms=latency_ms, error=f"model call failed: {exc}"
        )
    latency_ms = int((time.perf_counter() - start) * 1000)

    report, error = _parse_report(content)
    cve_checks = await _validate_cves(report) if report is not None else []

    return AnalyzeResponse(
        model=model,
        latency_ms=latency_ms,
        usage=usage,
        report=report,
        cve_checks=cve_checks,
        cve_queries=queries,
        error=error,
        raw=content if error else None,
    )
