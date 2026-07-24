"""Orchestration for the analysis PoC: scan findings → model → structured report.

When CVE lookup is on, the model gets a `search_cves` tool (see ``agent``). Either
way, every CVE the model cites is validated against the NVD afterward, so a
fabricated identifier is caught even if it came from the model's memory (§4).
"""

from __future__ import annotations

import json
import logging
import re
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

import json_repair
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.analysis.agent import analyze_with_cve_lookup, stream_analysis
from app.analysis.cve import verify_cve
from app.analysis.openrouter import complete
from app.analysis.persist import persist_analysis, set_analysis_status
from app.analysis.prompt import build_system_prompt, build_user_prompt
from app.analysis.schema import SEVERITIES, AnalysisReport, AnalyzeResponse, CveCheck
from app.core.db import SessionLocal
from app.models.scan import Scan

logger = logging.getLogger("reconai.analysis")

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_MAX_CVE_CHECKS = 15
_SEVERITY_RANK = {severity: index for index, severity in enumerate(SEVERITIES)}


def _cost(usage: dict[str, Any] | None) -> float | None:
    """Pull the provider-reported USD cost out of a usage dict, if present (board #18)."""
    if usage and isinstance(usage.get("cost"), int | float):
        return float(usage["cost"])
    return None


def _json_candidates(text: str) -> list[str]:
    """Likely JSON snippets from a model response, broadest candidate first."""
    candidates = [text.strip()]
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        snippet = text[start : end + 1]
        if snippet != candidates[0]:
            candidates.append(snippet)
    return [candidate for candidate in candidates if candidate]


def _loads_json_or_repair(candidate: str) -> Any:
    """Load strict JSON, then fall back to json-repair for near-JSON model output."""
    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        return json_repair.loads(candidate)


def _parse_report(content: str) -> tuple[AnalysisReport | None, str | None]:
    """Parse the model's text into an AnalysisReport, tolerating prose and broken JSON."""
    data: Any = None
    for candidate in _json_candidates(content):
        try:
            data = _loads_json_or_repair(candidate)
            break
        except (json.JSONDecodeError, ValueError, TypeError, IndexError):
            continue
    if data is None:
        return None, "model did not return valid or repairable JSON"
    if not isinstance(data, dict):
        return None, "model did not return a JSON object matching the report schema"
    try:
        report = AnalysisReport.model_validate(data)
        report.findings.sort(
            key=lambda finding: _SEVERITY_RANK.get(
                (finding.severity or "info").lower(), len(_SEVERITY_RANK)
            )
        )
        return report, None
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


async def _validate_cves(report: AnalysisReport, *, verify_fn: Any = None) -> list[CveCheck]:
    """Validate cited CVEs, with an injectable lookup for deterministic benchmarks."""
    verifier = verify_fn or verify_cve
    checks: list[CveCheck] = []
    for cve_id in _cited_cves(report)[:_MAX_CVE_CHECKS]:
        verified, data = await verifier(cve_id)
        data = data or {}
        checks.append(
            CveCheck(
                id=cve_id,
                verified=verified,
                severity=data.get("cvss_severity"),
                summary=data.get("summary"),
                url=data.get("url") or f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                in_kev=bool(data.get("in_kev")),
            )
        )
    return checks


async def _load_scan_and_findings(
    session: AsyncSession, scan_id: uuid.UUID
) -> tuple[Scan, list[Any]] | None:
    """Load a scan with its target + results, flattening all module findings.

    Shared by the blocking and streaming analysis paths. Returns ``None`` if the
    scan doesn't exist.
    """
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
    return scan, findings


async def analyze_findings(
    host: str,
    findings: list[dict[str, Any]],
    model: str,
    lookup_cves: bool = True,
    *,
    cve_search: Any = None,
    cve_verify: Any = None,
    max_tokens: int | None = None,
) -> AnalyzeResponse:
    """Analyze normalized findings without loading or writing application data.

    This is the production analysis seam used by benchmarks. It deliberately
    retains the real prompt, provider fallbacks, tolerant parser, tool loop,
    usage/cost accounting, CVE validation, and public response schema.
    """
    system_prompt = build_system_prompt(with_tools=lookup_cves)
    user_prompt = build_user_prompt(host, findings)

    queries: list[str] = []
    start = time.perf_counter()
    try:
        if lookup_cves:
            kwargs = {"search_fn": cve_search}
            if max_tokens is not None:
                kwargs["max_tokens"] = max_tokens
            content, usage, queries = await analyze_with_cve_lookup(
                model, system_prompt, user_prompt, **kwargs
            )
        else:
            kwargs = {"max_tokens": max_tokens} if max_tokens is not None else {}
            content, usage = await complete(model, system_prompt, user_prompt, **kwargs)
    except Exception as exc:  # noqa: BLE001 — surface any model/transport error to the UI
        latency_ms = int((time.perf_counter() - start) * 1000)
        usage = getattr(exc, "usage", None)
        return AnalyzeResponse(
            model=model,
            latency_ms=latency_ms,
            usage=usage,
            cost_usd=_cost(usage),
            error=f"model call failed: {exc}",
        )
    latency_ms = int((time.perf_counter() - start) * 1000)

    report, error = _parse_report(content)
    cve_checks = await _validate_cves(report, verify_fn=cve_verify) if report is not None else []

    return AnalyzeResponse(
        model=model,
        latency_ms=latency_ms,
        usage=usage,
        cost_usd=_cost(usage),
        report=report,
        cve_checks=cve_checks,
        cve_queries=queries,
        error=error,
        raw=content if error else None,
    )


async def analyze_scan(
    session: AsyncSession, scan_id: uuid.UUID, model: str, lookup_cves: bool = True
) -> AnalyzeResponse | None:
    """Run the analysis for one scan. Returns ``None`` if the scan doesn't exist."""
    loaded = await _load_scan_and_findings(session, scan_id)
    if loaded is None:
        return None
    scan, findings = loaded
    return await analyze_findings(
        scan.target_host_snapshot or scan.target.host, findings, model, lookup_cves
    )


async def finish_claimed_analysis(
    scan_id: uuid.UUID, model: str, lookup_cves: bool = True
) -> AnalyzeResponse | None:
    """Finish and persist an analysis after ``analysis_status`` has been claimed.

    Used when a live SSE client disconnects after claiming the analysis. The work
    continues headlessly so the report is still saved for refresh/revisit.
    """
    async with SessionLocal() as session:
        status_row = (
            await session.execute(select(Scan.analysis_status).where(Scan.id == scan_id))
        ).scalar_one_or_none()
        if status_row != "running":
            return None

    response: AnalyzeResponse | None = None
    try:
        async with SessionLocal() as session:
            response = await analyze_scan(session, scan_id, model, lookup_cves)
    except Exception:  # noqa: BLE001 — persistence status is updated below
        logger.exception("scan %s: disconnected analysis errored", scan_id)

    async with SessionLocal() as session, session.begin():
        status_row = (
            await session.execute(select(Scan.analysis_status).where(Scan.id == scan_id))
        ).scalar_one_or_none()
        if status_row != "running":
            return response
        if response is not None and response.report is not None and not response.error:
            await persist_analysis(session, scan_id, response)
            await set_analysis_status(session, scan_id, "done")
            logger.info("scan %s: disconnected analysis persisted", scan_id)
        else:
            await set_analysis_status(session, scan_id, "failed")
            logger.warning("scan %s: disconnected analysis produced no report", scan_id)
    return response


async def analyze_scan_stream(
    scan_id: uuid.UUID, model: str, lookup_cves: bool = True
) -> AsyncIterator[dict[str, Any]]:
    """Stream an analysis for one scan, persisting the result at the end.

    Owns its own DB session (it outlives the request that started it). Yields UI
    events — ``token`` (live generation), ``status`` (CVE search / validation
    progress), and a final ``done`` carrying the full ``AnalyzeResponse`` — and
    writes the report + ``analysis_status`` to the DB before the final event.

    The caller (the SSE endpoint) is responsible for having already claimed the
    analysis (``analysis_status`` none -> running).
    """
    # Read phase: load the scan + findings, then close the read session before
    # the long model stream (and before the separate write session at the end).
    async with SessionLocal() as session:
        loaded = await _load_scan_and_findings(session, scan_id)
        if loaded is None:
            async with SessionLocal() as s2, s2.begin():
                await set_analysis_status(s2, scan_id, "none")
            yield {"type": "error", "error": "scan not found"}
            return
        scan, findings = loaded
        host = scan.target_host_snapshot or scan.target.host

    system_prompt = build_system_prompt(with_tools=lookup_cves)
    user_prompt = build_user_prompt(host, findings)

    content = ""
    usage: dict[str, Any] | None = None
    queries: list[str] = []
    start = time.perf_counter()
    try:
        async for event in stream_analysis(
            model, system_prompt, user_prompt, use_cve_tool=lookup_cves
        ):
            if event["type"] == "token":
                yield event
            elif event["type"] == "query":
                yield {"type": "status", "message": f"Searching NVD for “{event['query']}”…"}
            elif event["type"] == "final":
                content = event["content"]
                usage = event["usage"]
                queries = event["queries"]
    except Exception as exc:  # noqa: BLE001 — surface any model/transport error
        latency_ms = int((time.perf_counter() - start) * 1000)
        response = AnalyzeResponse(
            model=model, latency_ms=latency_ms, error=f"model call failed: {exc}"
        )
        async with SessionLocal() as session, session.begin():
            await set_analysis_status(session, scan_id, "failed")
        yield {"type": "done", "response": response.model_dump(mode="json")}
        return

    latency_ms = int((time.perf_counter() - start) * 1000)
    report, error = _parse_report(content)
    if report is not None:
        yield {"type": "status", "message": "Validating cited CVEs against NVD…"}
    cve_checks = await _validate_cves(report) if report is not None else []

    response = AnalyzeResponse(
        model=model,
        latency_ms=latency_ms,
        usage=usage,
        cost_usd=_cost(usage),
        report=report,
        cve_checks=cve_checks,
        cve_queries=queries,
        error=error,
        raw=content if error else None,
    )

    # Write phase: a fresh session/transaction for the persist.
    async with SessionLocal() as session, session.begin():
        if report is not None and not error:
            await persist_analysis(session, scan_id, response)
            await set_analysis_status(session, scan_id, "done")
        else:
            await set_analysis_status(session, scan_id, "failed")

    yield {"type": "done", "response": response.model_dump(mode="json")}
