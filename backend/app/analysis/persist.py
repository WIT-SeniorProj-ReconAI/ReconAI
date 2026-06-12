"""Persist an AI analysis to the report + finding tables, plus the single-run
claim that keeps the worker backstop and the live stream from both analyzing the
same scan.

``scan.analysis_status`` is the lock: ``claim_analysis`` flips ``none -> running``
atomically, so exactly one caller (the live SSE stream or the worker backstop)
ever runs the model for a given scan.
"""

from __future__ import annotations

import uuid

from sqlalchemy import delete, func, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis.schema import AnalyzeResponse
from app.models.finding import Finding
from app.models.report import Report
from app.models.scan import Scan


async def claim_analysis(session: AsyncSession, scan_id: uuid.UUID) -> bool:
    """Atomically move ``analysis_status`` ``none -> running``.

    Returns True if this caller won the claim (and must therefore run + finalize),
    False if analysis is already running/done/failed elsewhere. Call inside a
    transaction so the UPDATE's row lock is held until commit.
    """
    result = await session.execute(
        update(Scan)
        .where(Scan.id == scan_id, Scan.analysis_status == "none")
        .values(analysis_status="running")
    )
    return (result.rowcount or 0) == 1


async def set_analysis_status(session: AsyncSession, scan_id: uuid.UUID, status: str) -> None:
    """Set ``analysis_status`` (e.g. back to ``none`` to release, or ``done``/``failed``)."""
    await session.execute(
        update(Scan).where(Scan.id == scan_id).values(analysis_status=status)
    )


async def persist_analysis(
    session: AsyncSession, scan_id: uuid.UUID, response: AnalyzeResponse
) -> None:
    """Upsert the scan's ``report`` row and (re)write its ``finding`` rows.

    The full ``AnalyzeResponse`` is stored verbatim in ``report.summary`` (the UI's
    source of truth); the structured findings are also exploded into ``finding``
    rows for querying/aggregation. Call inside a transaction.
    """
    payload = response.model_dump(mode="json")
    await session.execute(
        insert(Report)
        .values(scan_id=scan_id, summary=payload)
        .on_conflict_do_update(
            index_elements=[Report.scan_id],
            set_={"summary": payload, "generated_at": func.now()},
        )
    )

    # Replace any prior findings for this scan (analysis may have been re-run).
    await session.execute(delete(Finding).where(Finding.scan_id == scan_id))
    if response.report:
        for f in response.report.findings:
            session.add(
                Finding(
                    scan_id=scan_id,
                    title=f.title or "(untitled)",
                    severity=(f.severity or "info").lower(),
                    explanation=f.explanation or "",
                    remediation=f.remediation or "",
                    evidence={"affected": f.affected, "evidence": f.evidence, "cves": f.cves},
                )
            )
