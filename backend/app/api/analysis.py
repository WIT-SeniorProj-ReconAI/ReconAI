"""AI analysis endpoints (PoC): list models, analyze a scan (blocking + streaming)."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections.abc import AsyncIterator

from fastapi import APIRouter, HTTPException, status
from fastapi.responses import StreamingResponse
from sqlalchemy import select

from app.analysis.catalog import MODEL_OPTIONS
from app.analysis.persist import claim_analysis, set_analysis_status
from app.analysis.schema import AnalysisState, AnalyzeRequest, AnalyzeResponse, ModelOption
from app.analysis.service import analyze_scan, analyze_scan_stream, finish_claimed_analysis
from app.api.deps import CurrentUserDep, SessionDep
from app.core.config import settings
from app.core.db import SessionLocal
from app.models.report import Report
from app.models.scan import Scan

router = APIRouter(prefix="/api", tags=["analysis"])
logger = logging.getLogger("reconai.analysis")
_background_analysis_tasks: set[asyncio.Task] = set()


def _ensure_scan_completed(scan: Scan) -> None:
    if scan.status != "completed":
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "scan must be completed before AI analysis can run",
        )


@router.get("/models", response_model=list[ModelOption])
def list_models(user: CurrentUserDep) -> list[ModelOption]:
    return MODEL_OPTIONS


@router.post("/scans/{scan_id}/analyze", response_model=AnalyzeResponse)
async def analyze(
    scan_id: uuid.UUID, payload: AnalyzeRequest, session: SessionDep, user: CurrentUserDep
) -> AnalyzeResponse:
    if not settings.openrouter_api_key:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "OpenRouter API key not configured (set OPENROUTER_API_KEY).",
        )
    scan = (
        await session.execute(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
    ).scalar_one_or_none()
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    _ensure_scan_completed(scan)
    response = await analyze_scan(session, scan_id, payload.model, payload.lookup_cves)
    if response is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    return response


@router.get("/scans/{scan_id}/analysis", response_model=AnalysisState)
async def get_analysis(
    scan_id: uuid.UUID, session: SessionDep, user: CurrentUserDep
) -> AnalysisState:
    """The persisted analysis for a scan (if any) plus its analysis lifecycle state.

    Lets the UI render a stored report on load/refresh without re-running the model.
    """
    scan = (
        await session.execute(
            select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id)
        )
    ).scalar_one_or_none()
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    report = (
        await session.execute(select(Report).where(Report.scan_id == scan_id))
    ).scalar_one_or_none()
    analysis = AnalyzeResponse.model_validate(report.summary) if report is not None else None
    return AnalysisState(analysis_status=scan.analysis_status, analysis=analysis)


def _sse(event: dict) -> str:
    return f"data: {json.dumps(event)}\n\n"


def _schedule_disconnected_analysis(
    scan_id: uuid.UUID, model: str, lookup_cves: bool
) -> None:
    task = asyncio.create_task(finish_claimed_analysis(scan_id, model, lookup_cves))
    _background_analysis_tasks.add(task)

    def _done(done_task: asyncio.Task) -> None:
        _background_analysis_tasks.discard(done_task)
        try:
            done_task.result()
        except Exception:  # noqa: BLE001 — background task should never crash the server
            logger.exception("scan %s: disconnected analysis task failed", scan_id)

    task.add_done_callback(_done)


@router.get("/scans/{scan_id}/analyze/stream")
async def analyze_stream(
    scan_id: uuid.UUID,
    model: str,
    user: CurrentUserDep,
    lookup_cves: bool = True,
    force: bool = False,
) -> StreamingResponse:
    """Run the analysis live, streaming model tokens over Server-Sent Events.

    Atomically claims the analysis first (409 if it's already running/done, unless
    ``force`` re-runs it), so the model runs at most once per scan across this
    stream and the worker backstop. SSE events: ``status``, ``token``, ``done``,
    ``error`` (see ``analyze_scan_stream``).
    """
    if not settings.openrouter_api_key:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "OpenRouter API key not configured (set OPENROUTER_API_KEY).",
        )
    async with SessionLocal() as session, session.begin():
        scan = (
            await session.execute(
                select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id)
            )
        ).scalar_one_or_none()
        if scan is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
        _ensure_scan_completed(scan)
        if force:
            await set_analysis_status(session, scan_id, "none")
        if not await claim_analysis(session, scan_id):
            raise HTTPException(
                status.HTTP_409_CONFLICT, "analysis already running or completed"
            )

    async def event_stream() -> AsyncIterator[str]:
        try:
            async for event in analyze_scan_stream(scan_id, model, lookup_cves):
                yield _sse(event)
        except asyncio.CancelledError:
            _schedule_disconnected_analysis(scan_id, model, lookup_cves)
            raise
        except Exception as exc:  # noqa: BLE001 — don't leave the claim stuck on a crash
            async with SessionLocal() as session, session.begin():
                await set_analysis_status(session, scan_id, "failed")
            yield _sse({"type": "error", "error": str(exc)})

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
