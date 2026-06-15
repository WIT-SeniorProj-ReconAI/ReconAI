"""Scan worker poll loop.

Cycle: claim a queued scan (brief locked transaction) → run the module pipeline
(no lock held) → persist one ``scan_result`` row per module and mark the scan
``completed`` or ``failed``. Run with ``python -m app.worker.worker``.
"""

from __future__ import annotations

import asyncio
import logging
import signal
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import update

from app.analysis.catalog import DEFAULT_MODEL_ID
from app.analysis.persist import claim_analysis, persist_analysis, set_analysis_status
from app.analysis.service import analyze_scan
from app.core.config import settings
from app.core.db import SessionLocal
from app.models.scan import Scan
from app.models.scan_result import ScanResult
from app.models.target import Target
from app.scanning.context import ScanContext
from app.scanning.pipeline import iter_pipeline
from app.scanning.registry import all_modules
from app.scanning.schema import ModuleResult
from app.worker.queue import claim_next_scan

logger = logging.getLogger("reconai.worker")

POLL_INTERVAL = 5.0  # seconds to wait when the queue is empty
# Grace window after a scan completes before the worker auto-analyzes it: gives a
# UI that's watching the scan a chance to claim the analysis and stream it live
# instead. If no one claims, the worker runs it headless so a report always exists.
ANALYSIS_GRACE_SECONDS = 5.0


def _serialize_result(scan_id: uuid.UUID, result: ModuleResult) -> dict[str, Any]:
    """Build the ``scan_result.raw_output`` payload: raw dump + normalized findings.

    ``scan_id`` is attached to each finding here (design doc §4.1) since modules
    only know the target they were handed, not the scan they belong to.
    """
    return {
        "raw": result.raw_output,
        "findings": [
            {**finding.model_dump(mode="json"), "scan_id": str(scan_id)}
            for finding in result.findings
        ],
    }


async def _persist_one(
    scan_id: uuid.UUID, name: str, result: ModuleResult, done: int, total: int
) -> None:
    """Persist one module's result and update the progress counters (own transaction).

    Each module is committed as it finishes so the UI sees results stream in and
    the progress bar advance, rather than everything appearing at once at the end.
    """
    async with SessionLocal() as session, session.begin():
        session.add(
            ScanResult(
                scan_id=scan_id,
                module=name,
                raw_output=_serialize_result(scan_id, result),
            )
        )
        await session.execute(
            update(Scan)
            .where(Scan.id == scan_id)
            .values(modules_done=done, modules_total=total)
        )


async def _mark_completed(scan_id: uuid.UUID) -> None:
    async with SessionLocal() as session, session.begin():
        await session.execute(
            update(Scan)
            .where(Scan.id == scan_id)
            .values(status="completed", completed_at=datetime.now(UTC))
        )


async def _mark_failed(scan_id: uuid.UUID) -> None:
    async with SessionLocal() as session, session.begin():
        await session.execute(
            update(Scan)
            .where(Scan.id == scan_id)
            .values(status="failed", completed_at=datetime.now(UTC))
        )


async def process_scan(scan_id: uuid.UUID, host: str) -> None:
    """Run the pipeline for one scan, persisting each module result as it finishes."""
    logger.info("scan %s: starting pipeline against %s", scan_id, host)
    ctx = ScanContext.for_host(str(scan_id), host)

    done = 0
    async for name, result, done, total in iter_pipeline(ctx, all_modules()):
        await _persist_one(scan_id, name, result, done, total)
        logger.info("scan %s: %s done (%d/%d)", scan_id, name, done, total)

    await _mark_completed(scan_id)
    logger.info("scan %s: completed with %d module result(s)", scan_id, done)


async def maybe_backstop_analysis(scan_id: uuid.UUID) -> None:
    """Auto-run + persist the AI analysis for a completed scan, unless a live
    viewer claims it first.

    Waits a short grace window (so a watching UI can claim and stream the analysis
    live), then tries the atomic claim. If it wins, it runs the analysis headless
    and persists the report — guaranteeing every completed scan has one even when
    no UI is open. No-ops cleanly when no OpenRouter key is configured.
    """
    if not settings.openrouter_api_key:
        return
    await asyncio.sleep(ANALYSIS_GRACE_SECONDS)

    # Claim (own transaction) — bail if a live stream/another worker grabbed it.
    async with SessionLocal() as session, session.begin():
        if not await claim_analysis(session, scan_id):
            return
    logger.info("scan %s: backstop analysis (no live viewer claimed it)", scan_id)

    # Run the analysis in its own read session (kept separate from the write
    # session below: a session that has done reads has an open transaction, and
    # reusing it for `session.begin()` would error "transaction already begun").
    response = None
    try:
        async with SessionLocal() as session:
            response = await analyze_scan(session, scan_id, DEFAULT_MODEL_ID, lookup_cves=True)
    except Exception:  # noqa: BLE001 — analysis failure must not crash the worker
        logger.exception("scan %s: backstop analysis errored", scan_id)

    async with SessionLocal() as session, session.begin():
        if response is not None and response.report is not None and not response.error:
            await persist_analysis(session, scan_id, response)
            await set_analysis_status(session, scan_id, "done")
            logger.info("scan %s: analysis persisted", scan_id)
        else:
            await set_analysis_status(session, scan_id, "failed")
            logger.warning("scan %s: analysis produced no report", scan_id)


async def run_once() -> bool:
    """Claim and process one scan. Returns False if the queue was empty."""
    async with SessionLocal() as session, session.begin():
        scan = await claim_next_scan(session)
        if scan is None:
            return False
        scan_id = scan.id
        target = await session.get(Target, scan.target_id)
        host = target.host if target is not None else None
    # The claim transaction has committed (status="running", lock released);
    # the scan work below runs unlocked so other workers stay free.

    if host is None:
        logger.error("scan %s: target missing, marking failed", scan_id)
        await _mark_failed(scan_id)
        return True

    try:
        await process_scan(scan_id, host)
    except Exception:  # noqa: BLE001 — never let one scan kill the worker
        logger.exception("scan %s: pipeline crashed, marking failed", scan_id)
        await _mark_failed(scan_id)
        return True

    try:
        await maybe_backstop_analysis(scan_id)
    except Exception:  # noqa: BLE001 — analysis is best-effort; keep the worker alive
        logger.exception("scan %s: backstop analysis crashed", scan_id)
    return True


async def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            # Windows event loops don't support signal handlers; Ctrl+C still raises.
            pass

    logger.info("worker started; polling for queued scans")
    while not stop.is_set():
        try:
            did_work = await run_once()
        except Exception:  # noqa: BLE001 — keep polling through transient DB errors
            logger.exception("worker loop error")
            did_work = False
        if not did_work:
            try:
                await asyncio.wait_for(stop.wait(), timeout=POLL_INTERVAL)
            except TimeoutError:
                pass
    logger.info("worker stopped")


if __name__ == "__main__":
    asyncio.run(main())
