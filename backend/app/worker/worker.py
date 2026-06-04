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

from app.core.db import SessionLocal
from app.models.scan import Scan
from app.models.scan_result import ScanResult
from app.models.target import Target
from app.scanning.context import ScanContext
from app.scanning.pipeline import run_pipeline
from app.scanning.registry import all_modules
from app.scanning.schema import ModuleResult
from app.worker.queue import claim_next_scan

logger = logging.getLogger("reconai.worker")

POLL_INTERVAL = 5.0  # seconds to wait when the queue is empty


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


async def _persist(scan_id: uuid.UUID, results: list[tuple[str, ModuleResult]]) -> None:
    async with SessionLocal() as session, session.begin():
        for name, result in results:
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
    """Run the full pipeline for one scan and persist the outcome."""
    logger.info("scan %s: starting pipeline against %s", scan_id, host)
    ctx = ScanContext.for_host(str(scan_id), host)
    results = await run_pipeline(ctx, all_modules())
    await _persist(scan_id, results)
    logger.info("scan %s: completed with %d module result(s)", scan_id, len(results))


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
