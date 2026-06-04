"""Claim queued scans from the ``scan`` table as a job queue.

Uses ``SELECT ... FOR UPDATE SKIP LOCKED`` (design doc §6): the row is locked
for the duration of the surrounding transaction, and other workers running the
same query skip it rather than blocking. The caller flips the status to
``running`` and commits to release the lock before doing the long scan work.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan import Scan


async def claim_next_scan(session: AsyncSession) -> Scan | None:
    """Atomically claim the next ``queued`` scan, marking it ``running``.

    Must be called inside a transaction. Returns ``None`` if the queue is empty.
    """
    # NOTE: ordered by id for determinism. A created_at column on `scan` would
    # give true FIFO ordering — worth adding when the API starts enqueuing.
    stmt = (
        select(Scan)
        .where(Scan.status == "queued")
        .order_by(Scan.id)
        .with_for_update(skip_locked=True)
        .limit(1)
    )
    scan = (await session.execute(stmt)).scalars().first()
    if scan is None:
        return None

    scan.status = "running"
    scan.started_at = datetime.now(UTC)
    await session.flush()
    return scan
