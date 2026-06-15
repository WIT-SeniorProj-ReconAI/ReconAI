"""Scan queueing and result-retrieval endpoints.

Queueing just inserts a ``scan`` row with status ``queued``; the worker
(:mod:`app.worker`) claims it via SKIP LOCKED, runs the pipeline, and writes the
``scan_result`` rows this API reads back.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.api.deps import SessionDep, get_default_user
from app.models.scan import Scan
from app.models.scan_result import ScanResult
from app.models.target import Target
from app.schemas import ScanCreate, ScanOut, ScanResultOut

router = APIRouter(prefix="/api/scans", tags=["scans"])


def _to_out(scan: Scan, host: str) -> ScanOut:
    return ScanOut(
        id=scan.id,
        target_id=scan.target_id,
        host=host,
        status=scan.status,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        modules_total=scan.modules_total,
        modules_done=scan.modules_done,
        analysis_status=scan.analysis_status,
    )


@router.post("", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def create_scan(
    payload: ScanCreate, session: SessionDep
) -> ScanOut:
    """Queue a scan against a previously registered, active target."""
    user = await get_default_user(session)
    target = await session.get(Target, payload.target_id)
    if target is None or target.user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "target not found")
    if not target.is_active:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "target is not active")

    scan = Scan(user_id=user.id, target_id=target.id, status="queued")
    session.add(scan)
    await session.commit()
    await session.refresh(scan)
    return _to_out(scan, target.host)


@router.get("", response_model=list[ScanOut])
async def list_scans(session: SessionDep) -> list[ScanOut]:
    user = await get_default_user(session)
    result = await session.execute(
        select(Scan)
        .where(Scan.user_id == user.id)
        .options(selectinload(Scan.target))
        # No created_at on scan yet, so order newest-active first: queued (null
        # started_at) on top, then most recently started.
        .order_by(Scan.started_at.desc().nulls_first())
    )
    return [_to_out(scan, scan.target.host) for scan in result.scalars().all()]


@router.get("/{scan_id}", response_model=ScanOut)
async def get_scan(
    scan_id: uuid.UUID, session: SessionDep
) -> ScanOut:
    result = await session.execute(
        select(Scan).where(Scan.id == scan_id).options(selectinload(Scan.target))
    )
    scan = result.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    return _to_out(scan, scan.target.host)


@router.get("/{scan_id}/results", response_model=list[ScanResultOut])
async def get_scan_results(
    scan_id: uuid.UUID, session: SessionDep
) -> list[ScanResult]:
    """Raw per-module output for a scan (one row per module that ran)."""
    if await session.get(Scan, scan_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    result = await session.execute(
        select(ScanResult).where(ScanResult.scan_id == scan_id).order_by(ScanResult.module)
    )
    return list(result.scalars().all())
