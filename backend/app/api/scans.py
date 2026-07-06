"""Scan queueing and result-retrieval endpoints.

Queueing just inserts a ``scan`` row with status ``queued``; the worker
(:mod:`app.worker`) claims it via SKIP LOCKED, runs the pipeline, and writes the
``scan_result`` rows this API reads back.
"""

from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.api.deps import CurrentUserDep, SessionDep
from app.models.scan import Scan
from app.models.scan_result import ScanResult
from app.models.target import Target
from app.schemas import ScanCreate, ScanOut, ScanResultOut

router = APIRouter(prefix="/api/scans", tags=["scans"])
logger = logging.getLogger("reconai.api.scans")


def _to_out(scan: Scan, host: str) -> ScanOut:
    return ScanOut(
        id=scan.id,
        target_id=scan.target_id,
        host=host,
        status=scan.status,
        queued_at=scan.queued_at,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        modules_total=scan.modules_total,
        modules_done=scan.modules_done,
        analysis_status=scan.analysis_status,
    )


@router.post("", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def create_scan(
    payload: ScanCreate, session: SessionDep, user: CurrentUserDep
) -> ScanOut:
    """Queue a scan against a previously registered, active target."""
    target = await session.get(Target, payload.target_id)
    if target is None or target.user_id != user.id:
        logger.warning(
            "unauthorized_scan_enqueue",
            extra={
                "user_id": str(user.id),
                "target_id": str(payload.target_id),
                "reason": "missing_or_not_owned",
            },
        )
        raise HTTPException(status.HTTP_404_NOT_FOUND, "target not found")
    if not target.is_active:
        logger.warning(
            "unauthorized_scan_enqueue",
            extra={
                "user_id": str(user.id),
                "target_id": str(payload.target_id),
                "reason": "inactive_target",
            },
        )
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "target is not active")
    auth_proof = target.auth_proof.strip()
    if not auth_proof:
        logger.warning(
            "unauthorized_scan_enqueue",
            extra={
                "user_id": str(user.id),
                "target_id": str(payload.target_id),
                "reason": "missing_auth_proof",
            },
        )
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "target authorization proof is required"
        )

    scan = Scan(
        user_id=user.id,
        target_id=target.id,
        status="queued",
        target_host_snapshot=target.host,
        auth_proof_snapshot=auth_proof,
    )
    session.add(scan)
    await session.commit()
    await session.refresh(scan)
    return _to_out(scan, target.host)


@router.get("", response_model=list[ScanOut])
async def list_scans(session: SessionDep, user: CurrentUserDep) -> list[ScanOut]:
    result = await session.execute(
        select(Scan)
        .where(Scan.user_id == user.id)
        .options(selectinload(Scan.target))
        .order_by(Scan.queued_at.desc())
    )
    return [
        _to_out(scan, scan.target_host_snapshot or scan.target.host)
        for scan in result.scalars().all()
    ]


@router.get("/{scan_id}", response_model=ScanOut)
async def get_scan(
    scan_id: uuid.UUID, session: SessionDep, user: CurrentUserDep
) -> ScanOut:
    result = await session.execute(
        select(Scan)
        .where(Scan.id == scan_id, Scan.user_id == user.id)
        .options(selectinload(Scan.target))
    )
    scan = result.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    return _to_out(scan, scan.target_host_snapshot or scan.target.host)


@router.get("/{scan_id}/results", response_model=list[ScanResultOut])
async def get_scan_results(
    scan_id: uuid.UUID, session: SessionDep, user: CurrentUserDep
) -> list[ScanResult]:
    """Raw per-module output for a scan (one row per module that ran)."""
    if (
        await session.execute(
            select(Scan.id).where(Scan.id == scan_id, Scan.user_id == user.id)
        )
    ).scalar_one_or_none() is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    result = await session.execute(
        select(ScanResult).where(ScanResult.scan_id == scan_id).order_by(ScanResult.module)
    )
    return list(result.scalars().all())
