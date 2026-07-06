"""Stable web/PDF report export endpoints (Phase 4)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Response, status
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.api.deps import CurrentUserDep, SessionDep
from app.models.report import Report
from app.models.scan import Scan
from app.reports.renderer import render_report_html, render_report_pdf

router = APIRouter(prefix="/api/scans", tags=["reports"])


async def _load_scan_report(
    scan_id: uuid.UUID, session: SessionDep, user: CurrentUserDep
) -> tuple[Scan, Report]:
    result = await session.execute(
        select(Scan)
        .where(Scan.id == scan_id, Scan.user_id == user.id)
        .options(selectinload(Scan.target), selectinload(Scan.report))
    )
    scan = result.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    if scan.report is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "report not found; run AI analysis before exporting",
        )
    return scan, scan.report


@router.get("/{scan_id}/report", response_class=HTMLResponse)
async def get_report(
    scan_id: uuid.UUID, session: SessionDep, user: CurrentUserDep
) -> HTMLResponse:
    """Stable browser-friendly report URL for a completed analysis."""
    scan, report = await _load_scan_report(scan_id, session, user)
    rendered = render_report_html(scan, report)
    return HTMLResponse(rendered.html)


@router.get("/{scan_id}/report.pdf")
async def get_report_pdf(
    scan_id: uuid.UUID, session: SessionDep, user: CurrentUserDep
) -> Response:
    """Export the same report template as a PDF via WeasyPrint."""
    scan, report = await _load_scan_report(scan_id, session, user)
    pdf, filename = render_report_pdf(scan, report)
    pdf_uri = f"/api/scans/{scan_id}/report.pdf"
    if report.pdf_uri != pdf_uri:
        report.pdf_uri = pdf_uri
        await session.commit()
    return Response(
        pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
