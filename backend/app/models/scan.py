"""A single scan job and its lifecycle status."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, Integer, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.finding import Finding
    from app.models.report import Report
    from app.models.scan_result import ScanResult
    from app.models.target import Target
    from app.models.user import User


class Scan(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "scan"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("user.id", ondelete="CASCADE"), index=True, nullable=False
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("target.id", ondelete="CASCADE"), index=True, nullable=False
    )
    # Job-queue status: queued | running | completed | failed (used with SKIP LOCKED later).
    status: Mapped[str] = mapped_column(String, default="queued", index=True, nullable=False)
    queued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    target_host_snapshot: Mapped[str] = mapped_column(String, nullable=False)
    auth_proof_snapshot: Mapped[str] = mapped_column(String, nullable=False)

    # Live progress: how many applicable modules will run (set when the worker starts)
    # and how many have finished so far. Drives the UI progress bar.
    modules_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    modules_done: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # AI analysis lifecycle, separate from the scan's own status so the UI stream
    # and the worker backstop can claim it exactly once: none | running | done | failed.
    analysis_status: Mapped[str] = mapped_column(String, default="none", nullable=False)

    user: Mapped[User] = relationship(back_populates="scans")
    target: Mapped[Target] = relationship(back_populates="scans")
    results: Mapped[list[ScanResult]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    findings: Mapped[list[Finding]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    report: Mapped[Report | None] = relationship(
        back_populates="scan", cascade="all, delete-orphan", uselist=False
    )
