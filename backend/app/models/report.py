"""Generated report (web + PDF) for a completed scan."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import DateTime, ForeignKey, String, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.scan import Scan


class Report(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "report"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scan.id", ondelete="CASCADE"),
        unique=True,
        index=True,
        nullable=False,
    )
    pdf_uri: Mapped[str | None] = mapped_column(String, nullable=True)
    # Structured report summary (counts by severity, top findings, etc.).
    summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    scan: Mapped[Scan] = relationship(back_populates="report")
