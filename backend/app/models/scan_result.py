"""Raw per-module output from the scanning engine."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

from sqlalchemy import ForeignKey, String
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.scan import Scan


class ScanResult(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "scan_result"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan.id", ondelete="CASCADE"), index=True, nullable=False
    )
    # Which scanner module produced this: port_scan | service_enum | web_vuln | tls | osint | ...
    module: Mapped[str] = mapped_column(String, nullable=False)
    # Raw module-specific output; JSONB so new modules need no schema migration.
    raw_output: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    scan: Mapped[Scan] = relationship(back_populates="results")
