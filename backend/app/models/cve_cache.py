"""Local cache of NVD CVE metadata + CISA KEV signal."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, String, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class CVECache(Base):
    __tablename__ = "cve_cache"

    # CVE-ID is the natural primary key, e.g. "CVE-2024-12345".
    cve_id: Mapped[str] = mapped_column(String, primary_key=True)
    nvd_payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # Present in the CISA Known Exploited Vulnerabilities catalog.
    in_kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
