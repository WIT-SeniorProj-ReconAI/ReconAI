"""Registered scan target with explicit authorization proof."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, ForeignKey, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.scan import Scan
    from app.models.user import User


class Target(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "target"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("user.id", ondelete="CASCADE"), index=True, nullable=False
    )
    host: Mapped[str] = mapped_column(String, nullable=False)
    # Proof of authorization to scan this host (see design doc §2 authorization model).
    auth_proof: Mapped[str] = mapped_column(String, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    user: Mapped[User] = relationship(back_populates="targets")
    scans: Mapped[list[Scan]] = relationship(back_populates="target")
