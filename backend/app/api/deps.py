"""Shared API dependencies.

Auth is not implemented yet — the design doc (§2) calls for JWT bearer tokens
and per-target ownership checks. Until that lands, the whole API operates as a
single placeholder user so targets and scans can be created and the pipeline can
run end to end. Replace :func:`get_default_user` with real authentication when
the login flow is built; the rest of the API already keys everything off the
returned user.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_session
from app.models.user import User

#: Inject a request-scoped DB session into a route: ``session: SessionDep``.
SessionDep = Annotated[AsyncSession, Depends(get_session)]

DEFAULT_USER_EMAIL = "default@reconai.local"


async def get_default_user(session: AsyncSession) -> User:
    """Return the placeholder user, creating it on first use."""
    user = (
        await session.execute(select(User).where(User.email == DEFAULT_USER_EMAIL))
    ).scalar_one_or_none()
    if user is None:
        user = User(email=DEFAULT_USER_EMAIL, password_hash="!")  # no login yet
        session.add(user)
        await session.flush()
    return user
