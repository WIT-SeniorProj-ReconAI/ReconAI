"""Shared API dependencies."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_session
from app.core.security import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    AuthError,
    decode_access_token,
)
from app.models.user import User

SessionDep = Annotated[AsyncSession, Depends(get_session)]


def _bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    return token


async def get_current_user(
    request: Request,
    session: SessionDep,
    authorization: Annotated[str | None, Header()] = None,
    csrf_header: Annotated[str | None, Header(alias="X-CSRF-Token")] = None,
) -> User:
    bearer = _bearer_token(authorization)
    token = bearer or request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")

    try:
        payload = decode_access_token(token)
        user_id = uuid.UUID(str(payload["sub"]))
    except (AuthError, ValueError, KeyError):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials") from None

    if bearer is None and request.method not in {"GET", "HEAD", "OPTIONS"}:
        cookie_csrf = request.cookies.get(CSRF_COOKIE)
        token_csrf = payload.get("csrf")
        if not csrf_header or not cookie_csrf or csrf_header != cookie_csrf:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF token missing or invalid")
        if token_csrf and csrf_header != token_csrf:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF token missing or invalid")

    user = (
        await session.execute(select(User).where(User.id == user_id))
    ).scalar_one_or_none()
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    return user


CurrentUserDep = Annotated[User, Depends(get_current_user)]
