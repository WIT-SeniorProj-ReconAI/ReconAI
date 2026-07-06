"""Authentication endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy import select

from app.api.deps import CurrentUserDep, SessionDep
from app.core.config import settings
from app.core.security import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    create_access_token,
    hash_password,
    new_csrf_token,
    normalize_email,
    verify_password,
)
from app.models.user import User
from app.schemas import AuthOut, AuthRequest, UserOut

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _set_auth_cookies(response: Response, token: str, csrf_token: str) -> None:
    max_age = settings.auth_token_expire_minutes * 60
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=max_age,
        httponly=True,
        secure=settings.auth_cookie_secure,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE,
        csrf_token,
        max_age=max_age,
        httponly=False,
        secure=settings.auth_cookie_secure,
        samesite="lax",
        path="/",
    )


def _clear_auth_cookies(response: Response) -> None:
    for name in (SESSION_COOKIE, CSRF_COOKIE):
        response.delete_cookie(
            name,
            secure=settings.auth_cookie_secure,
            samesite="lax",
            path="/",
        )


def _auth_response(response: Response, user: User) -> AuthOut:
    csrf_token = new_csrf_token()
    token = create_access_token(str(user.id), csrf_token=csrf_token)
    _set_auth_cookies(response, token, csrf_token)
    return AuthOut(user=UserOut.model_validate(user), access_token=token)


@router.post("/register", response_model=AuthOut, status_code=status.HTTP_201_CREATED)
async def register(payload: AuthRequest, session: SessionDep, response: Response) -> AuthOut:
    email = normalize_email(payload.email)
    existing = (
        await session.execute(select(User.id).where(User.email == email))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "email already registered")

    user = User(email=email, password_hash=hash_password(payload.password))
    session.add(user)
    await session.commit()
    await session.refresh(user)
    return _auth_response(response, user)


@router.post("/login", response_model=AuthOut)
async def login(payload: AuthRequest, session: SessionDep, response: Response) -> AuthOut:
    email = normalize_email(payload.email)
    user = (
        await session.execute(select(User).where(User.email == email))
    ).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    return _auth_response(response, user)


@router.get("/me", response_model=UserOut)
async def me(user: CurrentUserDep) -> User:
    return user


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(response: Response) -> Response:
    _clear_auth_cookies(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response
