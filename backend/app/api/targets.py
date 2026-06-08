"""Target registration endpoints."""

from __future__ import annotations

from fastapi import APIRouter, status
from sqlalchemy import select

from app.api.deps import SessionDep, get_default_user
from app.models.target import Target
from app.schemas import TargetCreate, TargetOut

router = APIRouter(prefix="/api/targets", tags=["targets"])


@router.post("", response_model=TargetOut, status_code=status.HTTP_201_CREATED)
async def create_target(payload: TargetCreate, session: SessionDep) -> Target:
    """Register a host as an authorized scan target."""
    user = await get_default_user(session)
    target = Target(user_id=user.id, host=payload.host, auth_proof=payload.auth_proof)
    session.add(target)
    await session.commit()
    await session.refresh(target)
    return target


@router.get("", response_model=list[TargetOut])
async def list_targets(session: SessionDep) -> list[Target]:
    user = await get_default_user(session)
    result = await session.execute(
        select(Target).where(Target.user_id == user.id).order_by(Target.host)
    )
    return list(result.scalars().all())
