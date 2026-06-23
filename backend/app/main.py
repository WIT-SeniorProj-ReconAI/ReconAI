"""ReconAI API — application entry point.

A small REST surface: register targets, queue scans, and read raw results
(see ``app/api/``). Auth is not wired up yet; the API runs as a single
placeholder user (see ``app.api.deps``).
"""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import analysis, reports, scans, targets
from app.api.deps import get_default_user
from app.core.config import settings
from app.core.db import SessionLocal


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    # Ensure the placeholder user exists before any request needs it.
    async with SessionLocal() as session:
        await get_default_user(session)
        await session.commit()
    yield


app = FastAPI(title="ReconAI API", version="0.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(targets.router)
app.include_router(scans.router)
app.include_router(analysis.router)
app.include_router(reports.router)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
