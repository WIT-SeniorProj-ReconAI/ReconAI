"""AI analysis endpoints (PoC): list models, analyze a scan."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status

from app.analysis.schema import AnalyzeRequest, AnalyzeResponse, ModelOption
from app.analysis.service import analyze_scan
from app.api.deps import SessionDep
from app.core.config import settings

router = APIRouter(prefix="/api", tags=["analysis"])

# A small curated menu of OpenRouter model ids for the UI dropdown. Any other
# OpenRouter model id can also be POSTed directly.
MODEL_OPTIONS = [
    ModelOption(id="deepseek/deepseek-v4-pro", label="Deepseek V4 Pro"),
    ModelOption(id="openai/gpt-4o-mini", label="GPT-4o mini"),
    ModelOption(id="qwen/qwen3.7-plus", label="Qwen 3.7 Plus"),
    ModelOption(id="qwen/qwen3.6-27b", label="Qwen 3.6 27B"),
    ModelOption(id="deepseek/deepseek-v4-flash", label="Deepseek V4 Flash"),
    ModelOption(id="anthropic/claude-opus-4.8", label="Claude Opus 4.8"),

]


@router.get("/models", response_model=list[ModelOption])
def list_models() -> list[ModelOption]:
    return MODEL_OPTIONS


@router.post("/scans/{scan_id}/analyze", response_model=AnalyzeResponse)
async def analyze(
    scan_id: uuid.UUID, payload: AnalyzeRequest, session: SessionDep
) -> AnalyzeResponse:
    if not settings.openrouter_api_key:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "OpenRouter API key not configured (set OPENROUTER_API_KEY).",
        )
    response = await analyze_scan(session, scan_id, payload.model, payload.lookup_cves)
    if response is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    return response
