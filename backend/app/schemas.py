"""Pydantic request/response schemas for the API.

Intentionally small — just enough to register a target, queue a scan, and read
back raw results. Extend these as the API surface grows.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class TargetCreate(BaseModel):
    host: str = Field(min_length=1, description="IP or domain to scan")
    auth_proof: str = Field(min_length=1, description="Proof of authorization to scan this host")


class TargetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    host: str
    auth_proof: str
    is_active: bool


class ScanCreate(BaseModel):
    target_id: uuid.UUID


class ScanOut(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    host: str
    status: str
    started_at: datetime | None
    completed_at: datetime | None
    # Live progress + AI-analysis lifecycle (see app/models/scan.py).
    modules_total: int | None = None
    modules_done: int = 0
    analysis_status: str = "none"


class ScanResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    module: str
    raw_output: dict[str, Any]
